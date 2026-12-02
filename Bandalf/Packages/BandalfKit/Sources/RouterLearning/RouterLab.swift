// SPDX-License-Identifier: GPL-3.0-or-later
//
// The router lab: how an AI agent teaches Bandalf a router it has no adapter for, so nobody has to keep up with
// every router by hand. Bandalf's own learner (RouterLearner.swift) runs it with a model; outside agents (Claude
// Code, Codex…) get the same four tools over MCP; tests and `bandalf-probe learn` run it against fake routers.
//
//   detect_router       what the gateway shows anyone on the LAN (title, server, UPnP model, answering API paths)
//   router_probe        one HTTP request to the gateway only. Needs a 10-minute grant the person approves;
//                       refuses requests that look like they change the router; {{password}} etc. are filled in
//                       here and redacted from what the agent sees, as are session tokens and cookies.
//   test_router_recipe  runs a draft recipe against the live router and reports what it read
//   save_router_recipe  stores it (the host app asks the person first) and, if asked, switches Bandalf to it
//
// A recipe is data (RouterKit.RouterRecipe): Bandalf never runs code an agent wrote.
//
// The lab knows nothing of the app: what it needs (the router's address and login, the person's approval, where
// recipes are kept) comes in through `Environment`.

import BandalfCore
import Foundation
import OperatorLLM
import RouterKit

/// The router being studied, as the host app has it configured.
public struct LabRouter: Sendable {
    public var host: String
    public var username: String
    public var password: String
    public var kind: RouterKind
    public var pinnedFingerprint: String?

    public init(host: String, username: String, password: String, kind: RouterKind, pinnedFingerprint: String?) {
        self.host = host; self.username = username; self.password = password; self.kind = kind; self.pinnedFingerprint = pinnedFingerprint
    }
}

/// A failure the agent reads and acts on.
public struct LabError: LocalizedError, Sendable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}

@MainActor
public final class RouterLab {
    public struct Environment {
        /// The router and its login, read fresh on each call.
        public var router: @MainActor () -> LabRouter
        /// Ask the person to allow `client` ten minutes of probing `host`. false = no.
        public var approveProbing: @MainActor (_ client: String, _ host: String) async -> Bool
        public var savedRecipes: @MainActor () -> [RouterRecipe]
        /// Store the recipe and, with `useNow`, switch to it pinned to `pin` (HTTPS recipes). Returns a sentence for
        /// the agent. The person's approval for this is the host app's job (the tool is marked `confirm`).
        public var save: @MainActor (_ recipe: RouterRecipe, _ useNow: Bool, _ pin: String?) async throws -> String
        /// How a detection finds the gateway's fingerprint (tests skip the multicast search).
        public var fingerprint: @Sendable (_ host: String) async -> RouterDetect.Fingerprint

        public init(router: @escaping @MainActor () -> LabRouter,
                    approveProbing: @escaping @MainActor (String, String) async -> Bool,
                    savedRecipes: @escaping @MainActor () -> [RouterRecipe],
                    save: @escaping @MainActor (RouterRecipe, Bool, String?) async throws -> String,
                    fingerprint: @escaping @Sendable (String) async -> RouterDetect.Fingerprint = { await RouterDetect.fingerprint(host: $0) }) {
            self.router = router; self.approveProbing = approveProbing; self.savedRecipes = savedRecipes; self.save = save
            self.fingerprint = fingerprint
        }
    }

    /// One tool as an agent sees it.
    public struct Tool {
        public let name: String
        public let title: String
        public let description: String
        public var properties: [String: Any] = [:]
        public var required: [String] = []
        public var readOnly = false
        /// The person approves each call (saving).
        public var confirm = false

        public var inputSchema: [String: Any] {
            var schema: [String: Any] = ["type": "object", "properties": properties, "additionalProperties": false]
            if !required.isEmpty { schema["required"] = required }
            return schema
        }

        public var spec: LLMToolSpec {
            let data = (try? JSONSerialization.data(withJSONObject: inputSchema, options: [.sortedKeys])) ?? Data("{}".utf8)
            return LLMToolSpec(name: name, description: description, parametersJSON: String(decoding: data, as: UTF8.self))
        }
    }

    private let env: Environment
    /// Grants, probe sessions and remembered tokens belong to the client that asked: approving the learner doesn't
    /// let another assistant probe.
    private struct Session { var until: Date; var http: RouterHTTP; var token: String? }
    private var sessions: [String: Session] = [:]
    private var pendingGrant: [String: Task<Bool, Never>] = [:]
    /// The certificate seen while a recipe was last tested (pinned when it's saved).
    private var testedFingerprint: (host: String, sha256: String)?
    /// How long a grant lasts.
    public var grantLength: TimeInterval = 600

    public init(_ environment: Environment) { env = environment }

    private func context(_ client: String) -> RecipeContext {
        let r = env.router()
        return RecipeContext(host: r.host, username: r.username, password: r.password, token: sessions[client]?.token)
    }

    // MARK: Grant

    private func ensureGrant(_ client: String) async -> Bool {
        if let s = sessions[client], s.until > .now { return true }
        if let pending = pendingGrant[client] { return await pending.value }
        let host = env.router().host
        let approve = env.approveProbing
        let ask = Task { @MainActor in await approve(client, host) }
        pendingGrant[client] = ask
        let ok = await ask.value
        pendingGrant[client] = nil
        guard ok else { return false }
        let r = env.router()
        sessions[client] = Session(until: .now.addingTimeInterval(grantLength),
                                   http: RouterHTTP(pinnedFingerprint: r.pinnedFingerprint, timeout: 10, host: r.host), token: nil)
        return true
    }

    // MARK: Tools

    public static let toolNames: Set<String> = ["detect_router", "router_probe", "test_router_recipe", "save_router_recipe"]

    public let tools: [Tool] = [
        Tool(name: "detect_router", title: "Identify the router",
             description: "What the network's router shows anyone on the home network (no login): page title, server, UPnP model, which known API paths answer, and whether Bandalf already has an adapter or a saved recipe for it. Start here when teaching Bandalf a router.",
             readOnly: true),
        Tool(name: "router_probe", title: "Probe the router",
             description: """
             Send one HTTP request to the home router (only the router: give a path like /api/devices, not a URL). The first call asks the person to allow 10 minutes of probing. Use {{username}}, {{password}}, {{basic}} (base64 user:password), {{md5:password}}, {{sha256:password}} or {{token}} in the path, body or headers; Bandalf fills them in and never shows them. Set remember_token_json or remember_token_header to keep a session token from the answer for later {{token}} use; cookies the router sets are kept and sent automatically. Requests that look like they change the router (reboot, reset, apply, save, firmware…) are refused. Returns the status, useful headers and up to 8000 characters of the body with secrets redacted.
             """,
             properties: ["method": ["type": "string", "description": "GET or POST (default GET).", "enum": ["GET", "POST"]],
                          "purpose": ["type": "string", "description": "\"login\" when this request signs in (form posts are only allowed for signing in or JSON-RPC reads).", "enum": ["read", "login"]],
                          "path": ["type": "string", "description": "Path on the router, starting with /."],
                          "https": ["type": "boolean", "description": "Use HTTPS (default: whatever the router's home page uses)."],
                          "body": ["type": "string", "description": "Request body (template)."],
                          "content_type": ["type": "string", "description": "json or form.", "enum": ["json", "form"]],
                          "headers": ["type": "object", "description": "Extra headers (templates).", "additionalProperties": ["type": "string"]],
                          "remember_token_json": ["type": "string", "description": "Dotted JSON path of a session token in the answer to remember as {{token}}."],
                          "remember_token_header": ["type": "string", "description": "Response header holding a session token to remember as {{token}}."]],
             required: ["path"]),
        Tool(name: "test_router_recipe", title: "Test a router recipe",
             description: "Run a draft recipe (JSON, the RouterRecipe format) against the live router and report what it read: device count, a few sample devices, whether usage counters and a household total came through, or the error. Needs the same 10-minute grant as router_probe. Format: {name, base: \"http://{{host}}\" or \"https://{{host}}\", match: {titleContains:[…]}, login: {request: {method, path, contentType: json|form, body, headers}, tokenFrom: json|header|cookie, tokenPath, useHeader, useFormat (e.g. \"Bearer {{token}}\")}, clients: {request, list (dotted path to array, or object keyed by MAC), mac (or \"$key\"), ip, name, wired (a yes/no field, or the router's link name such as lan/wifi5g), download, upload, uptime, routerPerspective}, total: {request, download, upload}, logout: request, notes}. Templates as in router_probe.",
             properties: ["recipe": ["type": "object", "description": "The recipe."]], required: ["recipe"]),
        Tool(name: "save_router_recipe", title: "Save a router recipe",
             description: "Save a tested recipe so Bandalf can read this router from now on (the person approves). use_now switches Bandalf to it right away, keeping the router login already saved.",
             properties: ["recipe": ["type": "object", "description": "The recipe."],
                          "use_now": ["type": "boolean", "description": "Switch Bandalf to this recipe now (default true)."]],
             required: ["recipe"], confirm: true),
    ]

    /// Runs one tool for `client`. Returns a JSON-able value or a sentence.
    public func call(_ name: String, _ args: [String: Any], client: String) async throws -> Any {
        switch name {
        case "detect_router": return await detect()
        case "router_probe": return try await probe(args, client: client)
        case "test_router_recipe": return try await test(args["recipe"], client: client)
        case "save_router_recipe": return try await save(args["recipe"], useNow: (args["use_now"] as? Bool) ?? true)
        default: throw LabError("Unknown tool: \(name)")
        }
    }

    // MARK: Detect

    private func detect() async -> [String: Any] {
        let f = await env.fingerprint(env.router().host)
        let recipes = env.savedRecipes()
        var out = f.summary
        out["bandalf_knows"] = switch RouterDetect.classify(f, recipes: recipes) {
        case .builtIn(let k): "built-in adapter: \(k.displayName)"
        case .recipe(let name): "saved recipe: \(name)"
        case .upnpOnly: "only UPnP (household total); a recipe would add devices and per-device usage"
        case .unknown: "unknown: needs a recipe"
        }
        out["saved_recipes"] = recipes.map(\.name)
        return out
    }

    // MARK: Probe

    private func probe(_ args: [String: Any], client: String) async throws -> [String: Any] {
        guard await ensureGrant(client) else { throw LabError("The person didn't allow probing the router.") }
        guard let http = sessions[client]?.http else { throw LabError("No probe session.") }
        let path = (args["path"] as? String ?? "/").trimmingCharacters(in: .whitespaces)
        guard path.hasPrefix("/"), !path.contains("://"), !path.contains("..") else { throw LabError("Give a path on the router starting with /, not a URL.") }
        let method = (args["method"] as? String ?? "GET").uppercased()
        let headersIn = (args["headers"] as? [String: String]) ?? [:]
        // Reads only (RequestPolicy): path, headers and body are decoded and checked; POST only signs in or reads.
        if let why = RequestPolicy.check(method: method, path: path, body: args["body"] as? String, headers: headersIn,
                                         isLogin: (args["purpose"] as? String) == "login") {
            throw LabError("Refused: \(why). Probing is read-only.")
        }
        let router = env.router()
        let ctx = context(client)
        let https = (args["https"] as? Bool) ?? (router.pinnedFingerprint != nil || router.kind == .jioAirFiber)
        let (host, port) = RouterHTTP.hostAndPort(router.host)
        var comps = URLComponents()
        comps.scheme = https ? "https" : "http"
        comps.host = host
        comps.port = port
        let filled = ctx.fill(path, as: .path).split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        comps.percentEncodedPath = String(filled[0])
        comps.percentEncodedQuery = filled.count > 1 ? String(filled[1]) : nil
        guard let url = comps.url else { throw LabError("Bad path.") }
        var r = URLRequest(url: url, timeoutInterval: 10)
        r.httpMethod = method
        if let body = args["body"] as? String {
            let form = (args["content_type"] as? String) == "form"
            r.httpBody = Data(ctx.fill(body, as: form ? .form : .json).utf8)
            r.setValue(form ? "application/x-www-form-urlencoded" : "application/json", forHTTPHeaderField: "Content-Type")
        }
        for (k, v) in headersIn { r.setValue(ctx.fill(v), forHTTPHeaderField: k) }

        let data: Data, response: HTTPURLResponse
        do {
            // Through the probe session's cookie jar, so a sign-in carries over to the next probe.
            (data, response) = try await http.exchange(r)
        } catch {
            throw LabError("Request failed: \(Self.redact("\(error.localizedDescription)", secrets: ctx.secretForms))")
        }
        if let jp = args["remember_token_json"] as? String {
            sessions[client]?.token = Self.scalar(JSONPath.get(try? JSONSerialization.jsonObject(with: data), jp))
        } else if let h = args["remember_token_header"] as? String {
            sessions[client]?.token = response.value(forHTTPHeaderField: h)
        }
        var headers: [String: String] = [:]
        for name in ["Content-Type", "Location", "WWW-Authenticate", "Server", "X-CSRF-Token"] {
            if let v = response.value(forHTTPHeaderField: name) { headers[name] = name == "X-CSRF-Token" ? "<present>" : v }
        }
        let fields = response.allHeaderFields.reduce(into: [String: String]()) { $0["\($1.key)"] = "\($1.value)" }
        let cookies = HTTPCookie.cookies(withResponseHeaderFields: fields, for: url)
        if !cookies.isEmpty {
            headers["Set-Cookie"] = cookies.map(\.name).joined(separator: ", ") + " (values hidden; the probe session keeps them)"
        }
        let ctxNow = context(client)
        let raw = String(decoding: data.prefix(60_000), as: UTF8.self)
        // A page that echoes the password back (error pages, forms) is withheld whole: partial or re-encoded echoes
        // are too many shapes to redact reliably.
        if Self.echoesSecret(raw, ctxNow.password) {
            return ["status": response.statusCode, "headers": headers, "token_remembered": sessions[client]?.token != nil,
                    "body": "<withheld: this answer contains part of the router password>", "truncated": false]
        }
        let secrets = ctxNow.secretForms + cookies.map(\.value).filter { $0.count >= 6 }
        // Router pages quote device names: anything in them aimed at an AI is withheld in place.
        let text = UntrustedText.neutralize(Self.redact(raw, secrets: secrets))
        return ["status": response.statusCode, "headers": headers, "token_remembered": sessions[client]?.token != nil,
                "body": String(text.prefix(8000)), "truncated": text.count > 8000]
    }

    /// Any 6-character run of the password, in plain, percent- or HTML-encoded form, case-insensitively.
    public static func echoesSecret(_ text: String, _ password: String) -> Bool {
        let p = Array(password)
        guard p.count >= 6 else { return !password.isEmpty && text.contains(password) }
        let haystacks = [text, text.removingPercentEncoding ?? text,
                         CFXMLCreateStringByUnescapingEntities(nil, text as CFString, nil) as String].map { $0.lowercased() }
        for i in 0...(p.count - 6) {
            let window = String(p[i..<i + 6]).lowercased()
            if haystacks.contains(where: { $0.contains(window) }) { return true }
        }
        return false
    }

    /// Passwords (in every encoded and hashed form), session tokens, cookies and Wi-Fi keys never reach the agent.
    public static func redact(_ text: String, secrets: [String]) -> String {
        var t = text
        for s in secrets.sorted(by: { $0.count > $1.count }) where s.count >= 4 { t = t.replacingOccurrences(of: s, with: "<redacted>") }
        let range = NSRange(t.startIndex..., in: t)
        t = secretField.stringByReplacingMatches(in: t, range: range, withTemplate: "$1<redacted>$3")
        return t
    }

    /// JSON or form fields whose values are credentials: tokens, sessions, passwords, Wi-Fi keys.
    private static let secretField = try! NSRegularExpression(
        pattern: #"("?[A-Za-z0-9_\-]*(?:token|sid|session|stok|csrf|secret|passw|pwd|psk|passphrase|wpa_?key|wep_?key|wifi_?key|ssid_?key|auth|cookie|key)[A-Za-z0-9_\-]*"?\s*[:=]\s*"?)([^"&,\s}]{4,})("?)"#,
        options: [.caseInsensitive])

    private static func describe(_ m: LinkMedium) -> String {
        switch m {
        case .wired: "wired"
        case .wifi(let band): band.map { "Wi-Fi \($0)" } ?? "Wi-Fi"
        default: "unknown"
        }
    }

    private static func scalar(_ v: Any?) -> String? {
        if let s = v as? String, !s.isEmpty { return s }
        if let n = v as? NSNumber { return n.stringValue }
        return nil
    }

    // MARK: Test & save

    private func decode(_ raw: Any?) throws -> RouterRecipe {
        guard let raw, JSONSerialization.isValidJSONObject(raw), let data = try? JSONSerialization.data(withJSONObject: raw) else {
            throw LabError("recipe must be a JSON object")
        }
        do { return try JSONDecoder().decode(RouterRecipe.self, from: data) } catch {
            throw LabError("The recipe doesn't match the format: \(error)")
        }
    }

    private func test(_ raw: Any?, client: String) async throws -> [String: Any] {
        guard await ensureGrant(client) else { throw LabError("The person didn't allow probing the router.") }
        let recipe = try decode(raw)
        if !recipe.problems.isEmpty { return ["ok": false, "problems": recipe.problems] }
        let r = env.router()
        let password = r.password
        let adapter = RecipeAdapter(recipe, RouterConnection(kind: .recipe, host: r.host, username: r.username,
                                                             pinnedFingerprint: r.pinnedFingerprint, password: { password }))
        let secrets = context(client).secretForms
        do {
            let snap = try await adapter.snapshot()
            await adapter.logout()
            if let fp = adapter.certificateFingerprint { testedFingerprint = (r.host, fp) }
            let devices = snap.clients.filter { $0.id != .wholeHome }
            func clean(_ s: String?) -> String { s.map { Self.redact(String($0.prefix(64)), secrets: secrets) } ?? "-" }
            let total = snap.clients.first { $0.id == .wholeHome }?.reading?.counters
            return [
                "ok": !devices.isEmpty,
                "devices": devices.count,
                "devices_with_usage": devices.filter { $0.reading != nil }.count,
                "household_total": total.map { ["download": $0.download, "upload": $0.upload] } ?? NSNull(),
                "sample": devices.prefix(5).map { d in
                    ["name": clean(d.hostname), "ip": d.ipv4 ?? "-", "connection": Self.describe(d.medium), "has_usage": d.reading != nil,
                     "download": d.reading?.counters.download ?? 0, "upload": d.reading?.counters.upload ?? 0] as [String: Any]
                },
                "hint": devices.isEmpty ? "No devices came back: check `list` and `mac` paths against router_probe output." : "Looks good if these match the router's device list.",
            ]
        } catch {
            await adapter.logout()
            return ["ok": false, "error": Self.redact("\(error)", secrets: secrets)]
        }
    }

    private func save(_ raw: Any?, useNow: Bool) async throws -> String {
        let recipe = try decode(raw)
        guard recipe.problems.isEmpty else { throw LabError("Not saved: " + recipe.problems.joined(separator: "; ")) }
        // HTTPS recipes keep certificate pinning: the router's existing pin, or the certificate seen in the test.
        let r = env.router()
        let https = recipe.base.lowercased().hasPrefix("https")
        let pin = r.pinnedFingerprint ?? (testedFingerprint?.host == r.host ? testedFingerprint?.sha256 : nil)
        if https && pin == nil { throw LabError("Test the recipe first (test_router_recipe), so Bandalf can pin the router's certificate.") }
        return try await env.save(recipe, useNow, https ? pin : nil)
    }
}
