// SPDX-License-Identifier: GPL-3.0-or-later
//
// The router lab: how an AI agent teaches Bandalf a router it has no adapter for, so nobody has to keep up with
// every router by hand. Bandalf's own learner (below) runs it with the Ask Bandalf model; outside agents (Claude
// Code, Codex…) get the same four tools over MCP.
//
//   detect_router       what the gateway shows anyone on the LAN (title, server, UPnP model, answering API paths)
//   router_probe        one HTTP request to the gateway only. Needs a 10-minute grant the person approves on the
//                       Mac; refuses paths that look like they change the router; {{password}} etc. are filled in
//                       here and redacted from what the agent sees, as are session tokens.
//   test_router_recipe  runs a draft recipe against the live router and reports what it read
//   save_router_recipe  stores it (person approves) and, if asked, switches Bandalf to it
//
// A recipe is data (RouterKit.RouterRecipe): Bandalf never runs code an agent wrote.

import BandalfCore
import Foundation
import Observation
import OperatorLLM
import RouterKit

@MainActor
final class RouterLab {
    private let monitor: Monitor
    private let registry: ToolRegistry
    /// Grants, probe sessions and remembered tokens belong to the client that asked: approving the learner doesn't
    /// let another assistant probe.
    private struct Session { var until: Date; var http: RouterHTTP; var token: String? }
    private var sessions: [String: Session] = [:]
    private var pendingGrant: [String: Task<Bool, Never>] = [:]
    /// The certificate seen while a recipe was last tested (pinned when it's saved).
    private var testedFingerprint: (host: String, sha256: String)?
    private var token: String? { sessions[ToolRegistry.currentClient]?.token }

    init(monitor: Monitor, registry: ToolRegistry) {
        self.monitor = monitor
        self.registry = registry
        registry.add(tools)
    }

    private var host: String { monitor.config.host }

    private func context() -> RecipeContext {
        let c = monitor.config
        return RecipeContext(host: c.host, username: c.username,
                             password: Keychain.routerPassword(host: c.host, username: c.username) ?? "", token: token)
    }

    // MARK: Grant

    private static let grantTool = AgentTool(name: "router_probe", title: "Let an AI assistant study your router for 10 minutes",
                                             description: "It sends read requests to your router's admin pages, signed in with your router login, to learn how to list devices. Bandalf refuses anything that looks like a change and hides your password from it.",
                                             confirm: true) { _ in "" }

    private func ensureGrant() async -> Bool {
        let client = ToolRegistry.currentClient
        if let s = sessions[client], s.until > .now { return true }
        if let pending = pendingGrant[client] { return await pending.value }
        let ask = Task { [weak self] () -> Bool in
            guard let self else { return false }
            return await self.registry.approvals.ask(tool: Self.grantTool, args: ["router": self.host, "for": "10 minutes"], client: client)
        }
        pendingGrant[client] = ask
        let ok = await ask.value
        pendingGrant[client] = nil
        guard ok else { return false }
        sessions[client] = Session(until: .now.addingTimeInterval(600),
                                   http: RouterHTTP(pinnedFingerprint: monitor.config.pinnedFingerprint, timeout: 10, host: host), token: nil)
        return true
    }

    // MARK: Tools

    private var tools: [AgentTool] {
        [
            AgentTool(name: "detect_router", title: "Identify the router",
                      description: "What the network's router shows anyone on the home network (no login): page title, server, UPnP model, which known API paths answer, and whether Bandalf already has an adapter or a saved recipe for it. Start here when teaching Bandalf a router.",
                      readOnly: true) { [unowned self] _ in
                          let f = await RouterDetect.fingerprint(host: self.host)
                          let result = RouterDetect.classify(f, recipes: RecipeStore.all())
                          var out = f.summary
                          out["bandalf_knows"] = switch result {
                          case .builtIn(let k): "built-in adapter: \(k.displayName)"
                          case .recipe(let name): "saved recipe: \(name)"
                          case .upnpOnly: "only UPnP (household total); a recipe would add devices and per-device usage"
                          case .unknown: "unknown: needs a recipe"
                          }
                          out["saved_recipes"] = RecipeStore.all().map(\.name)
                          return out
                      },

            AgentTool(name: "router_probe", title: "Probe the router",
                      description: """
                      Send one HTTP request to the home router (only the router: give a path like /api/devices, not a URL). The first call asks the person to allow 10 minutes of probing. Use {{username}}, {{password}}, {{basic}} (base64 user:password), {{md5:password}}, {{sha256:password}} or {{token}} in the body or headers; Bandalf fills them in and never shows them. Set remember_token to pick a session token out of the answer (json path or header name) for later {{token}} use. Paths that look like they change the router (reboot, reset, apply, save, firmware…) are refused. Returns the status, useful headers and up to 8000 characters of the body with secrets redacted.
                      """,
                      properties: ["method": Schema.string("GET or POST (default GET).", enum: ["GET", "POST"]),
                                   "purpose": Schema.string("\"login\" when this request signs in (form posts are only allowed for signing in or JSON-RPC reads).", enum: ["read", "login"]),
                                   "path": Schema.string("Path on the router, starting with /."),
                                   "https": ["type": "boolean", "description": "Use HTTPS (default: whatever the router's home page uses)."],
                                   "body": Schema.string("Request body (template)."),
                                   "content_type": Schema.string("json or form.", enum: ["json", "form"]),
                                   "headers": ["type": "object", "description": "Extra headers (templates).", "additionalProperties": ["type": "string"]],
                                   "remember_token_json": Schema.string("Dotted JSON path of a session token in the answer to remember as {{token}}."),
                                   "remember_token_header": Schema.string("Response header holding a session token to remember as {{token}}.")],
                      required: ["path"]) { [unowned self] args in try await self.probe(args) },

            AgentTool(name: "test_router_recipe", title: "Test a router recipe",
                      description: "Run a draft recipe (JSON, the RouterRecipe format) against the live router and report what it read: device count, a few sample devices, whether usage counters and a household total came through, or the error. Needs the same 10-minute grant as router_probe. Format: {name, base: \"http://{{host}}\" or \"https://{{host}}\", match: {titleContains:[…]}, login: {request: {method, path, contentType, body, headers}, tokenFrom: json|header|cookie, tokenPath, useHeader, useFormat}, clients: {request, list (dotted path to array, or object keyed by MAC), mac (or \"$key\"), ip, name, wired, download, upload, uptime, routerPerspective}, total: {request, download, upload}, logout: request, notes}.",
                      properties: ["recipe": ["type": "object", "description": "The recipe."]], required: ["recipe"]) { [unowned self] args in
                          try await self.test(args["recipe"])
                      },

            AgentTool(name: "save_router_recipe", title: "Save a router recipe",
                      description: "Save a tested recipe so Bandalf can read this router from now on (the person approves). use_now switches Bandalf to it right away, keeping the router login already saved.",
                      properties: ["recipe": ["type": "object", "description": "The recipe."],
                                   "use_now": ["type": "boolean", "description": "Switch Bandalf to this recipe now (default true)."]],
                      required: ["recipe"], confirm: true) { [unowned self] args in
                          try await self.save(args["recipe"], useNow: (args["use_now"] as? Bool) ?? true)
                      },
        ]
    }

    // MARK: Probe

    private func probe(_ args: [String: Any]) async throws -> [String: Any] {
        guard await ensureGrant() else { throw ToolError("The person didn't allow probing the router.") }
        let client = ToolRegistry.currentClient
        guard let http = sessions[client]?.http else { throw ToolError("No probe session.") }
        let path = (args["path"] as? String ?? "/").trimmingCharacters(in: .whitespaces)
        guard path.hasPrefix("/"), !path.contains("://"), !path.contains("..") else { throw ToolError("Give a path on the router starting with /, not a URL.") }
        let method = (args["method"] as? String ?? "GET").uppercased()
        let headersIn = (args["headers"] as? [String: String]) ?? [:]
        // Reads only (RequestPolicy): path, headers and body are decoded and checked; POST only signs in or reads.
        if let why = RequestPolicy.check(method: method, path: path, body: args["body"] as? String, headers: headersIn,
                                         isLogin: (args["purpose"] as? String) == "login") {
            throw ToolError("Refused: \(why). Probing is read-only.")
        }
        let ctx = context()
        let https = (args["https"] as? Bool) ?? (monitor.config.pinnedFingerprint != nil || monitor.config.kind == .jioAirFiber)
        var comps = URLComponents()
        comps.scheme = https ? "https" : "http"
        comps.host = RouterHTTP.bareHost(host)
        let filled = ctx.fill(path, as: .path).split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        comps.percentEncodedPath = String(filled[0])
        comps.percentEncodedQuery = filled.count > 1 ? String(filled[1]) : nil
        guard let url = comps.url else { throw ToolError("Bad path.") }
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
            let (d, resp) = try await http.session.data(for: r)
            guard let h = resp as? HTTPURLResponse else { throw ToolError("Not an HTTP answer.") }
            (data, response) = (d, h)
        } catch let e as ToolError {
            throw e
        } catch {
            throw ToolError("Request failed: \(error.localizedDescription)")
        }
        if let jp = args["remember_token_json"] as? String {
            sessions[client]?.token = J(any: JSONPath.get(try? JSONSerialization.jsonObject(with: data), jp))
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
        let ctxNow = context()
        let raw = String(decoding: data.prefix(60_000), as: UTF8.self)
        // A page that echoes the password back (error pages, forms) is withheld whole: partial or re-encoded echoes
        // are too many shapes to redact reliably.
        if Self.echoesSecret(raw, ctxNow.password) {
            return ["status": response.statusCode, "headers": headers, "token_remembered": sessions[client]?.token != nil,
                    "body": "<withheld: this answer contains part of the router password>", "truncated": false]
        }
        var secrets = ctxNow.secretForms
        secrets += cookies.map(\.value).filter { $0.count >= 6 }
        let text = Self.redact(raw, secrets: secrets)
        return ["status": response.statusCode, "headers": headers, "token_remembered": sessions[client]?.token != nil,
                "body": String(text.prefix(8000)), "truncated": text.count > 8000]
    }

    /// Any 6-character run of the password, in plain, percent- or HTML-encoded form, case-insensitively.
    static func echoesSecret(_ text: String, _ password: String) -> Bool {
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
    static func redact(_ text: String, secrets: [String]) -> String {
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

    // MARK: Test & save

    private func decode(_ raw: Any?) throws -> RouterRecipe {
        guard let raw, JSONSerialization.isValidJSONObject(raw), let data = try? JSONSerialization.data(withJSONObject: raw) else {
            throw ToolError("recipe must be a JSON object")
        }
        do { return try JSONDecoder().decode(RouterRecipe.self, from: data) } catch {
            throw ToolError("The recipe doesn't match the format: \(error)")
        }
    }

    private func test(_ raw: Any?) async throws -> [String: Any] {
        guard await ensureGrant() else { throw ToolError("The person didn't allow probing the router.") }
        let recipe = try decode(raw)
        if !recipe.problems.isEmpty { return ["ok": false, "problems": recipe.problems] }
        let c = monitor.config
        let adapter = RecipeAdapter(recipe, RouterConnection(
            kind: .recipe, host: c.host, username: c.username, pinnedFingerprint: c.pinnedFingerprint,
            password: { Keychain.routerPassword(host: c.host, username: c.username) ?? "" }))
        do {
            let snap = try await adapter.snapshot()
            await adapter.logout()
            if let fp = adapter.certificateFingerprint { testedFingerprint = (c.host, fp) }
            let devices = snap.clients.filter { $0.id != .wholeHome }
            let secrets = context().secretForms
            func clean(_ s: String?) -> String { s.map { Self.redact(String($0.prefix(64)), secrets: secrets) } ?? "-" }
            let total = snap.clients.first { $0.id == .wholeHome }?.reading?.counters
            return [
                "ok": !snap.clients.isEmpty,
                "devices": devices.count,
                "devices_with_usage": devices.filter { $0.reading != nil }.count,
                "household_total": total.map { ["download": $0.download, "upload": $0.upload] } ?? NSNull(),
                "sample": devices.prefix(5).map { d in
                    ["name": clean(d.hostname), "ip": d.ipv4 ?? "-", "has_usage": d.reading != nil,
                     "download": d.reading?.counters.download ?? 0, "upload": d.reading?.counters.upload ?? 0] as [String: Any]
                },
                "hint": devices.isEmpty ? "No devices came back: check `list` and `mac` paths against router_probe output." : "Looks good if these match the router's device list.",
            ]
        } catch {
            await adapter.logout()
            return ["ok": false, "error": Self.redact("\(error)", secrets: context().secretForms)]
        }
    }

    private func save(_ raw: Any?, useNow: Bool) async throws -> String {
        let recipe = try decode(raw)
        guard recipe.problems.isEmpty else { throw ToolError("Not saved: " + recipe.problems.joined(separator: "; ")) }
        // HTTPS recipes keep certificate pinning: the router's existing pin, or the certificate seen in the test.
        let https = recipe.base.lowercased().hasPrefix("https")
        let pin = monitor.config.pinnedFingerprint ?? (testedFingerprint?.host == host ? testedFingerprint?.sha256 : nil)
        if https && pin == nil { throw ToolError("Test the recipe first (test_router_recipe), so Bandalf can pin the router's certificate.") }
        try RecipeStore.save(recipe)
        if useNow {
            var config = monitor.config
            config.kind = .recipe
            config.recipeName = recipe.name
            config.pinnedFingerprint = https ? pin : nil
            monitor.completeSetup(config, password: "")
            return "Saved \"\(recipe.name)\" and switched Bandalf to it. Devices appear within a minute."
        }
        return "Saved \"\(recipe.name)\". Bandalf will recognise this router from now on."
    }
}

private func J(any v: Any?) -> String? {
    if let s = v as? String, !s.isEmpty { return s }
    if let n = v as? NSNumber { return n.stringValue }
    return nil
}

// MARK: - The learner

/// Bandalf's own agent for teaching itself a router: the Ask Bandalf model with the lab's tools, in a loop, with
/// a log the person can watch. Saves only with their Allow.
@MainActor
@Observable
final class RouterLearner {
    enum State: Equatable { case idle, running, done(String), failed(String) }
    private(set) var state: State = .idle
    private(set) var log: [String] = []

    @ObservationIgnored private let registry: ToolRegistry
    @ObservationIgnored private let chat: ChatModel
    @ObservationIgnored private var task: Task<Void, Never>?

    init(registry: ToolRegistry, chat: ChatModel) {
        self.registry = registry
        self.chat = chat
    }

    var canRun: Bool { chat.isReady && chat.provider.wire != .appleOnDevice }

    static let prompt = """
    You are Bandalf's router learner. Goal: write a RouterRecipe so Bandalf can read this home router's device list
    (and per-device byte counters or the household total, if the router has them), then save it.

    Method:
    1. detect_router. Note the title, server, UPnP model and page_start.
    2. Find the web UI's API: fetch the login page and the JavaScript it loads (router_probe GET), look for the URLs
       it calls (e.g. /cgi-bin/…, /api/…, *.cgi, /goform/…, JSON-RPC endpoints) and how it logs in (form fields,
       hashing like md5/sha256 of the password, tokens in JSON or headers, cookies).
    3. Log in with router_probe using {{username}}/{{password}} templates (never ask for the password), remember
       the session token if there is one, then find the request that returns connected devices (MAC, IP, name) and,
       if present, byte counters. Many routers also have a WAN/traffic status request for the household total.
    4. Write the recipe, run test_router_recipe, fix paths until devices come back, then save_router_recipe.
    Rules: only read. Never try paths that change settings. Keep probes few and purposeful (under 40). If the router
    can't be read without changing settings, stop and explain. Finish with one short paragraph for the person.
    """

    func start() {
        guard state != .running, canRun else { return }
        state = .running
        log = ["Started with \(chat.provider.name) · \(chat.model)"]
        runID += 1
        let id = runID
        task = Task { await run(id) }
    }

    func stop() { task?.cancel(); runID += 1; state = .idle }

    @ObservationIgnored private var runID = 0

    private func run(_ id: Int) async {
        let names: Set<String> = ["detect_router", "router_probe", "test_router_recipe", "save_router_recipe"]
        let specs = registry.tools.filter { names.contains($0.name) }.map(ChatModel.spec)
        do {
            let (client, model) = try chat.agentClient()
            var final = ""
            try await AgentLoop.run(
                messages: [LLMMessage(.system, Self.prompt), LLMMessage(.user, "Teach Bandalf the router at \(registry.monitor.config.host).")],
                tools: specs, maxRounds: 40,
                round: { m, t in client.streamWithTools(messages: m, model: model, tools: t) },
                execute: { [weak self] call in
                    guard let self else { return "stopped" }
                    let r = await ToolRegistry.$fromOutside.withValue(true) {
                        await self.registry.call(call.name, call.arguments, client: "Bandalf router learner")
                    }
                    let detail = (call.arguments["path"] as? String).map { " \($0)" } ?? ""
                    guard id == self.runID else { return "stopped" }
                    self.log.append("\(call.name)\(detail) → \(r.ok ? "ok" : "failed: \(r.text.prefix(120))")")
                    return r.ok ? String(r.text.prefix(12_000)) : "Error: \(r.text)"
                },
                onText: { final += $0 })
            if id == runID { state = .done(final.isEmpty ? "Finished." : final) }
        } catch is CancellationError {
            if id == runID { state = .idle }
        } catch {
            if id == runID { state = .failed(ChatModel.explain(error)) }
        }
    }
}
