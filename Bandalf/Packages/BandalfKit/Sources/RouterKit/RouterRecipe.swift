// SPDX-License-Identifier: GPL-3.0-or-later
//
// Router recipes: how to read a router Bandalf has no built-in adapter for, written as data instead of code, so an
// AI agent can learn a new router and Bandalf can run what it learned without executing anything it wrote.
//
// A recipe says how to sign in (optional), which request lists devices (and their byte counters, if any), which
// request gives the household total (optional), and where each value sits in the JSON. Templates fill in
// {{host}}, {{username}}, {{password}}, {{basic}} (base64 "user:password"), {{token}} (from the login step) and
// {{md5:…}} / {{sha256:…}} / {{base64:…}} of any of those. Secrets are filled in here, never shown to the agent.

import BandalfCore
import CryptoKit
import Foundation

public struct RouterRecipe: Codable, Sendable, Hashable, Identifiable {
    public struct Request: Codable, Sendable, Hashable {
        public var method: String = "GET"
        public var path: String
        /// "json" or "form"; the body is a template.
        public var contentType: String?
        public var body: String?
        /// Extra headers (templates).
        public var headers: [String: String]?
        public init(method: String = "GET", path: String, contentType: String? = nil, body: String? = nil, headers: [String: String]? = nil) {
            self.method = method; self.path = path; self.contentType = contentType; self.body = body; self.headers = headers
        }
    }

    public struct Login: Codable, Sendable, Hashable {
        public var request: Request
        /// Where the session token is: "json" (dotted path), "header" (header name) or "cookie" (the cookie jar keeps
        /// it; nothing else to do). nil = cookies only.
        public var tokenFrom: String?
        public var tokenPath: String?
        /// How later requests carry it, e.g. header "Authorization" with "Bearer {{token}}".
        public var useHeader: String?
        public var useFormat: String?
    }

    public struct Clients: Codable, Sendable, Hashable {
        public var request: Request
        /// Dotted path to the list (an array, or an object keyed by MAC). "" = the response itself.
        public var list: String
        /// Field paths inside each item. `mac` may be "$key" for objects keyed by MAC.
        public var mac: String
        public var ip: String?
        public var name: String?
        public var wired: String?
        public var download: String?
        public var upload: String?
        public var uptime: String?
        /// True when the counters are the router's view (its transmit = the device's download): they're swapped.
        public var routerPerspective: Bool?

        public init(request: Request, list: String, mac: String, ip: String? = nil, name: String? = nil, wired: String? = nil,
                    download: String? = nil, upload: String? = nil, uptime: String? = nil, routerPerspective: Bool? = nil) {
            self.request = request; self.list = list; self.mac = mac; self.ip = ip; self.name = name; self.wired = wired
            self.download = download; self.upload = upload; self.uptime = uptime; self.routerPerspective = routerPerspective
        }
    }

    public struct Total: Codable, Sendable, Hashable {
        public var request: Request
        public var download: String
        public var upload: String
        /// True when the counters are the WAN port's view (received = household download), the usual case.
        public var routerPerspective: Bool?
    }

    public struct Match: Codable, Sendable, Hashable {
        public var titleContains: [String]?
        public var bodyContains: [String]?
        public var serverContains: [String]?
        public var upnpModelContains: [String]?
        public init(titleContains: [String]? = nil, bodyContains: [String]? = nil, serverContains: [String]? = nil, upnpModelContains: [String]? = nil) {
            self.titleContains = titleContains; self.bodyContains = bodyContains; self.serverContains = serverContains; self.upnpModelContains = upnpModelContains
        }
    }

    public var id: String { name }
    public var name: String
    /// "http://{{host}}" or "https://{{host}}" (self-signed certificates are pinned on first use).
    public var base: String
    public var match: Match?
    public var login: Login?
    public var clients: Clients?
    public var total: Total?
    public var logout: Request?
    public var notes: String?
    public var version: Int?

    public init(name: String, base: String, match: Match? = nil, login: Login? = nil, clients: Clients? = nil,
                total: Total? = nil, logout: Request? = nil, notes: String? = nil, version: Int? = 1) {
        self.name = name; self.base = base; self.match = match; self.login = login; self.clients = clients
        self.total = total; self.logout = logout; self.notes = notes; self.version = version
    }

    /// Problems that make a recipe unusable, in plain words (empty = fine).
    public var problems: [String] {
        var p: [String] = []
        if name.trimmingCharacters(in: .whitespaces).isEmpty { p.append("name is empty") }
        if !(base.hasPrefix("http://{{host}}") || base.hasPrefix("https://{{host}}")) { p.append("base must start with http://{{host}} or https://{{host}}: recipes only talk to the router") }
        if clients == nil && total == nil { p.append("needs clients, total, or both") }
        for r in [login?.request, clients?.request, total?.request, logout].compactMap({ $0 }) {
            if r.path.contains("://") || !r.path.hasPrefix("/") { p.append("path \(r.path) must start with / (no other hosts)") }
            if RouterRecipe.looksDestructive(r.path) { p.append("path \(r.path) looks like it changes the router; recipes may only read") }
        }
        return p
    }

    /// Paths a reading recipe (or an agent's probe) must never touch.
    public static func looksDestructive(_ path: String) -> Bool {
        let l = path.lowercased()
        return ["reboot", "restart", "reset", "factory", "upgrade", "firmware", "restore", "backup", "delete", "remove",
                "apply", "save", "commit", "setwifi", "set_wifi", "setpassword", "passwd", "format", "shutdown", "poweroff"]
            .contains { l.contains($0) }
    }
}

// MARK: - Templates and paths

public struct RecipeContext: Sendable {
    public var host: String
    public var username: String
    public var password: String
    public var token: String?

    public init(host: String, username: String, password: String, token: String? = nil) {
        self.host = host; self.username = username; self.password = password; self.token = token
    }

    /// Fills {{…}} placeholders. Unknown ones are left as they are.
    public func fill(_ template: String) -> String {
        var out = template
        let basic = Data("\(username):\(password)".utf8).base64EncodedString()
        let values: [String: String] = ["host": host, "username": username, "password": password, "basic": basic, "token": token ?? ""]
        for (k, v) in values { out = out.replacingOccurrences(of: "{{\(k)}}", with: v) }
        for fn in ["md5", "sha256", "base64"] {
            for (k, v) in values {
                let tag = "{{\(fn):\(k)}}"
                guard out.contains(tag) else { continue }
                let d = Data(v.utf8)
                let r: String = switch fn {
                case "md5": Insecure.MD5.hash(data: d).map { String(format: "%02x", $0) }.joined()
                case "sha256": SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined()
                default: d.base64EncodedString()
                }
                out = out.replacingOccurrences(of: tag, with: r)
            }
        }
        return out
    }
}

public enum JSONPath {
    /// `data.clients.0.mac` style lookup. "" returns the value itself.
    public static func get(_ value: Any?, _ path: String) -> Any? {
        guard !path.isEmpty else { return value }
        var cur = value
        for part in path.split(separator: ".") {
            if let i = Int(part), let a = cur as? [Any] { cur = i < a.count ? a[i] : nil }
            else if let o = cur as? [String: Any] { cur = o[String(part)] }
            else { return nil }
        }
        return cur
    }
}

// MARK: - Adapter

public actor RecipeAdapter: RouterAdapter {
    public nonisolated let displayName: String
    public nonisolated let capabilities: RouterCapabilities
    public let recipe: RouterRecipe

    private let c: RouterConnection
    private let http: RouterHTTP
    private var token: String?
    private var loggedIn = false

    public init(_ recipe: RouterRecipe, _ c: RouterConnection) {
        self.recipe = recipe
        self.c = c
        displayName = recipe.name
        var caps: RouterCapabilities = []
        if recipe.clients != nil { caps.insert(.listClients) }
        if recipe.clients?.download != nil { caps.insert(.perDeviceBytes) }
        if recipe.total != nil { caps.insert(.wanBytes) }
        capabilities = caps
        http = RouterHTTP(pinnedFingerprint: c.pinnedFingerprint)
    }

    public nonisolated var certificateFingerprint: String? { http.lastSeenFingerprint }

    public func snapshot() async throws -> RouterSnapshot {
        let ctx = try await context()
        if recipe.login != nil, !loggedIn { try await login(ctx) }
        let now = Date()
        var clients: [ClientSnapshot] = []
        if let spec = recipe.clients {
            let json = try await fetchJSON(spec.request, ctx)
            clients = Self.extract(spec, from: json, at: now)
        } else {
            clients = await c.lanClients()
        }
        if let t = recipe.total, let json = try? await fetchJSON(t.request, ctx), let total = Self.total(t, from: json) {
            clients.append(.wholeHome(CounterReading(counters: total, at: now)))
        }
        return RouterSnapshot(clients: clients, wan: nil, lan: nil, takenAt: now)
    }

    public func logout() async {
        if let l = recipe.logout, let ctx = try? await context() { _ = try? await http.send(request(l, ctx)) }
        loggedIn = false
        token = nil
        http.clearCookies()
    }

    private func context() async throws -> RecipeContext {
        RecipeContext(host: c.host, username: c.username, password: recipe.login == nil ? "" : try await c.password(), token: token)
    }

    private func login(_ ctx: RecipeContext) async throws {
        guard let l = recipe.login else { return }
        let (data, response) = try await http.send(request(l.request, ctx))
        switch l.tokenFrom {
        case "json":
            let json = try? JSONSerialization.jsonObject(with: data)
            token = J.string(JSONPath.get(json, l.tokenPath ?? ""))
            if token == nil { throw RouterError.badCredentials(code: "recipe", message: "no token in the login answer") }
        case "header":
            token = response.value(forHTTPHeaderField: l.tokenPath ?? "")
            if token == nil { throw RouterError.badCredentials(code: "recipe", message: "no token header") }
        default:
            break
        }
        loggedIn = true
    }

    private func fetchJSON(_ r: RouterRecipe.Request, _ ctx: RecipeContext) async throws -> Any {
        var ctx = ctx
        ctx.token = token
        do {
            return try await http.json(request(r, ctx))
        } catch RouterError.badCredentials where recipe.login != nil {
            loggedIn = false
            try await login(ctx)
            ctx.token = token
            return try await http.json(request(r, ctx))
        }
    }

    func request(_ r: RouterRecipe.Request, _ ctx: RecipeContext) -> URLRequest {
        let base = ctx.fill(recipe.base).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        var req = URLRequest(url: URL(string: base + ctx.fill(r.path))!)
        req.httpMethod = r.method.uppercased()
        if let body = r.body {
            req.httpBody = Data(ctx.fill(body).utf8)
            req.setValue(r.contentType == "form" ? "application/x-www-form-urlencoded" : "application/json", forHTTPHeaderField: "Content-Type")
        }
        for (k, v) in r.headers ?? [:] { req.setValue(ctx.fill(v), forHTTPHeaderField: k) }
        if let header = recipe.login?.useHeader, let token = ctx.token {
            req.setValue(RecipeContext(host: ctx.host, username: ctx.username, password: "", token: token).fill(recipe.login?.useFormat ?? "{{token}}"), forHTTPHeaderField: header)
        }
        return req
    }

    /// Pure: devices out of a clients response.
    public static func extract(_ spec: RouterRecipe.Clients, from json: Any, at now: Date) -> [ClientSnapshot] {
        let list = JSONPath.get(json, spec.list)
        var items: [(key: String?, value: [String: Any])] = []
        if let a = list as? [[String: Any]] { items = a.map { (nil, $0) } }
        else if let o = list as? [String: Any] { items = o.compactMap { k, v in (v as? [String: Any]).map { (k, $0) } } }
        var byID: [DeviceID: ClientSnapshot] = [:]
        for (key, item) in items {
            let macText = spec.mac == "$key" ? key : J.string(JSONPath.get(item, spec.mac))
            guard let id = DeviceID(mac: macText ?? "") else { continue }
            var reading: CounterReading?
            if let dp = spec.download, let up = spec.upload,
               let d = J.uint(JSONPath.get(item, dp)), let u = J.uint(JSONPath.get(item, up)) {
                let counters = spec.routerPerspective == true ? ByteCounters(download: u, upload: d) : ByteCounters(download: d, upload: u)
                reading = CounterReading(counters: counters, sessionSeconds: spec.uptime.flatMap { J.uint(JSONPath.get(item, $0)) }.map { Int($0) }, at: now)
            }
            let wired = spec.wired.flatMap { J.bool(JSONPath.get(item, $0)) }
            byID[id] = ClientSnapshot(id: id, hostname: realName(spec.name.flatMap { J.string(JSONPath.get(item, $0)) }),
                                      ipv4: spec.ip.flatMap { J.string(JSONPath.get(item, $0)) },
                                      medium: wired.map { $0 ? .wired : .wifi(band: nil) } ?? .unknown, reading: reading)
        }
        return byID.values.sorted { $0.id < $1.id }
    }

    /// Pure: the household total out of a total response. WAN counters are the router's view by default: what it
    /// received is the household's download.
    public static func total(_ spec: RouterRecipe.Total, from json: Any) -> ByteCounters? {
        guard let d = J.uint(JSONPath.get(json, spec.download)), let u = J.uint(JSONPath.get(json, spec.upload)) else { return nil }
        return ByteCounters(download: d, upload: u)
    }
}
