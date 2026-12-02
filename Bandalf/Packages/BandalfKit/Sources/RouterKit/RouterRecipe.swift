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
import Network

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

        private enum CodingKeys: String, CodingKey { case method, path, contentType, body, headers }

        /// `method` may be left out (GET), as the format documents; a synthesised decoder would demand it.
        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            method = try c.decodeIfPresent(String.self, forKey: .method) ?? "GET"
            path = try c.decode(String.self, forKey: .path)
            contentType = try c.decodeIfPresent(String.self, forKey: .contentType)
            body = try c.decodeIfPresent(String.self, forKey: .body)
            headers = try c.decodeIfPresent([String: String].self, forKey: .headers)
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
        /// Field paths inside each item. `mac` may be "$key" for objects keyed by MAC. `wired` may hold a yes/no or
        /// the router's name for the link ("lan", "wifi5g", "802.11ac"…).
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
        /// Path to the household's download counter (the WAN port's received bytes).
        public var download: String
        public var upload: String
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
        if Self.baseComponents(base, host: "router.invalid") == nil {
            p.append("base must be http://{{host}} or https://{{host}} (optionally with :port): recipes only talk to the router")
        }
        if clients == nil && total == nil { p.append("needs clients, total, or both") }
        for r in [login?.request, clients?.request, total?.request, logout].compactMap({ $0 }) {
            if !r.path.hasPrefix("/") || r.path.hasPrefix("//") || r.path.contains("://") || r.path.contains("@") {
                p.append("path \(r.path) must start with a single / (no other hosts)")
            }
            let isLogin = r == login?.request || r == logout
            if let why = RequestPolicy.check(method: r.method, path: r.path, body: r.body, headers: r.headers ?? [:], isLogin: isLogin) {
                p.append("\(r.method) \(r.path): \(why)")
            }
        }
        return p
    }

    /// The base with `{{host}}` filled in, if it is exactly an http(s) origin on that host (an optional port, no user
    /// info, no path beyond "/", no query). Anything else could send requests, and the password, elsewhere.
    /// `host` may carry a port ("192.168.1.1:8080", as the person typed the router's address): it then replaces any
    /// port in the base.
    public static func baseComponents(_ base: String, host: String) -> URLComponents? {
        let (bare, port) = RouterHTTP.hostAndPort(host)
        let filled = base.replacingOccurrences(of: "{{host}}", with: bare)
        guard var c = URLComponents(string: filled), let scheme = c.scheme?.lowercased(), scheme == "http" || scheme == "https",
              c.host?.lowercased() == bare, c.user == nil, c.password == nil, c.query == nil, c.fragment == nil,
              c.path.isEmpty || c.path == "/", base.components(separatedBy: "{{").count == 2 else { return nil }
        if let port { c.port = port }
        return c
    }

    /// Kept for callers that only have text: true when `RequestPolicy` would refuse it as a GET.
    public static func looksDestructive(_ text: String) -> Bool {
        RequestPolicy.check(method: "GET", path: text, body: nil, headers: [:]) != nil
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

    public enum Encoding: Sendable { case raw, json, form, path }

    /// Fills {{…}} placeholders, escaping each value for where it lands: inside a JSON string, a form field, a URL
    /// path, or as is (headers). Unknown placeholders are left as they are.
    public func fill(_ template: String, as encoding: Encoding = .raw) -> String {
        var out = template
        for (tag, value) in substitutions(in: template) {
            out = out.replacingOccurrences(of: tag, with: Self.encode(value, encoding))
        }
        return out
    }

    static func encode(_ value: String, _ encoding: Encoding) -> String {
        switch encoding {
        case .raw: return value
        case .json:
            // The JSON string body without its quotes.
            let data = (try? JSONSerialization.data(withJSONObject: [value])) ?? Data()
            let s = String(decoding: data, as: UTF8.self)
            return s.count >= 4 ? String(s.dropFirst(2).dropLast(2)) : ""
        case .form:
            var allowed = CharacterSet.alphanumerics
            allowed.insert(charactersIn: "-._~")
            return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? ""
        case .path:
            var allowed = CharacterSet.urlPathAllowed
            allowed.remove(charactersIn: "/?#")
            return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? ""
        }
    }

    /// Every placeholder in `template` with its value.
    func substitutions(in template: String) -> [(String, String)] {
        let basic = Data("\(username):\(password)".utf8).base64EncodedString()
        let values: [String: String] = ["host": host, "username": username, "password": password, "basic": basic, "token": token ?? ""]
        var out: [(String, String)] = []
        for (k, v) in values where template.contains("{{\(k)}}") { out.append(("{{\(k)}}", v)) }
        for fn in ["md5", "sha256", "base64"] {
            for (k, v) in values where template.contains("{{\(fn):\(k)}}") { out.append(("{{\(fn):\(k)}}", Self.derive(fn, v))) }
        }
        return out
    }

    static func derive(_ fn: String, _ v: String) -> String {
        let d = Data(v.utf8)
        switch fn {
        case "md5": return Insecure.MD5.hash(data: d).map { String(format: "%02x", $0) }.joined()
        case "sha256": return SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined()
        default: return d.base64EncodedString()
        }
    }

    /// Every form a secret can take in a request or echo back (raw, encoded, hashed), for redaction.
    public var secretForms: [String] {
        var forms: [String] = []
        for v in [password, token ?? ""] where v.count >= 4 {
            forms += [v, Self.encode(v, .json), Self.encode(v, .form), Data(v.utf8).base64EncodedString(),
                      Self.derive("md5", v), Self.derive("md5", v).uppercased(), Self.derive("sha256", v), Self.derive("sha256", v).uppercased()]
        }
        if password.count >= 4 { forms.append(Data("\(username):\(password)".utf8).base64EncodedString()) }
        return Array(Set(forms)).sorted { $0.count > $1.count }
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
        http = RouterHTTP(pinnedFingerprint: c.pinnedFingerprint, host: c.host)
    }

    public nonisolated var certificateFingerprint: String? { http.lastSeenFingerprint }

    public func snapshot() async throws -> RouterSnapshot {
        let ctx = try await context()
        if recipe.login != nil, !loggedIn { try await login(ctx) }
        let now = Date()
        var clients: [ClientSnapshot] = []
        if let spec = recipe.clients {
            let json = try await fetchJSON(spec.request, ctx)
            let secrets = ctx.secretForms
            clients = Self.extract(spec, from: json, at: now).map { c in
                var c = c
                // Never keep a "name" that contains the router password in any form.
                if let h = c.hostname, secrets.contains(where: { h.contains($0) }) { c.hostname = nil }
                return c
            }
        } else {
            clients = await c.lanClients()
        }
        if let t = recipe.total, let json = try? await fetchJSON(t.request, ctx), let total = Self.total(t, from: json) {
            clients.append(.wholeHome(CounterReading(counters: total, at: now)))
        }
        return RouterSnapshot(clients: clients, wan: nil, lan: nil, takenAt: now)
    }

    public func logout() async {
        if let l = recipe.logout, let ctx = try? await context() { _ = try? await http.send(try request(l, ctx)) }
        loggedIn = false
        token = nil
        http.clearCookies()
    }

    private func context() async throws -> RecipeContext {
        RecipeContext(host: c.host, username: c.username, password: recipe.login == nil ? "" : try await c.password(), token: token)
    }

    private func login(_ ctx: RecipeContext) async throws {
        guard let l = recipe.login else { return }
        let (data, response) = try await http.send(try request(l.request, ctx))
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
            return try await http.json(try request(r, ctx))
        } catch RouterError.badCredentials where recipe.login != nil {
            loggedIn = false
            try await login(ctx)
            ctx.token = token
            return try await http.json(try request(r, ctx))
        }
    }

    func request(_ r: RouterRecipe.Request, _ ctx: RecipeContext) throws -> URLRequest {
        guard var comps = RouterRecipe.baseComponents(recipe.base, host: c.host) else {
            throw RouterError.malformedResponse("recipe base isn't an origin on the router")
        }
        let filled = ctx.fill(r.path, as: .path)
        let parts = filled.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        comps.percentEncodedPath = String(parts[0])
        comps.percentEncodedQuery = parts.count > 1 ? String(parts[1]) : nil
        guard let url = comps.url, url.host()?.lowercased() == RouterHTTP.bareHost(c.host) else {
            throw RouterError.malformedResponse("recipe path \(r.path) doesn't stay on the router")
        }
        var req = URLRequest(url: url)
        req.httpMethod = r.method.uppercased()
        if let body = r.body {
            let form = r.contentType == "form"
            req.httpBody = Data(ctx.fill(body, as: form ? .form : .json).utf8)
            req.setValue(form ? "application/x-www-form-urlencoded" : "application/json", forHTTPHeaderField: "Content-Type")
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
            let medium = spec.wired.map { Self.medium(JSONPath.get(item, $0)) } ?? .unknown
            // A recipe maps fields by name, so a wrong mapping could point "name" at a secret: names are capped and
            // IPs must be IPv4 addresses (anything else is dropped).
            let ip = spec.ip.flatMap { J.string(JSONPath.get(item, $0)) }.flatMap { IPv4Address($0) != nil ? $0 : nil }
            byID[id] = ClientSnapshot(id: id, hostname: realName(spec.name.flatMap { J.string(JSONPath.get(item, $0)) }.map { String($0.prefix(64)) }),
                                      ipv4: ip,
                                      medium: medium, reading: reading)
        }
        return byID.values.sorted { $0.id < $1.id }
    }

    /// The `wired` field: a yes/no (true, 1, "yes" = wired), or how the router names the link ("lan", "eth0",
    /// "wifi5g", "2.4G", "802.11ac"…). A name it can't place is unknown rather than a guess.
    static func medium(_ v: Any?) -> LinkMedium {
        if v is Bool || v is NSNumber { return J.bool(v).map { $0 ? .wired : .wifi(band: nil) } ?? .unknown }
        guard let s = (v as? String)?.lowercased().trimmingCharacters(in: .whitespaces), !s.isEmpty else { return .unknown }
        if ["1", "true", "yes"].contains(s) { return .wired }
        if ["0", "false", "no"].contains(s) { return .wifi(band: nil) }
        let compact = s.filter { $0.isLetter || $0.isNumber || $0 == "." }
        let wiredWords = ["lan", "eth", "ethernet", "wired", "cable", "8023", "gbe", "copper"]
        let wifiWords = ["wifi", "wlan", "wireless", "wl", "radio", "80211", "ssid"]
        let band: String? = compact.contains("6g") ? "6 GHz" : compact.contains("5g") ? "5 GHz"
            : (compact.contains("2.4") || compact.contains("24g") || compact.contains("2g")) ? "2.4 GHz" : nil
        if wifiWords.contains(where: { compact.hasPrefix($0) || compact == $0 }) || s.contains("802.11") || band != nil {
            return .wifi(band: band)
        }
        if wiredWords.contains(where: { compact.hasPrefix($0) }) || s.contains("802.3") { return .wired }
        return .unknown
    }

    /// Pure: the household total out of a total response. WAN counters are the router's view by default: what it
    /// received is the household's download.
    public static func total(_ spec: RouterRecipe.Total, from json: Any) -> ByteCounters? {
        guard let d = J.uint(JSONPath.get(json, spec.download)), let u = J.uint(JSONPath.get(json, spec.upload)) else { return nil }
        return ByteCounters(download: d, upload: u)
    }
}


/// What a recipe, or an agent's probe, may send to a router: reads only.
///
/// Not a list of bad strings to search for (those are easy to dodge with case, escapes or encoding). The request is
/// decoded first (percent-encoding, JSON escapes, JSON structure), split into words (camelCase, snake_case, dots,
/// slashes), and then:
///   - anything naming a change (reboot, reset, set…, add…, delete…, apply, save, firmware, flash…) is refused;
///   - anything that runs a command on the router (exec, shell, cmd, system call wrappers) is refused;
///   - POST is allowed only for signing in or out, or for a JSON-RPC / ubus method whose verb reads
///     (get, list, show, read, query, status, info, dump, fetch, pre-login).
public enum RequestPolicy {
    static let changeWords: Set<String> = [
        "reboot", "restart", "reset", "factory", "factoryreset", "upgrade", "sysupgrade", "firmware", "flash", "restore",
        "backup", "delete", "del", "remove", "rm", "apply", "save", "commit", "shutdown", "poweroff", "halt", "format",
        "write", "passwd", "password", "update", "enable", "disable", "toggle", "set", "add", "change", "edit", "modify",
        "create", "insert", "put", "patch", "push", "upload", "install", "uninstall", "import", "reload", "kill",
        "block", "unblock", "forward", "portforward", "rule", "wps", "pair", "unpair", "wipe", "erase", "clear", "start", "stop",
    ]
    static let execWords: Set<String> = ["exec", "execute", "shell", "sh", "bash", "cmd", "command", "run", "system", "popen", "eval", "script"]
    static let readVerbs: Set<String> = ["get", "list", "show", "read", "query", "status", "info", "dump", "fetch", "pre", "prelogin", "stat", "stats", "hints"]
    static let loginWords: Set<String> = ["login", "logon", "signin", "auth", "authenticate", "session", "token", "logout", "signout"]

    /// nil if allowed, else why not (plain words).
    public static func check(method: String, path: String, body: String?, headers: [String: String], isLogin: Bool = false) -> String? {
        let m = method.uppercased()
        guard m == "GET" || m == "POST" else { return "only GET and POST" }
        let pathWords = words(decoded(path))
        if let bad = pathWords.first(where: { changeWords.contains($0) || execWords.contains($0) }) {
            return "the path says \"\(bad)\": recipes and probes may only read"
        }
        for (k, v) in headers {
            if let bad = words(decoded(k + " " + v)).first(where: { changeWords.contains($0) || execWords.contains($0) }) {
                return "a header says \"\(bad)\""
            }
        }
        guard m == "POST" else { return nil }
        let text = decoded(body ?? "")
        let bodyWords = words(text) + jsonStrings(text).flatMap { words($0) }
        if let bad = bodyWords.first(where: { execWords.contains($0) }) { return "the body runs a command (\"\(bad)\")" }
        let loginish = isLogin || (pathWords + bodyWords).contains { loginWords.contains($0) }
        if let method = rpcMethod(text) {
            let verb = words(method).first ?? ""
            if loginWords.contains(verb) || readVerbs.contains(verb) { return nil }
            return "the method \"\(method)\" doesn't read (only get/list/show/status… or sign-in)"
        }
        if let bad = bodyWords.first(where: { changeWords.contains($0) && !loginWords.contains($0) && $0 != "password" }) {
            return "the body says \"\(bad)\""
        }
        return loginish ? nil : "POST is only for signing in or JSON-RPC reads"
    }

    /// Percent-decoding until stable, JSON unicode escapes, lowercased later by `words`.
    static func decoded(_ s: String) -> String {
        var cur = s
        for _ in 0..<3 {
            guard let next = cur.removingPercentEncoding, next != cur else { break }
            cur = next
        }
        if let data = "\"\(cur.replacingOccurrences(of: "\"", with: "\\\""))\"".data(using: .utf8),
           let unescaped = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) as? String {
            cur = unescaped
        }
        return cur
    }

    /// Words, lowercased: split on non-letters and on camelCase humps ("SetWifiConfig" → set, wifi, config).
    static func words(_ s: String) -> [String] {
        var out: [String] = []
        var current = ""
        var prevLower = false
        for ch in s {
            if ch.isLetter {
                if ch.isUppercase && prevLower && !current.isEmpty { out.append(current.lowercased()); current = "" }
                current.append(ch)
                prevLower = ch.isLowercase
            } else {
                if !current.isEmpty { out.append(current.lowercased()); current = "" }
                prevLower = false
            }
        }
        if !current.isEmpty { out.append(current.lowercased()) }
        return out
    }

    /// Every string value inside a JSON body (method names hide in params arrays for ubus).
    static func jsonStrings(_ text: String) -> [String] {
        guard let obj = try? JSONSerialization.jsonObject(with: Data(text.utf8)) else { return [] }
        var out: [String] = []
        func walk(_ v: Any) {
            if let s = v as? String { out.append(s) }
            else if let a = v as? [Any] { a.forEach(walk) }
            else if let d = v as? [String: Any] { d.forEach { out.append($0.key); walk($0.value) } }
        }
        walk(obj)
        return out
    }

    /// The JSON-RPC method; for ubus (`"method":"call"`, params [session, object, method, args]) the inner method.
    static func rpcMethod(_ text: String) -> String? {
        guard let o = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any], let method = o["method"] as? String else { return nil }
        if method == "call", let params = o["params"] as? [Any], params.count >= 3, let inner = params[2] as? String {
            if let object = params[1] as? String, words(object).contains(where: { execWords.contains($0) || $0 == "file" }) { return "\(object).\(inner)" }
            return inner
        }
        return method
    }
}
