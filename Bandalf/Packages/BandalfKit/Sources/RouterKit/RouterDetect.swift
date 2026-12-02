// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// Works out which router the gateway is, on first run, from what it shows anyone on the LAN: its web page title and
/// HTML, the `Server` header, the HTTP auth realm, its UPnP description, and whether well-known API paths answer.
/// No login. Saved recipes are matched too, so a router an AI agent taught Bandalf is recognised the next time.
public enum RouterDetect {
    public struct Fingerprint: Sendable, Codable, Equatable {
        public var host: String
        public var title: String?
        public var server: String?
        public var realm: String?
        /// Lowercased start of the home page (first 20 KB), for markers.
        public var body: String = ""
        public var upnpManufacturer: String?
        public var upnpModel: String?
        public var https: Bool = false
        /// Well-known paths that answered (e.g. "/ubus", "/WCGI", ":49000/tr64desc.xml", "/rest").
        public var paths: [String] = []

        public init(host: String) { self.host = host }

        /// What the agent sees: everything here is public on the LAN (no credentials).
        public var summary: [String: Any] {
            var s: [String: Any] = ["host": host, "https": https, "answering_paths": paths]
            if let title { s["title"] = title }
            if let server { s["server"] = server }
            if let realm { s["auth_realm"] = realm }
            if let upnpManufacturer { s["upnp_manufacturer"] = upnpManufacturer }
            if let upnpModel { s["upnp_model"] = upnpModel }
            s["page_start"] = String(body.prefix(1500))
            return s
        }
    }

    public enum Result: Sendable, Equatable {
        case builtIn(RouterKind)
        case recipe(String)
        /// Only UPnP answered: usable for the household total; worth teaching for per-device data.
        case upnpOnly
        case unknown
    }

    /// Pure: the fingerprint against built-in rules, then saved recipes.
    public static func classify(_ f: Fingerprint, recipes: [RouterRecipe] = []) -> Result {
        let t = (f.title ?? "").lowercased(), b = f.body, s = (f.server ?? "").lowercased(), r = (f.realm ?? "").lowercased()
        let m = (f.upnpManufacturer ?? "").lowercased(), model = (f.upnpModel ?? "").lowercased()
        func any(_ words: [String], in text: String) -> Bool { words.contains { text.contains($0) } }

        if f.paths.contains("/WCGI") || any(["jiofiber", "airfiber", "jio "], in: t) || any(["reliance jio", "jio platforms"], in: m) { return .builtIn(.jioAirFiber) }
        if any(["fritz!box", "fritzbox"], in: t) || m.contains("avm") || f.paths.contains(":49000/tr64desc.xml") { return .builtIn(.fritzbox) }
        if any(["unifi os", "unifi network"], in: t) || s.contains("unifi") || any(["ubiquiti"], in: m) { return .builtIn(.unifi) }
        if any(["routeros", "mikrotik"], in: t + " " + b + " " + r) || m.contains("mikrotik") { return .builtIn(.mikrotik) }
        if f.paths.contains("/ubus") || any(["luci", "openwrt", "gl.inet", "turris"], in: t + " " + b) { return .builtIn(.openWrt) }
        if any(["asus"], in: t + " " + m + " " + r) || any(["asuswrt", "main_login.asp"], in: b) { return .builtIn(.asus) }

        for recipe in recipes {
            guard let match = recipe.match else { continue }
            var hit = false, miss = false
            func check(_ words: [String]?, _ text: String) {
                guard let words, !words.isEmpty else { return }
                if words.contains(where: { text.contains($0.lowercased()) }) { hit = true } else { miss = true }
            }
            check(match.titleContains, t)
            check(match.bodyContains, b)
            check(match.serverContains, s)
            check(match.upnpModelContains, model + " " + m)
            if hit && !miss { return .recipe(recipe.name) }
        }
        return f.upnpModel != nil || f.upnpManufacturer != nil ? .upnpOnly : .unknown
    }

    /// Looks at the gateway (a few seconds, read-only, nothing sent but plain GETs and one SSDP search).
    public static func fingerprint(host: String) async -> Fingerprint {
        var f = Fingerprint(host: host)
        let http = RouterHTTP(pinnedFingerprint: nil, timeout: 4)
        for scheme in ["http", "https"] {
            guard let url = URL(string: "\(scheme)://\(host)/"), let (data, response) = try? await http.session.data(from: url),
                  let r = response as? HTTPURLResponse else { continue }
            f.https = f.https || scheme == "https" || r.url?.scheme == "https"
            f.server = f.server ?? r.value(forHTTPHeaderField: "Server")
            if let auth = r.value(forHTTPHeaderField: "WWW-Authenticate"), let q = auth.range(of: "realm=\"") {
                f.realm = String(auth[q.upperBound...].prefix { $0 != "\"" })
            }
            let html = String(decoding: data.prefix(20_000), as: UTF8.self)
            if f.title == nil, let a = html.range(of: "<title>", options: .caseInsensitive),
               let b = html.range(of: "</title>", options: .caseInsensitive, range: a.upperBound..<html.endIndex) {
                f.title = html[a.upperBound..<b.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if f.body.isEmpty { f.body = html.lowercased() }
            if !html.isEmpty { break }
        }
        // Well-known API paths: an answer of any kind (even 401/404 with a router-shaped body) is the signal; a
        // connection refused or a generic page is not.
        async let ubus = answers(http, "http://\(host)/ubus", post: #"{"jsonrpc":"2.0","id":1,"method":"list","params":["*"]}"#)
        async let wcgi = answers(http, "https://\(host)/WCGI", post: #"{"jsonrpc":"2.0","id":1,"method":"preLogin","params":{}}"#)
        async let tr64 = answers(http, "http://\(host):49000/tr64desc.xml", post: nil)
        let (u, w, t) = await (ubus, wcgi, tr64)
        if u { f.paths.append("/ubus") }
        if w { f.paths.append("/WCGI") }
        if t { f.paths.append(":49000/tr64desc.xml") }
        if let location = await UPnPRouterAdapter.discoverLocation(),
           let (data, _) = try? await URLSession.shared.data(from: location) {
            let xml = String(decoding: data.prefix(40_000), as: UTF8.self)
            f.upnpManufacturer = tag(xml, "manufacturer")
            f.upnpModel = [tag(xml, "modelName"), tag(xml, "modelNumber")].compactMap { $0 }.joined(separator: " ").nilIfEmpty
        }
        return f
    }

    private static func answers(_ http: RouterHTTP, _ url: String, post: String?) async -> Bool {
        guard let u = URL(string: url) else { return false }
        var r = URLRequest(url: u, timeoutInterval: 3)
        if let post { r.httpMethod = "POST"; r.httpBody = Data(post.utf8); r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        guard let (data, response) = try? await http.session.data(for: r), let code = (response as? HTTPURLResponse)?.statusCode else { return false }
        let text = String(decoding: data.prefix(2000), as: UTF8.self).lowercased()
        if url.hasSuffix("tr64desc.xml") { return code == 200 && text.contains("avm") }
        return text.contains("jsonrpc") || text.contains("\"result\"")
    }

    static func tag(_ xml: String, _ name: String) -> String? {
        guard let a = xml.range(of: "<\(name)>"), let b = xml.range(of: "</\(name)>", range: a.upperBound..<xml.endIndex) else { return nil }
        let v = xml[a.upperBound..<b.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
        return v.isEmpty ? nil : v
    }
}

extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
