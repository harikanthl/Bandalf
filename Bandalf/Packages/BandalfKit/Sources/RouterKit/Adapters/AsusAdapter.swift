// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation

/// ASUS routers (Asuswrt, Asuswrt-Merlin) through the HTTP endpoints the ASUS Router app uses (as documented by the
/// asusrouter library): `login.cgi` with `login_authorization` = base64("user:password") and the app's User-Agent,
/// then `appGet.cgi` hooks.
///
/// - Devices: `get_clientlist()`.
/// - Household total: `netdev(appobj)` `INTERNET_rx` / `INTERNET_tx` (hex byte counters), shown as "Whole home".
/// - Reboot: `applyapp.cgi` `action_mode=reboot`.
public actor AsusAdapter: RouterAdapter {
    public nonisolated let displayName = "ASUS"
    public nonisolated let capabilities: RouterCapabilities = [.listClients, .wanBytes, .reboot]
    static let userAgent = "asusrouter-Android-DUTUtil-1.0.0.245"

    private let base: URL
    private let c: RouterConnection
    private let http: RouterHTTP
    private var loggedIn = false

    public init(_ c: RouterConnection) {
        self.c = c
        base = URL(string: c.host.hasPrefix("http") ? c.host : "http://\(c.host)")!
        http = RouterHTTP(pinnedFingerprint: c.pinnedFingerprint, host: c.host)
    }

    public nonisolated var certificateFingerprint: String? { http.lastSeenFingerprint }

    public func snapshot() async throws -> RouterSnapshot {
        if !loggedIn { try await login() }
        var json = try? await http.json(form("appGet.cgi", "hook=get_clientlist();netdev(appobj)"))
        if json == nil || (json as? [String: Any])?["get_clientlist"] == nil {  // the session lapsed
            try await login()
            json = try await http.json(form("appGet.cgi", "hook=get_clientlist();netdev(appobj)"))
        }
        let now = Date()
        var clients = Self.parseClients(json as Any)
        if let wan = Self.parseWAN(json as Any) { clients.append(.wholeHome(CounterReading(counters: wan, at: now))) }
        return RouterSnapshot(clients: clients, wan: nil, lan: nil, takenAt: now)
    }

    /// The model and firmware from NVRAM (`productid`, `firmver`.`buildno`.`extendno`, e.g. 3.0.0.4.388.24231).
    public func deviceInfo() async throws -> RouterDeviceInfo {
        if !loggedIn { try await login() }
        let hook = "hook=nvram_get(productid);nvram_get(firmver);nvram_get(buildno);nvram_get(extendno)"
        var json = try? await http.json(form("appGet.cgi", hook)) as? [String: Any]
        if json?["productid"] == nil {
            try await login()
            json = try await http.json(form("appGet.cgi", hook)) as? [String: Any]
        }
        guard let model = J.string(json?["productid"]), let firmver = J.string(json?["firmver"]) else {
            throw RouterError.malformedResponse("no model or firmware in NVRAM")
        }
        let extend = J.string(json?["extendno"]).map { String($0.prefix { $0.isNumber }) } ?? ""
        let version = [firmver, J.string(json?["buildno"]) ?? "", extend].filter { !$0.isEmpty }.joined(separator: ".")
        return RouterDeviceInfo(vendor: "ASUS", model: model, firmware: version,
                                cpeBases: ["cpe:2.3:o:asus:\(model.lowercased())_firmware"], cpeVersion: version)
    }

    public func reboot() async throws {
        if !loggedIn { try await login() }
        _ = try await http.send(form("applyapp.cgi", "action_mode=reboot"))
    }

    public func logout() async {
        if loggedIn { _ = try? await http.send(get("Logout.asp")) }
        loggedIn = false
        http.clearCookies()
    }

    private func login() async throws {
        let password = try await c.password()
        let auth = Data("\(c.username):\(password)".utf8).base64EncodedString()
        let json = try await http.json(form("login.cgi", "login_authorization=\(auth)"))
        guard let token = (json as? [String: Any])?["asus_token"] as? String, !token.isEmpty else {
            throw RouterError.badCredentials(code: J.string((json as? [String: Any])?["error_status"]) ?? "asus", message: "login refused")
        }
        loggedIn = true
    }

    private func form(_ path: String, _ body: String) -> URLRequest {
        var r = get(path)
        r.httpMethod = "POST"
        r.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        r.httpBody = Data(body.utf8)
        return r
    }

    private func get(_ path: String) -> URLRequest {
        var r = URLRequest(url: base.appending(path: path))
        r.setValue(Self.userAgent, forHTTPHeaderField: "User-Agent")
        return r
    }

    static func parseClients(_ json: Any) -> [ClientSnapshot] {
        guard let list = (json as? [String: Any])?["get_clientlist"] as? [String: Any] else { return [] }
        return list.compactMap { mac, value in
            guard let id = DeviceID(mac: mac), let v = value as? [String: Any], J.bool(v["isOnline"]) != false else { return nil }
            let wl = J.string(v["isWL"]) ?? "0"
            let band: String? = switch wl { case "1": "2.4 GHz"; case "2", "3": "5 GHz"; case "4": "6 GHz"; default: nil }
            return ClientSnapshot(id: id, hostname: realName(J.string(v["nickName"]) ?? J.string(v["name"])), ipv4: J.string(v["ip"]),
                                  medium: wl == "0" ? .wired : .wifi(band: band))
        }
        .sorted { $0.id < $1.id }
    }

    /// WAN counters from the router's side: received = the household's download.
    static func parseWAN(_ json: Any) -> ByteCounters? {
        guard let dev = (json as? [String: Any])?["netdev"] as? [String: Any],
              let rx = J.uint(dev["INTERNET_rx"]), let tx = J.uint(dev["INTERNET_tx"]) else { return nil }
        return ByteCounters(download: rx, upload: tx)
    }
}
