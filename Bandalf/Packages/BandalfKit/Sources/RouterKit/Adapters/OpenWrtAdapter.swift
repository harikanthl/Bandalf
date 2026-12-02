// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation

/// OpenWrt (and derivatives: GL.iNet, Turris) through rpcd's ubus JSON-RPC at `/ubus`, the API LuCI itself uses.
///
/// - Devices: `luci-rpc getHostHints` (MAC → IPv4/IPv6 addresses and hostname).
/// - Per-device bytes: nlbwmon, read the way luci-app-nlbwmon reads it (`file exec /usr/sbin/nlbw -c json -g mac`,
///   which its rpcd ACL grants). Counters are per accounting period and reset at its boundary, which the usage
///   math treats as a reset. Without nlbwmon, devices are listed without usage.
/// - Reboot: `system reboot`.
public actor OpenWrtAdapter: RouterAdapter {
    public nonisolated let displayName = "OpenWrt"
    public nonisolated let capabilities: RouterCapabilities = [.listClients, .perDeviceBytes, .reboot, .dnsRead, .dnsSettings]

    private let base: URL
    private let c: RouterConnection
    private let http: RouterHTTP
    private var sessionID: String?
    private static let anonymous = String(repeating: "0", count: 32)

    public init(_ c: RouterConnection) {
        self.c = c
        base = URL(string: c.host.hasPrefix("http") ? c.host : "http://\(c.host)")!
        http = RouterHTTP(pinnedFingerprint: c.pinnedFingerprint, host: c.host)
    }

    public nonisolated var certificateFingerprint: String? { http.lastSeenFingerprint }

    public func snapshot() async throws -> RouterSnapshot {
        let hints = try await call("luci-rpc", "getHostHints")
        var clients = Self.parseHostHints(hints)
        // nlbwmon is optional: a router without it still lists devices.
        if let exec = try? await call("file", "exec", ["command": "/usr/sbin/nlbw", "params": ["-c", "json", "-g", "mac"]]),
           let stdout = (exec as? [String: Any])?["stdout"] as? String {
            let now = Date()
            for (id, bytes) in Self.parseNlbw(stdout) {
                if let i = clients.firstIndex(where: { $0.id == id }) {
                    clients[i].reading = CounterReading(counters: bytes, at: now)
                } else {
                    clients.append(ClientSnapshot(id: id, reading: CounterReading(counters: bytes, at: now)))
                }
            }
        }
        return RouterSnapshot(clients: clients, wan: nil, lan: nil, takenAt: Date())
    }

    public func reboot() async throws { _ = try await call("system", "reboot") }

    /// `system board`: the board's model and the OpenWrt release.
    public func deviceInfo() async throws -> RouterDeviceInfo {
        let b = try await call("system", "board") as? [String: Any] ?? [:]
        let release = b["release"] as? [String: Any] ?? [:]
        guard let version = J.string(release["version"]) else { throw RouterError.malformedResponse("system board: no release version") }
        let distro = J.string(release["distribution"]) ?? "OpenWrt"
        return RouterDeviceInfo(vendor: distro, model: J.string(b["model"]) ?? J.string(b["board_name"]) ?? "router", firmware: version,
                                cpeBases: distro.lowercased() == "openwrt" ? ["cpe:2.3:o:openwrt:openwrt"] : [],
                                cpeVersion: version.lowercased().replacingOccurrences(of: "-snapshot", with: ""))
    }

    /// The WAN interface's DNS (UCI `network.wan`): dnsmasq forwards every device's lookups there. `peerdns 0` with
    /// a `dns` list overrides the provider's; no `peerdns` (or 1) takes the provider's.
    public func readDNS() async throws -> RouterDNS {
        let got = try await call("uci", "get", ["config": "network", "section": "wan"])
        let values = (got as? [String: Any])?["values"] as? [String: Any] ?? [:]
        let servers: [String] = (values["dns"] as? [String]) ?? (values["dns"] as? String).map { $0.split(separator: " ").map(String.init) } ?? []
        return RouterDNS(servers: servers, automatic: J.string(values["peerdns"]) != "0")
    }

    public func writeDNS(_ dns: RouterDNS) async throws {
        if let p = dns.problems.first { throw RouterError.unsupported(p) }
        if dns.automatic {
            _ = try await call("uci", "delete", ["config": "network", "section": "wan", "options": ["peerdns", "dns"]])
            if !dns.servers.isEmpty { _ = try await call("uci", "set", ["config": "network", "section": "wan", "values": ["dns": dns.servers]]) }
        } else {
            _ = try await call("uci", "set", ["config": "network", "section": "wan", "values": ["peerdns": "0", "dns": dns.servers]])
        }
        _ = try await call("uci", "commit", ["config": "network"])
        // netifd re-reads the config and restarts only what changed (the WAN), which rewrites dnsmasq's upstreams.
        _ = try await call("network", "reload")
    }

    public func logout() async {
        if let sessionID { _ = try? await raw(sessionID, "session", "destroy", ["ubus_rpc_session": sessionID]) }
        sessionID = nil
    }

    // MARK: ubus

    private func call(_ object: String, _ method: String, _ args: [String: Any] = [:]) async throws -> Any {
        if sessionID == nil { try await login() }
        do {
            return try await raw(sessionID!, object, method, args)
        } catch RouterError.sessionExpired {
            try await login()
            return try await raw(sessionID!, object, method, args)
        }
    }

    private func login() async throws {
        let password = try await c.password()
        let result: Any
        do {
            result = try await raw(Self.anonymous, "session", "login", ["username": c.username.isEmpty ? "root" : c.username, "password": password])
        } catch RouterError.sessionExpired {
            // rpcd refuses a wrong user name or password with "permission denied" (status 6).
            throw RouterError.badCredentials(code: "ubus", message: "user name or password refused")
        }
        guard let sid = (result as? [String: Any])?["ubus_rpc_session"] as? String else {
            throw RouterError.badCredentials(code: "ubus", message: "login refused")
        }
        sessionID = sid
    }

    private func raw(_ session: String, _ object: String, _ method: String, _ args: [String: Any]) async throws -> Any {
        var request = URLRequest(url: base.appending(path: "ubus"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "jsonrpc": "2.0", "id": 1, "method": "call", "params": [session, object, method, args],
        ])
        return try Self.unwrap(try await http.json(request))
    }

    /// `{"result":[0, data]}` → data. Status 6 = permission denied (expired or no ACL); other non-zero = error.
    static func unwrap(_ json: Any) throws -> Any {
        let o = json as? [String: Any]
        if let error = o?["error"] as? [String: Any] {
            let code = J.string(error["code"]) ?? "?"
            if code == "-32002" { throw RouterError.sessionExpired(code: code) }
            throw RouterError.rpc(code: code, message: J.string(error["message"]) ?? "")
        }
        guard let result = o?["result"] as? [Any], let status = (result.first as? NSNumber)?.intValue else {
            throw RouterError.malformedResponse("ubus result")
        }
        if status == 6 { throw RouterError.sessionExpired(code: "6") }
        if status != 0 { throw RouterError.rpc(code: "\(status)", message: "ubus status \(status)") }
        return result.count > 1 ? result[1] : [:]
    }

    static func parseHostHints(_ hints: Any) -> [ClientSnapshot] {
        guard let byMAC = hints as? [String: Any] else { return [] }
        return byMAC.compactMap { mac, value in
            guard let id = DeviceID(mac: mac), let v = value as? [String: Any] else { return nil }
            let v4 = (v["ipaddrs"] as? [String]) ?? []
            let v6 = (v["ip6addrs"] as? [String]) ?? []
            return ClientSnapshot(id: id, hostname: realName(v["name"] as? String), ipv4: v4.first, ipv6: v6)
        }
        .sorted { $0.id < $1.id }
    }

    /// nlbw JSON: `{"columns":["mac","conns","rx_bytes","rx_pkts","tx_bytes","tx_pkts"],"data":[[…]]}`.
    /// nlbwmon counts from the host's side: rx = what it received = download.
    static func parseNlbw(_ text: String) -> [DeviceID: ByteCounters] {
        guard let o = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any],
              let columns = o["columns"] as? [String], let rows = o["data"] as? [[Any]],
              let mi = columns.firstIndex(of: "mac"), let rx = columns.firstIndex(of: "rx_bytes"), let tx = columns.firstIndex(of: "tx_bytes")
        else { return [:] }
        var out: [DeviceID: ByteCounters] = [:]
        for row in rows where row.count > max(mi, rx, tx) {
            guard let id = DeviceID(mac: J.string(row[mi]) ?? "") else { continue }
            out[id, default: .zero] = out[id, default: .zero] + ByteCounters(download: J.uint(row[rx]) ?? 0, upload: J.uint(row[tx]) ?? 0)
        }
        return out
    }
}
