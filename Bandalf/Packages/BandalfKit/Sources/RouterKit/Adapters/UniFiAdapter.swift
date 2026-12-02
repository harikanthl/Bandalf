// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation

/// Ubiquiti UniFi on a UniFi OS console (UDM, UDR, UCG, UX, Cloud Key Gen2+), through the Network application's
/// local API (the one the web app uses; aiounifi documents the same endpoints).
///
/// - Login: `POST /api/auth/login`; the session is a cookie plus the `X-CSRF-Token` the console returns.
/// - Devices and bytes: `GET /proxy/network/api/s/default/stat/sta`. Wi-Fi counters are the access point's
///   (`tx_bytes` = sent to the client = its download); wired ones are the switch port's (`wired-tx_bytes`). They
///   restart when a client reconnects (`uptime` drops), which the usage math handles.
/// - Pause: `cmd/stamgr` `block-sta` / `unblock-sta`.
public actor UniFiAdapter: RouterAdapter {
    public nonisolated let displayName = "UniFi"
    public nonisolated let capabilities: RouterCapabilities = [.listClients, .perDeviceBytes, .pauseDevice, .dnsRead, .dnsSettings]

    private let base: URL
    private let c: RouterConnection
    private let http: RouterHTTP
    private var csrf: String?
    private var loggedIn = false
    private var cachedSite: String?

    public init(_ c: RouterConnection) {
        self.c = c
        base = URL(string: c.host.hasPrefix("http") ? c.host : "https://\(c.host)")!
        http = RouterHTTP(pinnedFingerprint: c.pinnedFingerprint, host: c.host)
    }

    public nonisolated var certificateFingerprint: String? { http.lastSeenFingerprint }

    public func snapshot() async throws -> RouterSnapshot {
        let json = try await authed { try await self.json(self.request("proxy/network/api/s/default/stat/sta")) }
        return RouterSnapshot(clients: Self.parseClients(json, at: Date()), wan: nil, lan: nil, takenAt: Date())
    }

    public func setPaused(_ id: DeviceID, paused: Bool) async throws {
        _ = try await authed {
            try await self.json(self.request("proxy/network/api/s/default/cmd/stamgr", body: ["cmd": paused ? "block-sta" : "unblock-sta", "mac": id.mac]))
        }
    }

    // MARK: DNS, through the official UniFi Network API (Integration API v1, Network 10.1.84+)

    /// The DNS servers the gateway's DHCP hands to devices on its gateway-managed networks:
    /// `ipv4Configuration.dhcpConfiguration.dnsServerIpAddressesOverride` (absent = chosen automatically). Needs an
    /// API key made in the console (Integrations › API Keys); the legacy session API isn't used for changes.
    public func readDNS() async throws -> RouterDNS {
        let networks = try await integrationNetworks()
        guard let first = networks.first else { throw RouterError.unsupported("This UniFi site has no gateway network with a DHCP server.") }
        return Self.dns(of: first)
    }

    public func writeDNS(_ dns: RouterDNS) async throws {
        if let p = dns.problems.first { throw RouterError.unsupported(p) }
        let networks = try await integrationNetworks()
        guard !networks.isEmpty else { throw RouterError.unsupported("This UniFi site has no gateway network with a DHCP server.") }
        let site = try await siteID()
        for network in networks {
            guard let id = J.string(network["id"]), let body = Self.updated(network, dns: dns) else { continue }
            var r = try await integration("sites/\(site)/networks/\(id)")
            r.httpMethod = "PUT"
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
            r.httpBody = try JSONSerialization.data(withJSONObject: body)
            _ = try await http.send(r)
        }
    }

    /// The PUT body: the network as read, minus the read-only fields, with the DNS override set or removed.
    static func updated(_ network: [String: Any], dns: RouterDNS) -> [String: Any]? {
        var body = network
        for readOnly in ["id", "default", "metadata"] { body.removeValue(forKey: readOnly) }
        guard var v4 = body["ipv4Configuration"] as? [String: Any], var dhcp = v4["dhcpConfiguration"] as? [String: Any],
              J.string(dhcp["mode"]) == "SERVER" else { return nil }
        if dns.automatic { dhcp.removeValue(forKey: "dnsServerIpAddressesOverride") } else { dhcp["dnsServerIpAddressesOverride"] = dns.servers }
        v4["dhcpConfiguration"] = dhcp
        body["ipv4Configuration"] = v4
        return body
    }

    static func dns(of network: [String: Any]) -> RouterDNS {
        let dhcp = (network["ipv4Configuration"] as? [String: Any])?["dhcpConfiguration"] as? [String: Any]
        let servers = (dhcp?["dnsServerIpAddressesOverride"] as? [String]) ?? []
        return RouterDNS(servers: servers, automatic: servers.isEmpty)
    }

    /// Gateway-managed networks whose DHCP server Bandalf can point at a resolver, with their full details.
    private func integrationNetworks() async throws -> [[String: Any]] {
        let site = try await siteID()
        let list = try await http.json(try await integration("sites/\(site)/networks?limit=200")) as? [String: Any]
        var out: [[String: Any]] = []
        for summary in (list?["data"] as? [[String: Any]]) ?? [] where J.string(summary["management"]) == "GATEWAY" {
            guard let id = J.string(summary["id"]),
                  let details = try await http.json(try await integration("sites/\(site)/networks/\(id)")) as? [String: Any] else { continue }
            if Self.updated(details, dns: RouterDNS(servers: [], automatic: true)) != nil { out.append(details) }
        }
        return out
    }

    /// The site this login's legacy API calls "default", else the only one.
    private func siteID() async throws -> String {
        if let cachedSite { return cachedSite }
        let o = try await http.json(try await integration("sites?limit=200")) as? [String: Any]
        let sites = (o?["data"] as? [[String: Any]]) ?? []
        guard let site = sites.first(where: { J.string($0["internalReference"]) == "default" }) ?? (sites.count == 1 ? sites.first : nil),
              let id = J.string(site["id"]) else { throw RouterError.unsupported("Couldn't tell which UniFi site to change.") }
        cachedSite = id
        return id
    }

    private func integration(_ path: String) async throws -> URLRequest {
        guard let key = await c.apiKey(), !key.isEmpty else {
            throw RouterError.unsupported("Changing DNS on UniFi needs an API key: in the UniFi console open Integrations, create an API key, and add it in Bandalf's Connection page.")
        }
        var r = URLRequest(url: URL(string: "proxy/network/integration/v1/\(path)", relativeTo: base)!)
        r.setValue(key, forHTTPHeaderField: "X-API-KEY")
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        return r
    }

    public func logout() async {
        if loggedIn { _ = try? await http.send(request("api/auth/logout", body: [:])) }
        loggedIn = false
        http.clearCookies()
    }

    private func authed<T>(_ body: () async throws -> T) async throws -> T {
        if !loggedIn { try await login() }
        do { return try await body() } catch RouterError.badCredentials {
            try await login()
            return try await body()
        }
    }

    private func login() async throws {
        let password = try await c.password()
        let (_, response) = try await http.send(request("api/auth/login", body: ["username": c.username, "password": password, "remember": false]))
        csrf = response.value(forHTTPHeaderField: "x-csrf-token") ?? response.value(forHTTPHeaderField: "x-updated-csrf-token")
        loggedIn = true
    }

    /// JSON from the console, picking up a rotated CSRF token (`X-Updated-CSRF-Token`) on the way.
    private func json(_ r: URLRequest) async throws -> Any {
        let (data, response) = try await http.send(r)
        if let rotated = response.value(forHTTPHeaderField: "x-updated-csrf-token") { csrf = rotated }
        do { return try JSONSerialization.jsonObject(with: data) } catch { throw RouterError.malformedResponse("expected JSON") }
    }

    private func request(_ path: String, body: [String: Any]? = nil) -> URLRequest {
        var r = URLRequest(url: base.appending(path: path))
        if let body {
            r.httpMethod = "POST"
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
            r.httpBody = try? JSONSerialization.data(withJSONObject: body)
        }
        if let csrf { r.setValue(csrf, forHTTPHeaderField: "X-CSRF-Token") }
        return r
    }

    static func parseClients(_ json: Any, at now: Date) -> [ClientSnapshot] {
        guard let data = (json as? [String: Any])?["data"] as? [[String: Any]] else { return [] }
        return data.compactMap { s in
            guard let id = DeviceID(mac: J.string(s["mac"]) ?? "") else { return nil }
            let wired = J.bool(s["is_wired"]) ?? false
            let down = J.uint(s[wired ? "wired-tx_bytes" : "tx_bytes"])
            let up = J.uint(s[wired ? "wired-rx_bytes" : "rx_bytes"])
            let reading = (down != nil || up != nil)
                ? CounterReading(counters: ByteCounters(download: down ?? 0, upload: up ?? 0),
                                 sessionSeconds: J.uint(s["uptime"]).map { Int($0) }, at: now)
                : nil
            let band = J.string(s["radio"]).map { $0 == "na" ? "5 GHz" : $0 == "ng" ? "2.4 GHz" : $0 == "6e" ? "6 GHz" : $0 }
            return ClientSnapshot(id: id, hostname: realName(J.string(s["name"]) ?? J.string(s["hostname"])),
                                  ipv4: J.string(s["ip"]), medium: wired ? .wired : .wifi(band: band), reading: reading)
        }
        .sorted { $0.id < $1.id }
    }
}
