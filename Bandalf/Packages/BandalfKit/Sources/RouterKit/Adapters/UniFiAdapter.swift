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
    public nonisolated let capabilities: RouterCapabilities = [.listClients, .perDeviceBytes, .pauseDevice]

    private let base: URL
    private let c: RouterConnection
    private let http: RouterHTTP
    private var csrf: String?
    private var loggedIn = false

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
