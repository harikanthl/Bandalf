// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation

/// MikroTik RouterOS 7 through its REST API (`https://<router>/rest/…`, HTTP Basic over the www-ssl service).
///
/// - Devices: DHCP leases (`/ip/dhcp-server/lease`).
/// - Per-device bytes: Kid Control's device list (`/ip/kid-control/device`, `bytes-down` / `bytes-up`), which
///   RouterOS fills once any Kid Control profile exists. Without it devices are listed without usage.
/// - Reboot: `POST /system/reboot`.
public actor MikroTikAdapter: RouterAdapter {
    public nonisolated let displayName = "MikroTik"
    public nonisolated let capabilities: RouterCapabilities = [.listClients, .perDeviceBytes, .reboot, .dnsRead, .dnsSettings]

    private let base: URL
    private let c: RouterConnection
    private let http: RouterHTTP

    public init(_ c: RouterConnection) {
        self.c = c
        base = URL(string: c.host.hasPrefix("http") ? c.host : "https://\(c.host)")!.appending(path: "rest")
        http = RouterHTTP(pinnedFingerprint: c.pinnedFingerprint, host: c.host)
    }

    public nonisolated var certificateFingerprint: String? { http.lastSeenFingerprint }

    public func snapshot() async throws -> RouterSnapshot {
        let leases = try await http.json(try await request("ip/dhcp-server/lease"))
        let kid = try? await http.json(try await request("ip/kid-control/device"))
        return RouterSnapshot(clients: Self.merge(leases: leases, kid: kid, at: Date()), wan: nil, lan: nil, takenAt: Date())
    }

    public func reboot() async throws {
        var r = try await request("system/reboot")
        r.httpMethod = "POST"
        r.httpBody = Data("{}".utf8)
        r.setValue("application/json", forHTTPHeaderField: "Content-Type")
        _ = try await http.send(r)
    }

    /// `/system/resource`: board name and RouterOS version ("7.15.3 (stable)").
    public func deviceInfo() async throws -> RouterDeviceInfo {
        let o = try await http.json(try await request("system/resource")) as? [String: Any] ?? [:]
        guard let raw = J.string(o["version"]) else { throw RouterError.malformedResponse("system resource: no version") }
        let version = String(raw.split(separator: " ").first ?? Substring(raw))
        return RouterDeviceInfo(vendor: "MikroTik", model: J.string(o["board-name"]) ?? "RouterOS device", firmware: raw,
                                cpeBases: ["cpe:2.3:o:mikrotik:routeros"], cpeVersion: version)
    }

    /// `/ip/dns`: static `servers` take precedence over the provider's `dynamic-servers`; none = the provider's.
    public func readDNS() async throws -> RouterDNS {
        let o = try await http.json(try await request("ip/dns")) as? [String: Any] ?? [:]
        let servers = (J.string(o["servers"]) ?? "").split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        return RouterDNS(servers: servers, automatic: servers.isEmpty)
    }

    public func writeDNS(_ dns: RouterDNS) async throws {
        if let p = dns.problems.first { throw RouterError.unsupported(p) }
        var r = try await request("ip/dns/set")
        r.httpMethod = "POST"
        r.httpBody = try JSONSerialization.data(withJSONObject: ["servers": dns.automatic ? "" : dns.servers.joined(separator: ",")])
        r.setValue("application/json", forHTTPHeaderField: "Content-Type")
        _ = try await http.send(r)
    }

    private func request(_ path: String) async throws -> URLRequest {
        var r = URLRequest(url: base.appending(path: path))
        let password = try await c.password()
        r.setValue("Basic " + Data("\(c.username):\(password)".utf8).base64EncodedString(), forHTTPHeaderField: "Authorization")
        return r
    }

    static func merge(leases: Any, kid: Any?, at now: Date) -> [ClientSnapshot] {
        var byID: [DeviceID: ClientSnapshot] = [:]
        for l in (leases as? [[String: Any]]) ?? [] {
            guard let id = DeviceID(mac: J.string(l["mac-address"]) ?? J.string(l["active-mac-address"]) ?? "") else { continue }
            byID[id] = ClientSnapshot(id: id, hostname: realName(J.string(l["comment"]) ?? J.string(l["host-name"])),
                                      ipv4: J.string(l["active-address"]) ?? J.string(l["address"]))
        }
        for d in (kid as? [[String: Any]]) ?? [] {
            guard let id = DeviceID(mac: J.string(d["mac-address"]) ?? "") else { continue }
            var client = byID[id] ?? ClientSnapshot(id: id, hostname: realName(J.string(d["name"])), ipv4: J.string(d["ip-address"]))
            if let down = J.uint(d["bytes-down"]), let up = J.uint(d["bytes-up"]) {
                client.reading = CounterReading(counters: ByteCounters(download: down, upload: up), at: now)
            }
            byID[id] = client
        }
        return byID.values.sorted { $0.id < $1.id }
    }
}
