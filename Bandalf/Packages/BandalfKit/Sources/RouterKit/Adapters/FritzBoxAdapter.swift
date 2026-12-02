// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation

/// AVM FRITZ!Box through TR-064 (SOAP on port 49000, HTTP Digest login), AVM's documented API for apps
/// (fritzconnection uses the same services).
///
/// - Devices: `Hosts:1 X_AVM-DE_GetHostListPath`, then the XML host list it points to.
/// - Household total: `WANCommonInterfaceConfig:1 GetAddonInfos` 64-bit byte counters (the 32-bit ones wrap at 4 GB).
///   The FRITZ!Box doesn't count per device over TR-064, so the total appears as "Whole home".
/// - Pause: `X_AVM-DE_HostFilter:1 DisallowWANAccessByIP` (by the device's current IPv4).
/// - Reboot: `DeviceConfig:1 Reboot`.
public actor FritzBoxAdapter: RouterAdapter {
    public nonisolated let displayName = "FRITZ!Box"
    public nonisolated let capabilities: RouterCapabilities = [.listClients, .wanBytes, .pauseDevice, .reboot]

    private let base: URL
    private let c: RouterConnection
    private let http: RouterHTTP
    private var ipByID: [DeviceID: String] = [:]
    private var credentialSet = false

    public init(_ c: RouterConnection) {
        self.c = c
        http = RouterHTTP(pinnedFingerprint: nil, host: c.host)
        let host = c.host.replacingOccurrences(of: "http://", with: "").replacingOccurrences(of: "https://", with: "")
        base = URL(string: "http://\(host.contains(":") ? host : host + ":49000")")!
    }

    public func snapshot() async throws -> RouterSnapshot {
        try await ensureCredential()
        let path = try await soap("hosts", "urn:dslforum-org:service:Hosts:1", "X_AVM-DE_GetHostListPath")["NewX_AVM-DE_HostListPath"]
        guard let path, let url = URL(string: path, relativeTo: base) else { throw RouterError.malformedResponse("host list path") }
        let (xml, _) = try await http.send(URLRequest(url: url))
        var clients = Self.parseHostList(String(decoding: xml, as: UTF8.self))
        ipByID = Dictionary(clients.compactMap { c in c.ipv4.map { (c.id, $0) } }, uniquingKeysWith: { a, _ in a })
        let now = Date()
        if let wan = try? await soap("wancommonifconfig1", "urn:dslforum-org:service:WANCommonInterfaceConfig:1", "GetAddonInfos"),
           let rx = J.uint(wan["NewX_AVM_DE_TotalBytesReceived64"]), let tx = J.uint(wan["NewX_AVM_DE_TotalBytesSent64"]) {
            clients.append(.wholeHome(CounterReading(counters: ByteCounters(download: rx, upload: tx), at: now)))
        }
        return RouterSnapshot(clients: clients, wan: nil, lan: nil, takenAt: now)
    }

    public func setPaused(_ id: DeviceID, paused: Bool) async throws {
        try await ensureCredential()
        guard let ip = ipByID[id] else { throw RouterError.unsupported("The FRITZ!Box pauses devices by address, and this one has none right now.") }
        _ = try await soap("x_hostfilter", "urn:dslforum-org:service:X_AVM-DE_HostFilter:1", "DisallowWANAccessByIP",
                           ["NewIPv4Address": ip, "NewDisallow": paused ? "1" : "0"])
    }

    public func reboot() async throws {
        try await ensureCredential()
        _ = try await soap("deviceconfig", "urn:dslforum-org:service:DeviceConfig:1", "Reboot")
    }

    private func ensureCredential() async throws {
        guard !credentialSet else { return }
        http.setCredential(user: c.username, password: try await c.password())
        credentialSet = true
    }

    private func soap(_ control: String, _ service: String, _ action: String, _ args: [String: String] = [:]) async throws -> [String: String] {
        var r = URLRequest(url: base.appending(path: "upnp/control/\(control)"))
        r.httpMethod = "POST"
        r.setValue("text/xml; charset=\"utf-8\"", forHTTPHeaderField: "Content-Type")
        r.setValue("\(service)#\(action)", forHTTPHeaderField: "SOAPAction")
        let inner = args.map { "<\($0.key)>\(Self.escape($0.value))</\($0.key)>" }.joined()
        r.httpBody = Data("""
        <?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:\(action) xmlns:u="\(service)">\(inner)</u:\(action)></s:Body></s:Envelope>
        """.utf8)
        let (data, response) = try await http.send(r)
        if response.statusCode >= 500 { throw RouterError.rpc(code: "\(response.statusCode)", message: "\(action) failed") }
        return Self.values(String(decoding: data, as: UTF8.self))
    }

    static func escape(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
    }

    /// The output arguments (`New…` elements) of a SOAP response.
    static func values(_ xml: String) -> [String: String] {
        guard let doc = XMLTree.parse(Data(xml.utf8)), let body = doc.first("Body") else { return [:] }
        var out: [String: String] = [:]
        func walk(_ n: XMLTree.Node) {
            if n.name.hasPrefix("New"), n.children.isEmpty { out[n.name] = n.text.trimmingCharacters(in: .whitespacesAndNewlines) }
            n.children.forEach(walk)
        }
        walk(body)
        return out
    }

    /// The `devicehostlist.lua` XML: active devices only.
    static func parseHostList(_ xml: String) -> [ClientSnapshot] {
        guard let doc = XMLTree.parse(Data(xml.utf8)) else { return [] }
        return doc.all("Item").compactMap { item in
            guard let id = DeviceID(mac: item.value("MACAddress") ?? ""), item.value("Active") == "1" else { return nil }
            let type = item.value("InterfaceType") ?? ""
            return ClientSnapshot(id: id, hostname: realName(item.value("HostName")), ipv4: item.value("IPAddress"),
                                  medium: type.contains("802.11") ? .wifi(band: nil) : type == "Ethernet" ? .wired : .unknown)
        }
    }
}
