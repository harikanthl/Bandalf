// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation

/// Any router that speaks UPnP IGD (most consumer routers, unless UPnP is switched off): the household's internet
/// total from `WANCommonInterfaceConfig GetTotalBytesReceived/Sent`, and the device list from the Mac's own view of
/// the LAN (ARP, Bonjour), supplied by the app. No login.
///
/// The IGD counters are 32-bit and wrap at 4 GB; this adapter extends them to 64 bits across polls (a smaller value
/// than last time = one wrap), so a wrap isn't mistaken for a reset.
public actor UPnPRouterAdapter: RouterAdapter {
    public nonisolated let displayName = "UPnP router"
    public nonisolated let capabilities: RouterCapabilities = [.listClients, .wanBytes]

    struct Control: Sendable { let url: URL; let service: String; let ipService: (url: URL, service: String)? }

    private let c: RouterConnection
    private var control: Control?
    private var wrap: Wrap
    private var inFlight: Task<RouterSnapshot, Error>?
    private let http: RouterHTTP
    private let wrapKey: String
    private let defaults: UserDefaults
    /// Tests point this at a fake gateway's description instead of searching the LAN with SSDP.
    private let location: URL?

    public init(_ c: RouterConnection) { self.init(c, location: nil, defaultsSuite: nil) }

    /// - defaultsSuite: where the counter state is kept (tests use a throwaway suite); nil = standard defaults.
    init(_ c: RouterConnection, location: URL?, defaultsSuite: String?) {
        self.c = c
        self.location = location
        let defaults = defaultsSuite.flatMap(UserDefaults.init(suiteName:)) ?? .standard
        self.defaults = defaults
        http = RouterHTTP(pinnedFingerprint: nil, timeout: 5, host: c.host)
        // The 64-bit extension survives relaunches, so a wrap that happened before doesn't look like a reset after.
        wrapKey = "upnp.wrap.\(RouterHTTP.bareHost(c.host))"
        wrap = defaults.data(forKey: wrapKey).flatMap { try? JSONDecoder().decode(Wrap.self, from: $0) } ?? Wrap()
    }

    /// One reading at a time: overlapping reads could apply an older counter after a newer one and look like a wrap.
    public func snapshot() async throws -> RouterSnapshot {
        if let inFlight { return try await inFlight.value }
        let task = Task { try await self.readOnce() }
        inFlight = task
        defer { inFlight = nil }
        return try await task.value
    }

    private func readOnce() async throws -> RouterSnapshot {
        do {
            return try await read()
        } catch {
            // miniupnpd picks a new port after a reboot: find the gateway again, once.
            control = nil
            return try await read()
        }
    }

    private func read() async throws -> RouterSnapshot {
        if control == nil {
            if let location {
                let (data, _) = try await http.send(URLRequest(url: location))
                control = Self.controls(data, base: location)
            } else {
                control = try await Self.discover(gateway: c.host)
            }
        }
        guard let control else { throw RouterError.unreachable("No UPnP internet gateway answered. Turn on UPnP in the router, or pick its brand.") }
        let rx = try await call(control.url, control.service, "GetTotalBytesReceived", "NewTotalBytesReceived")
        let tx = try await call(control.url, control.service, "GetTotalBytesSent", "NewTotalBytesSent")
        // The WAN connection's uptime tells a router reboot (counters really restarted) from a 32-bit wrap.
        var uptime: UInt64?
        if let ip = control.ipService { uptime = try? await call(ip.url, ip.service, "GetStatusInfo", "NewUptime") }
        let now = Date()
        let total = wrap.extend(rx: rx, tx: tx, uptime: uptime)
        if let data = try? JSONEncoder().encode(wrap) { defaults.set(data, forKey: wrapKey) }
        var clients = await c.lanClients()
        clients.append(.wholeHome(CounterReading(counters: total, at: now)))
        return RouterSnapshot(clients: clients, wan: nil, lan: nil, takenAt: now)
    }

    /// IGD byte counters are 32-bit and wrap at 4 GB; this keeps a 64-bit running value. A smaller reading is a wrap
    /// unless the connection's uptime also went backwards, which means the router restarted and counts from zero.
    struct Wrap: Sendable, Codable {
        var lastRx: UInt64?
        var lastTx: UInt64?
        var lastUptime: UInt64?
        var highRx: UInt64 = 0
        var highTx: UInt64 = 0

        /// A drop in a counter is a wrap, unless the connection's uptime dropped too (the router restarted and
        /// counts from zero). A redial alone (uptime drops, counters don't) changes nothing.
        mutating func extend(rx: UInt64, tx: UInt64, uptime: UInt64? = nil) -> ByteCounters {
            let restarted = uptime != nil && lastUptime != nil && uptime! < lastUptime!
            if let lastRx, rx < lastRx { if restarted { highRx = 0 } else { highRx += 1 << 32 } }
            if let lastTx, tx < lastTx { if restarted { highTx = 0 } else { highTx += 1 << 32 } }
            lastRx = rx
            lastTx = tx
            lastUptime = uptime ?? lastUptime
            return ByteCounters(download: highRx + rx, upload: highTx + tx)
        }
    }

    /// SOAP through the router-only session (no redirects off the router).
    private func call(_ url: URL, _ service: String, _ action: String, _ field: String) async throws -> UInt64 {
        var r = URLRequest(url: url, timeoutInterval: 5)
        r.httpMethod = "POST"
        r.setValue("text/xml; charset=\"utf-8\"", forHTTPHeaderField: "Content-Type")
        r.setValue("\"\(service)#\(action)\"", forHTTPHeaderField: "SOAPAction")
        r.httpBody = Data("""
        <?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:\(action) xmlns:u="\(service)"/></s:Body></s:Envelope>
        """.utf8)
        let (data, response) = try await http.send(r)
        guard response.statusCode == 200,
              let v = J.uint(FritzBoxAdapter.values(String(decoding: data, as: UTF8.self))[field]) else {
            throw RouterError.malformedResponse(action)
        }
        return v
    }

    /// The gateway's IGD description (only an answer from the gateway itself counts), then its control URLs.
    static func discover(gateway: String) async throws -> Control? {
        guard let location = await discoverLocation(gateway: gateway) else { return nil }
        let (data, _) = try await RouterHTTP(pinnedFingerprint: nil, timeout: 5, host: gateway).send(URLRequest(url: location))
        return controls(data, base: location)
    }

    /// Where the gateway's UPnP description is (nil if it doesn't answer as an Internet Gateway Device).
    public static func discoverLocation(gateway: String) async -> URL? {
        let host = RouterHTTP.bareHost(gateway)
        for st in ["urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"] {
            if let a = await SSDP.search(st).first(where: { $0.from == host }) { return a.location }
        }
        return nil
    }

    static func controls(_ data: Data, base: URL) -> Control? {
        guard let doc = XMLTree.parse(data) else { return nil }
        func find(_ type: String) -> (URL, String)? {
            for s in doc.all("service") {
                // Control URLs must be plain HTTP on the device that described itself: a description can't send
                // Bandalf's requests to another host.
                guard let t = s.value("serviceType"), t.contains(type), let path = s.value("controlURL"),
                      let url = URL(string: path, relativeTo: base)?.absoluteURL, url.scheme == "http",
                      url.host()?.lowercased() == base.host()?.lowercased() else { continue }
                return (url, t)
            }
            return nil
        }
        guard let common = find("WANCommonInterfaceConfig") else { return nil }
        let ip = find("WANIPConnection") ?? find("WANPPPConnection")
        return Control(url: common.0, service: common.1, ipService: ip.map { (url: $0.0, service: $0.1) })
    }
}
