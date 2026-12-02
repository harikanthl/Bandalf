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

    private let c: RouterConnection
    private var control: (url: URL, service: String)?
    private var wrap = Wrap()

    public init(_ c: RouterConnection) { self.c = c }

    public func snapshot() async throws -> RouterSnapshot {
        if control == nil { control = try await Self.discover() }
        guard let control else { throw RouterError.unreachable("No UPnP internet gateway answered. Turn on UPnP in the router, or pick its brand.") }
        let rx = try await Self.counter(control, "GetTotalBytesReceived", "NewTotalBytesReceived")
        let tx = try await Self.counter(control, "GetTotalBytesSent", "NewTotalBytesSent")
        let now = Date()
        let total = wrap.extend(rx: rx, tx: tx)
        var clients = await c.lanClients()
        clients.append(.wholeHome(CounterReading(counters: total, at: now)))
        return RouterSnapshot(clients: clients, wan: nil, lan: nil, takenAt: now)
    }

    /// 32-bit counters → monotonic 64-bit, assuming fewer than one wrap per poll (4 GB a minute is 570 Mbit/s
    /// sustained; at that rate the occasional miss shows up as a reset, never as a huge spike).
    struct Wrap: Sendable {
        var last: (rx: UInt64, tx: UInt64)?
        var high: (rx: UInt64, tx: UInt64) = (0, 0)
        mutating func extend(rx: UInt64, tx: UInt64) -> ByteCounters {
            if let last {
                if rx < last.rx, last.rx > 3_000_000_000 { high.rx += 1 << 32 }
                if tx < last.tx, last.tx > 3_000_000_000 { high.tx += 1 << 32 }
            }
            last = (rx, tx)
            return ByteCounters(download: high.rx + rx, upload: high.tx + tx)
        }
    }

    static func counter(_ control: (url: URL, service: String), _ action: String, _ field: String) async throws -> UInt64 {
        var r = URLRequest(url: control.url, timeoutInterval: 5)
        r.httpMethod = "POST"
        r.setValue("text/xml; charset=\"utf-8\"", forHTTPHeaderField: "Content-Type")
        r.setValue("\"\(control.service)#\(action)\"", forHTTPHeaderField: "SOAPAction")
        r.httpBody = Data("""
        <?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:\(action) xmlns:u="\(control.service)"/></s:Body></s:Envelope>
        """.utf8)
        let (data, _) = try await URLSession.shared.data(for: r)
        guard let v = J.uint(FritzBoxAdapter.values(String(decoding: data, as: UTF8.self))[field]) else {
            throw RouterError.malformedResponse("\(action)")
        }
        return v
    }

    /// SSDP for an IGD, then its description, then the WANCommonInterfaceConfig control URL.
    static func discover() async throws -> (url: URL, service: String)? {
        guard let location = await ssdp() else { return nil }
        let (data, _) = try await URLSession.shared.data(from: location)
        return controlURL(String(decoding: data, as: UTF8.self), base: location)
    }

    static func controlURL(_ xml: String, base: URL) -> (url: URL, service: String)? {
        for block in xml.components(separatedBy: "<service>").dropFirst() {
            guard block.contains("WANCommonInterfaceConfig"),
                  let t = block.range(of: "<serviceType>"), let te = block.range(of: "</serviceType>"),
                  let c = block.range(of: "<controlURL>"), let ce = block.range(of: "</controlURL>") else { continue }
            let type = String(block[t.upperBound..<te.lowerBound]).trimmingCharacters(in: .whitespaces)
            let path = String(block[c.upperBound..<ce.lowerBound]).trimmingCharacters(in: .whitespaces)
            if let url = URL(string: path, relativeTo: base) { return (url.absoluteURL, type) }
        }
        return nil
    }

    /// Where the gateway's UPnP description is (nil if no IGD answers).
    public static func discoverLocation() async -> URL? { await ssdp() }

    private static func ssdp() async -> URL? {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
                guard fd >= 0 else { cont.resume(returning: nil); return }
                defer { close(fd) }
                var tv = timeval(tv_sec: 0, tv_usec: 300_000)
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                var addr = sockaddr_in()
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = in_port_t(1900).bigEndian
                inet_pton(AF_INET, "239.255.255.250", &addr.sin_addr)
                for st in ["urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"] {
                    let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: \(st)\r\n\r\n"
                    _ = msg.withCString { p in withUnsafePointer(to: &addr) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, p, strlen(p), 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
                    } }
                }
                let deadline = Date().addingTimeInterval(3)
                var buf = [UInt8](repeating: 0, count: 4096)
                while Date() < deadline {
                    let n = recv(fd, &buf, buf.count, 0)
                    guard n > 0, let text = String(bytes: buf[0..<n], encoding: .utf8) else { continue }
                    for line in text.split(whereSeparator: \.isNewline) where line.lowercased().hasPrefix("location:") {
                        if let url = URL(string: line.dropFirst(9).trimmingCharacters(in: .whitespaces)) { cont.resume(returning: url); return }
                    }
                }
                cont.resume(returning: nil)
            }
        }
    }
}
