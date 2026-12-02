// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// Rogue DHCP detection: broadcast one DHCPDISCOVER (from a random, locally administered hardware address, so no
/// real lease changes) and list every server that offers an address. More than one server, or one that isn't the
/// router, can hand out a fake gateway or DNS and sit in the middle of every device's traffic.
///
/// macOS lets ordinary processes bind UDP 68, so this runs in the app, listening alongside the system's own DHCP
/// client without disturbing it.
public enum DHCPProbe {
    public struct Offer: Codable, Sendable, Hashable {
        public var server: String
        public var offered: String
        public var router: String?
        public var dns: [String]
    }

    static func ip(_ b: ArraySlice<UInt8>) -> String { b.map(String.init).joined(separator: ".") }

    /// A DHCPDISCOVER (RFC 2131): BOOTREQUEST, broadcast flag, magic cookie, option 53 = 1, parameter list 1/3/6.
    public static func discover(xid: UInt32, mac: [UInt8]) -> [UInt8] {
        var p = [UInt8](repeating: 0, count: 240)
        p[0] = 1; p[1] = 1; p[2] = 6
        p[4] = UInt8(xid >> 24); p[5] = UInt8(xid >> 16 & 0xff); p[6] = UInt8(xid >> 8 & 0xff); p[7] = UInt8(xid & 0xff)
        p[10] = 0x80
        for (i, b) in mac.prefix(6).enumerated() { p[28 + i] = b }
        p[236] = 99; p[237] = 130; p[238] = 83; p[239] = 99
        p += [53, 1, 1, 55, 3, 1, 3, 6, 255]
        while p.count < 300 { p.append(0) }
        return p
    }

    /// An offer for our transaction, or nil.
    public static func parseOffer(_ p: [UInt8], xid: UInt32) -> Offer? {
        guard p.count >= 240, p[0] == 2,
              UInt32(p[4]) << 24 | UInt32(p[5]) << 16 | UInt32(p[6]) << 8 | UInt32(p[7]) == xid,
              p[236...239] == [99, 130, 83, 99] else { return nil }
        var i = 240
        var type: UInt8?, server: String?, router: String?, dns: [String] = []
        while i < p.count {
            let code = p[i]
            if code == 255 { break }
            if code == 0 { i += 1; continue }
            guard i + 1 < p.count else { break }
            let len = Int(p[i + 1]), start = i + 2
            guard start + len <= p.count else { break }
            let v = p[start..<start + len]
            switch code {
            case 53: type = v.first
            case 54 where len == 4: server = ip(v)
            case 3 where len >= 4: router = ip(v.prefix(4))
            case 6: dns = stride(from: v.startIndex, to: v.endIndex - 3, by: 4).map { ip(p[$0..<$0 + 4]) }
            default: break
            }
            i = start + len
        }
        guard type == 2 else { return nil }
        return Offer(server: server ?? ip(p[20..<24]), offered: ip(p[16..<20]), router: router, dns: dns)
    }

    /// Runs the probe (needs root). Listens `seconds` for offers.
    public static func run(seconds: Double = 3) -> Result<[Offer], Error> {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return .failure(POSIXError(.EACCES)) }
        defer { close(fd) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 0, tv_usec: 250_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var local = sockaddr_in()
        local.sin_family = sa_family_t(AF_INET)
        local.sin_port = in_port_t(68).bigEndian
        local.sin_addr.s_addr = INADDR_ANY
        let bound = withUnsafePointer(to: &local) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        guard bound == 0 else { return .failure(POSIXError(POSIXErrorCode(rawValue: errno) ?? .EACCES)) }

        let xid = UInt32.random(in: 1...UInt32.max)
        var mac = (0..<6).map { _ in UInt8.random(in: 0...255) }
        mac[0] = (mac[0] & 0xFC) | 0x02  // locally administered, unicast
        let packet = discover(xid: xid, mac: mac)
        var dest = sockaddr_in()
        dest.sin_family = sa_family_t(AF_INET)
        dest.sin_port = in_port_t(67).bigEndian
        dest.sin_addr.s_addr = INADDR_BROADCAST
        for _ in 0..<2 {
            let sent = packet.withUnsafeBytes { buf in withUnsafePointer(to: &dest) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, buf.baseAddress, buf.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            } }
            if sent < 0 { return .failure(POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)) }
        }
        var offers: [String: Offer] = [:]
        let deadline = Date().addingTimeInterval(seconds)
        var buf = [UInt8](repeating: 0, count: 1500)
        while Date() < deadline {
            let n = recv(fd, &buf, buf.count, 0)
            if n > 0, let o = parseOffer(Array(buf[0..<n]), xid: xid) { offers[o.server] = o }
        }
        return .success(offers.values.sorted { $0.server < $1.server })
    }

    /// Findings for the offers seen, given the router's address. nil = inconclusive: the router's own offer never
    /// arrived, so silence from others proves nothing (a rogue server, if any, is still listed).
    public static func findings(_ offers: [Offer], router: String) -> [Finding]? {
        let rogue = offers.filter { $0.server != router }
        guard !rogue.isEmpty else { return offers.contains { $0.server == router } ? [] : nil }
        return [Finding(source: .router, rule: "dhcp.rogue", severity: .critical,
                        title: rogue.count == 1 ? "Another device is handing out network addresses" : "\(rogue.count) devices are handing out network addresses",
                        detail: "Besides your router (\(router)), \(rogue.map(\.server).joined(separator: ", ")) answered as a DHCP server. A rogue DHCP server can give devices a fake gateway or DNS and watch or redirect their traffic. Sometimes it's a mesh point or second router plugged in by mistake.",
                        fix: "Find that address in Bandalf's device list. If it's a second router, put it in access-point (bridge) mode; if you don't know it, unplug it and change your Wi-Fi password.",
                        target: rogue.map(\.server).joined(separator: ", "),
                        evidence: rogue.map { "server \($0.server) offered \($0.offered), gateway \($0.router ?? "-"), DNS \($0.dns.joined(separator: " "))" })]
    }
}
