// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// One SSDP (UPnP discovery) search: a multicast M-SEARCH, then every unicast answer for a few seconds. The single
/// implementation behind LAN discovery, the UPnP router adapter, router detection and the UPnP security audit.
public enum SSDP {
    public struct Answer: Sendable, Hashable {
        /// IPv4 address the answer came from.
        public let from: String
        /// Its LOCATION (description URL). Only answers whose LOCATION is on their own address are kept, so one device
        /// can't describe another.
        public let location: URL
        public let st: String?
        public let server: String?
    }

    public static func search(_ st: String = "ssdp:all", listen: TimeInterval = 3) async -> [Answer] {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async { cont.resume(returning: run(st, listen: listen)) }
        }
    }

    /// Header value from an HTTP-style SSDP answer, case-insensitively.
    public static func header(_ name: String, in text: String) -> String? {
        for line in text.split(whereSeparator: \.isNewline) {
            guard let colon = line.firstIndex(of: ":") else { continue }
            if line[..<colon].trimmingCharacters(in: .whitespaces).caseInsensitiveCompare(name) == .orderedSame {
                return line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    private static func run(_ st: String, listen: TimeInterval) -> [Answer] {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return [] }
        defer { close(fd) }
        var tv = timeval(tv_sec: 0, tv_usec: 250_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var ttl: UInt8 = 2
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, socklen_t(MemoryLayout<UInt8>.size))
        var group = sockaddr_in()
        group.sin_family = sa_family_t(AF_INET)
        group.sin_port = in_port_t(1900).bigEndian
        inet_pton(AF_INET, "239.255.255.250", &group.sin_addr)
        let message = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: \(st)\r\n\r\n"
        for _ in 0..<2 {  // UDP: say it twice
            _ = message.withCString { p in withUnsafePointer(to: &group) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, p, strlen(p), 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            } }
        }
        var seen: [String: Answer] = [:]
        let deadline = Date().addingTimeInterval(listen)
        var buf = [UInt8](repeating: 0, count: 4096)
        while Date() < deadline {
            var from = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &from) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &len) }
            }
            guard n > 0, let text = String(bytes: buf[0..<n], encoding: .utf8) else { continue }
            var ipBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            inet_ntop(AF_INET, &from.sin_addr, &ipBuf, socklen_t(INET_ADDRSTRLEN))
            let ip = String(decoding: ipBuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            guard let loc = header("LOCATION", in: text).flatMap(URL.init(string:)), loc.host() == ip else { continue }
            let key = "\(ip)|\(loc.absoluteString)"
            if seen[key] == nil { seen[key] = Answer(from: ip, location: loc, st: header("ST", in: text), server: header("SERVER", in: text)) }
        }
        return Array(seen.values)
    }
}
