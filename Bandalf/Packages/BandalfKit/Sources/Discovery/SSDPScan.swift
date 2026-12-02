// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// What a device says about itself in its UPnP description (smart TVs, speakers, printers, routers, cameras).
public struct UPnPDescription: Sendable, Hashable {
    public var friendlyName: String?
    public var manufacturer: String?
    public var modelName: String?
    public var deviceType: String?
}

/// SSDP discovery: one multicast `M-SEARCH ssdp:all`, every answer collected for a few seconds, then each device's
/// description XML fetched once. Read-only, LAN-only.
public enum SSDPScan {
    /// IPv4 address → what that device describes itself as.
    public static func run(listen: TimeInterval = 3) async -> [String: UPnPDescription] {
        let locations = await withCheckedContinuation { (cont: CheckedContinuation<[String: URL], Never>) in
            DispatchQueue.global(qos: .utility).async { cont.resume(returning: search(listen: listen)) }
        }
        var out: [String: UPnPDescription] = [:]
        await withTaskGroup(of: (String, UPnPDescription?).self) { group in
            for (ip, url) in locations {
                group.addTask {
                    var request = URLRequest(url: url, timeoutInterval: 3)
                    request.setValue("Bandalf", forHTTPHeaderField: "User-Agent")
                    guard let (data, _) = try? await URLSession.shared.data(for: request) else { return (ip, nil) }
                    return (ip, describe(data))
                }
            }
            for await (ip, description) in group { if let description { out[ip] = description } }
        }
        return out
    }

    /// Sender IPv4 → the first description URL it gave. Only URLs on the sender's own address are kept, so one device
    /// can't describe another.
    static func search(listen: TimeInterval) -> [String: URL] {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return [:] }
        defer { close(fd) }
        var tv = timeval(tv_sec: 0, tv_usec: 250_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(1900).bigEndian
        inet_pton(AF_INET, "239.255.255.250", &addr.sin_addr)
        let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n"
        for _ in 0..<2 {  // UDP: say it twice
            _ = msg.withCString { p in
                withUnsafePointer(to: &addr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, p, strlen(p), 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
                }
            }
        }
        var found: [String: URL] = [:]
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
            let ip = String(cString: ipBuf)
            guard found[ip] == nil, let url = location(text), url.host == ip else { continue }
            found[ip] = url
        }
        return found
    }

    static func location(_ response: String) -> URL? {
        for line in response.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: ":", maxSplits: 1)
            if parts.count == 2, parts[0].trimmingCharacters(in: .whitespaces).lowercased() == "location" {
                return URL(string: parts[1].trimmingCharacters(in: .whitespaces))
            }
        }
        return nil
    }

    /// The root device's fields from a UPnP description document.
    static func describe(_ xml: Data) -> UPnPDescription? {
        let text = String(decoding: xml.prefix(64_000), as: UTF8.self)
        func tag(_ name: String) -> String? {
            guard let open = text.range(of: "<\(name)>"), let close = text.range(of: "</\(name)>", range: open.upperBound..<text.endIndex)
            else { return nil }
            let value = text[open.upperBound..<close.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
            return value.isEmpty ? nil : String(value.prefix(80))
        }
        let d = UPnPDescription(friendlyName: tag("friendlyName"), manufacturer: tag("manufacturer"),
                                modelName: tag("modelName"), deviceType: tag("deviceType"))
        return d.friendlyName == nil && d.modelName == nil && d.manufacturer == nil ? nil : d
    }
}
