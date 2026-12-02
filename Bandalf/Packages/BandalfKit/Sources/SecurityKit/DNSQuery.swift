// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Network

/// One DNS A-record question (RFC 1035) sent to a specific server over UDP. Needed to ask the router's resolver
/// itself: the system resolver may be a VPN, iCloud Private Relay or a DoH profile, and libresolv isn't exposed to
/// Swift. Recursion desired; answers with name compression handled; 3-second timeout.
public enum DNSQuery {
    public struct Answer: Sendable, Equatable {
        /// 0 = NOERROR, 3 = NXDOMAIN.
        public var rcode: Int
        public var addresses: [String]
    }

    public static func a(_ name: String, server: String, timeout: TimeInterval = 3) async -> Answer? {
        let id = UInt16.random(in: 0...UInt16.max)
        guard let packet = query(name, id: id) else { return nil }
        let data: Data? = await withCheckedContinuation { cont in
            let conn = NWConnection(host: NWEndpoint.Host(server), port: 53, using: .udp)
            let once = Once()
            let finish: @Sendable (Data?) -> Void = { d in
                guard once.claim() else { return }
                conn.cancel()
                cont.resume(returning: d)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    conn.send(content: packet, completion: .contentProcessed { if $0 != nil { finish(nil) } })
                    conn.receiveMessage { d, _, _, error in finish(error == nil ? d : nil) }
                case .failed, .cancelled: finish(nil)
                default: break
                }
            }
            conn.start(queue: .global(qos: .utility))
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { finish(nil) }
        }
        return data.flatMap { parse($0, id: id) }
    }

    static func query(_ name: String, id: UInt16) -> Data? {
        var p: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in name.split(separator: ".") {
            let bytes = Array(label.utf8)
            guard !bytes.isEmpty, bytes.count < 64 else { return nil }
            p.append(UInt8(bytes.count))
            p += bytes
        }
        p += [0, 0, 1, 0, 1]  // root, QTYPE A, QCLASS IN
        return Data(p)
    }

    static func parse(_ data: Data, id: UInt16) -> Answer? {
        let b = [UInt8](data)
        guard b.count >= 12, UInt16(b[0]) << 8 | UInt16(b[1]) == id, b[2] & 0x80 != 0 else { return nil }
        let rcode = Int(b[3] & 0x0F)
        let qd = Int(b[4]) << 8 | Int(b[5]), an = Int(b[6]) << 8 | Int(b[7])
        var i = 12
        func skipName() -> Bool {
            var hops = 0
            while i < b.count, hops < 128 {
                hops += 1
                let len = b[i]
                if len & 0xC0 == 0xC0 { i += 2; return i <= b.count }
                i += 1
                if len == 0 { return true }
                i += Int(len)
            }
            return false
        }
        for _ in 0..<min(qd, 16) { guard skipName(), i + 4 <= b.count else { return nil }; i += 4 }
        var addresses: [String] = []
        for _ in 0..<min(an, 64) {
            guard skipName(), i + 10 <= b.count else { break }
            let type = Int(b[i]) << 8 | Int(b[i + 1])
            let rdlen = Int(b[i + 8]) << 8 | Int(b[i + 9])
            i += 10
            guard i + rdlen <= b.count else { break }
            if type == 1, rdlen == 4 { addresses.append(b[i..<i + 4].map(String.init).joined(separator: ".")) }
            i += rdlen
        }
        return Answer(rcode: rcode, addresses: addresses)
    }

    private final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        func claim() -> Bool { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
    }
}
