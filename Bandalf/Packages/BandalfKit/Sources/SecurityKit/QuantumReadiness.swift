// SPDX-License-Identifier: GPL-3.0-or-later
//
// Quantum readiness of the services on the user's own devices.
//
// Why it matters: traffic recorded today could be decrypted once large quantum computers exist ("harvest now,
// decrypt later"). The fix is hybrid post-quantum key exchange: X25519MLKEM768 for TLS (RFC 10024, FIPS 203 ML-KEM)
// and mlkem768x25519 / sntrup761x25519 for SSH (OpenSSH 9.0+, default since 10.0).
//
// How we test, with no post-quantum crypto needed on our side:
//  • SSH: the server announces its key-exchange algorithms in plaintext (KEXINIT) right after the version banner.
//  • TLS: we prefer X25519MLKEM768 in supported_groups but only send an X25519 key share. A server that supports the
//    hybrid answers with a HelloRetryRequest selecting it; one that doesn't proceeds with X25519 (or TLS 1.2).

import Foundation

public enum QuantumReadiness {
    public static let tlsHybridGroup: UInt16 = 0x11EC   // X25519MLKEM768
    public static let pqSSHKex = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"]

    // MARK: SSH

    public struct SSHResult: Sendable, Hashable {
        public let banner: String
        public let kex: [String]
        public var postQuantum: [String] { kex.filter { pqSSHKex.contains($0) } }
    }

    /// Parse the server's first binary packet (SSH_MSG_KEXINIT) and return the kex_algorithms name-list.
    public static func parseKexInit(_ packet: [UInt8]) -> [String]? {
        // uint32 packet_length, byte padding_length, payload: byte 20, 16-byte cookie, name-list kex_algorithms…
        guard packet.count >= 26, packet[5] == 20 else { return nil }
        let i = 6 + 16
        guard packet.count >= i + 4 else { return nil }
        let len = Int(packet[i]) << 24 | Int(packet[i + 1]) << 16 | Int(packet[i + 2]) << 8 | Int(packet[i + 3])
        guard len > 0, packet.count >= i + 4 + len, let list = String(bytes: packet[(i + 4)..<(i + 4 + len)], encoding: .ascii) else { return nil }
        return list.split(separator: ",").map(String.init)
    }

    public static func sshFinding(host: String, label: String?, result: SSHResult, at time: Date = .now) -> Finding {
        let who = label.map { "\($0) (\(host))" } ?? host
        let pq = result.postQuantum
        return Finding(
            source: .quantum, rule: "pq.ssh", severity: pq.isEmpty ? .low : .info,
            title: pq.isEmpty ? "SSH on \(who) isn't quantum-ready" : "SSH on \(who) is quantum-ready",
            detail: pq.isEmpty
                ? "Its key exchange uses only classical algorithms. Someone recording your SSH sessions today could decrypt them once large quantum computers exist. Low risk inside a home, but a sign of old software."
                : "It offers hybrid post-quantum key exchange (\(pq[0])), so recorded sessions stay safe against future quantum computers.",
            fix: pq.isEmpty ? "Update the device's firmware (OpenSSH 9.0+ supports post-quantum key exchange; 10.0+ uses it by default)." : nil,
            target: "\(host):22",
            evidence: [result.banner, "Key exchange: " + result.kex.prefix(6).joined(separator: ", ")],
            foundAt: time)
    }

    // MARK: TLS

    public enum TLSOutcome: Sendable, Hashable {
        case hybridPostQuantum          // server asked for / chose X25519MLKEM768
        case tls13Classical(group: UInt16)
        case tls12Only
        case noTLS(String)
    }

    /// A TLS 1.3 (+1.2 fallback) ClientHello that prefers X25519MLKEM768 but carries only an X25519 key share.
    public static func clientHello(random: [UInt8], sessionID: [UInt8], x25519Share: [UInt8], serverName: String?) -> [UInt8] {
        func u16(_ v: Int) -> [UInt8] { [UInt8(v >> 8 & 0xFF), UInt8(v & 0xFF)] }
        func ext(_ type: Int, _ body: [UInt8]) -> [UInt8] { u16(type) + u16(body.count) + body }

        let groups: [UInt16] = [tlsHybridGroup, 0x001D, 0x0017, 0x0018]
        var exts: [UInt8] = []
        if let name = serverName, Self.isHostname(name) {
            let n = Array(name.utf8)
            exts += ext(0x0000, u16(n.count + 3) + [0] + u16(n.count) + n)
        }
        exts += ext(0x000A, u16(groups.count * 2) + groups.flatMap { u16(Int($0)) })          // supported_groups
        exts += ext(0x000B, [1, 0])                                                         // ec_point_formats
        let sigs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201]
        exts += ext(0x000D, u16(sigs.count * 2) + sigs.flatMap(u16))                        // signature_algorithms
        exts += ext(0x002B, [4, 0x03, 0x04, 0x03, 0x03])                                    // supported_versions 1.3, 1.2
        exts += ext(0x002D, [1, 1])                                                         // psk_key_exchange_modes
        let share = u16(0x001D) + u16(x25519Share.count) + x25519Share
        exts += ext(0x0033, u16(share.count) + share)                                       // key_share: X25519 only

        let suites = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8]
        var body: [UInt8] = [0x03, 0x03] + random + [UInt8(sessionID.count)] + sessionID
        body += u16(suites.count * 2) + suites.flatMap(u16) + [1, 0]
        body += u16(exts.count) + exts
        let handshake: [UInt8] = [0x01, UInt8(body.count >> 16 & 0xFF), UInt8(body.count >> 8 & 0xFF), UInt8(body.count & 0xFF)] + body
        return [0x16, 0x03, 0x01] + u16(handshake.count) + handshake
    }

    static let helloRetryRandom: [UInt8] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ]

    /// Classify the server's first flight (ServerHello or HelloRetryRequest, or an alert).
    public static func classify(serverFlight b: [UInt8]) -> TLSOutcome {
        guard b.count >= 5 else { return .noTLS("no response") }
        if b[0] == 0x15 { return .noTLS("TLS alert \(b.count >= 7 ? Int(b[6]) : -1)") }
        guard b[0] == 0x16, b.count >= 9, b[5] == 0x02 else { return .noTLS("not a TLS server") }
        var i = 9                         // record(5) + handshake type(1) + length(3)
        guard b.count >= i + 2 + 32 + 1 else { return .noTLS("short ServerHello") }
        i += 2                            // legacy_version
        let random = Array(b[i..<(i + 32)]); i += 32
        let isHRR = random == helloRetryRandom
        let sidLen = Int(b[i]); i += 1 + sidLen
        guard b.count >= i + 3 else { return .noTLS("short ServerHello") }
        i += 3                            // cipher suite + compression
        guard b.count >= i + 2 else { return .tls12Only } // no extensions: TLS 1.2
        let extEnd = min(b.count, i + 2 + (Int(b[i]) << 8 | Int(b[i + 1]))); i += 2
        var version13 = false
        var group: UInt16?
        while i + 4 <= extEnd {
            let type = Int(b[i]) << 8 | Int(b[i + 1]), len = Int(b[i + 2]) << 8 | Int(b[i + 3])
            let start = i + 4
            guard start + len <= extEnd else { break }
            if type == 0x002B, len >= 2 { version13 = b[start] == 0x03 && b[start + 1] == 0x04 }
            if type == 0x0033, len >= 2 { group = UInt16(b[start]) << 8 | UInt16(b[start + 1]) }
            i = start + len
        }
        guard version13 || isHRR else { return .tls12Only }
        if group == tlsHybridGroup { return .hybridPostQuantum }
        return .tls13Classical(group: group ?? 0)
    }

    public static func tlsFinding(host: String, port: Int, label: String?, outcome: TLSOutcome, at time: Date = .now) -> Finding? {
        let who = label.map { "\($0) (\(host))" } ?? host
        let t: (title: String, detail: String, sev: Severity, fix: String?)
        switch outcome {
        case .hybridPostQuantum:
            t = ("Admin page on \(who):\(port) is quantum-ready",
                 "It negotiates hybrid post-quantum TLS (X25519MLKEM768), so recorded sessions stay safe against future quantum computers.", .info, nil)
        case .tls13Classical:
            t = ("Admin page on \(who):\(port) isn't quantum-ready",
                 "It uses modern TLS 1.3 but only classical key exchange. Recorded admin sessions could be decrypted by a future quantum computer. Low risk at home.",
                 .low, "Look for a firmware update; newer TLS libraries (OpenSSL 3.5+, BoringSSL, AWS-LC) support X25519MLKEM768.")
        case .tls12Only:
            t = ("Admin page on \(who):\(port) uses old TLS 1.2",
                 "It doesn't support TLS 1.3, so it can't use post-quantum key exchange and misses other modern protections.",
                 .low, "Update the device's firmware; if none exists, only manage it from inside your home network.")
        case .noTLS:
            return nil
        }
        return Finding(source: .quantum, rule: "pq.tls.\(port)", severity: t.sev, title: t.title, detail: t.detail, fix: t.fix,
                       target: "\(host):\(port)", foundAt: time)
    }

    static func isHostname(_ s: String) -> Bool {
        !s.isEmpty && s.contains(where: \.isLetter) && !s.contains(":")
    }

    // MARK: Network (macOS hub)

    #if os(macOS)
    public static func probeSSH(host: String, port: UInt16 = 22, timeout: TimeInterval = 4) async -> SSHResult? {
        await RawTCP.exchange(host: host, port: port, timeout: timeout) { io in
            guard let bannerLine = io.readLine(max: 255), bannerLine.hasPrefix("SSH-") else { return nil }
            io.write(Array("SSH-2.0-Bandalf_0.1\r\n".utf8))
            guard let head = io.read(exactly: 5) else { return nil }
            let len = Int(head[0]) << 24 | Int(head[1]) << 16 | Int(head[2]) << 8 | Int(head[3])
            guard len > 0, len < 35_000, let rest = io.read(exactly: len - 1) else { return nil }
            guard let kex = parseKexInit(head + rest) else { return nil }
            return SSHResult(banner: bannerLine.trimmingCharacters(in: .whitespacesAndNewlines), kex: kex)
        }
    }

    public static func probeTLS(host: String, port: UInt16, timeout: TimeInterval = 4) async -> TLSOutcome {
        let hello = clientHello(random: (0..<32).map { _ in UInt8.random(in: 0...255) },
                                sessionID: (0..<32).map { _ in UInt8.random(in: 0...255) },
                                x25519Share: (0..<32).map { _ in UInt8.random(in: 0...255) },
                                serverName: host)
        return await RawTCP.exchange(host: host, port: port, timeout: timeout) { io -> TLSOutcome in
            io.write(hello)
            guard let head = io.read(exactly: 5) else { return .noTLS("no response") }
            let len = Int(head[3]) << 8 | Int(head[4])
            let body = io.read(exactly: min(len, 16_384)) ?? []
            return classify(serverFlight: head + body)
        } ?? .noTLS("unreachable")
    }
    #endif
}

#if os(macOS)
/// Minimal blocking TCP client for protocol probes (runs off the main thread, hard timeouts).
enum RawTCP {
    final class IO {
        let fd: Int32
        private var buffer: [UInt8] = []
        init(fd: Int32) { self.fd = fd }

        func write(_ bytes: [UInt8]) { _ = bytes.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) } }

        private func fill() -> Bool {
            var chunk = [UInt8](repeating: 0, count: 4096)
            let n = recv(fd, &chunk, chunk.count, 0)
            guard n > 0 else { return false }
            buffer += chunk[0..<n]
            return true
        }

        func read(exactly n: Int) -> [UInt8]? {
            while buffer.count < n { guard fill() else { return nil } }
            defer { buffer.removeFirst(n) }
            return Array(buffer[0..<n])
        }

        func readLine(max: Int) -> String? {
            while true {
                if let nl = buffer.firstIndex(of: 0x0A) {
                    let line = String(decoding: buffer[0...nl], as: UTF8.self)
                    buffer.removeFirst(nl + 1)
                    if line.hasPrefix("SSH-") { return line } else { continue } // skip pre-banner lines
                }
                guard buffer.count < max * 4, fill() else { return nil }
            }
        }
    }

    static func exchange<T: Sendable>(host: String, port: UInt16, timeout: TimeInterval, _ body: @escaping @Sendable (IO) -> T?) async -> T? {
        await withCheckedContinuation { (cont: CheckedContinuation<T?, Never>) in
            DispatchQueue.global(qos: .utility).async {
                var hints = addrinfo(ai_flags: 0, ai_family: AF_UNSPEC, ai_socktype: SOCK_STREAM, ai_protocol: 0,
                                     ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
                var res: UnsafeMutablePointer<addrinfo>?
                guard getaddrinfo(host, String(port), &hints, &res) == 0, let ai = res else { cont.resume(returning: nil); return }
                defer { freeaddrinfo(res) }
                let fd = socket(ai.pointee.ai_family, ai.pointee.ai_socktype, ai.pointee.ai_protocol)
                guard fd >= 0 else { cont.resume(returning: nil); return }
                defer { close(fd) }
                var tv = timeval(tv_sec: Int(timeout), tv_usec: 0)
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                var one: Int32 = 1
                setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
                // Non-blocking connect with timeout.
                let flags = fcntl(fd, F_GETFL, 0)
                _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
                if connect(fd, ai.pointee.ai_addr, ai.pointee.ai_addrlen) != 0 && errno != EINPROGRESS { cont.resume(returning: nil); return }
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                guard poll(&pfd, 1, Int32(timeout * 1000)) == 1 else { cont.resume(returning: nil); return }
                var err: Int32 = 0
                var errLen = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errLen)
                guard err == 0 else { cont.resume(returning: nil); return }
                _ = fcntl(fd, F_SETFL, flags)
                cont.resume(returning: body(IO(fd: fd)))
            }
        }
    }
}
#endif
