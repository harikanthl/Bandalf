// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import SecurityKit

@Suite struct QuantumTests {
    func u16(_ v: Int) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xFF)] }

    @Test func parsesKexInit() {
        let list = Array("mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha256".utf8)
        let payload: [UInt8] = [20] + [UInt8](repeating: 7, count: 16) + [0, 0, 0, UInt8(list.count)] + list + [0, 0, 0, 0]
        let packet: [UInt8] = [0, 0, 1, 0, 4] + payload
        let kex = QuantumReadiness.parseKexInit(packet)
        #expect(kex?.first == "mlkem768x25519-sha256")
        let r = QuantumReadiness.SSHResult(banner: "SSH-2.0-OpenSSH_10.0", kex: kex ?? [])
        #expect(r.postQuantum == ["mlkem768x25519-sha256"])
        #expect(QuantumReadiness.sshFinding(host: "192.168.31.5", label: "NAS", result: r).severity == .info)
        let old = QuantumReadiness.SSHResult(banner: "SSH-2.0-dropbear_2019.78", kex: ["curve25519-sha256"])
        #expect(QuantumReadiness.sshFinding(host: "192.168.31.5", label: nil, result: old).title == "SSH on 192.168.31.5 isn't quantum-ready")
    }

    @Test func clientHelloPrefersHybridButSendsOnlyX25519Share() {
        let hello = QuantumReadiness.clientHello(random: .init(repeating: 1, count: 32), sessionID: .init(repeating: 2, count: 32),
                                                 x25519Share: .init(repeating: 3, count: 32), serverName: "192.168.31.1")
        #expect(hello[0] == 0x16 && hello[5] == 0x01)
        #expect(Int(hello[3]) << 8 | Int(hello[4]) == hello.count - 5)
        // supported_groups lists 0x11EC first; key_share carries group 0x001D only.
        let hex = hello.map { String(format: "%02x", $0) }.joined()
        #expect(hex.contains("000a000a000811ec001d00170018"))
        #expect(hex.contains("00330026" + "0024" + "001d0020"))
        #expect(!hex.contains("0000000f")) // no SNI for an IP address
    }

    /// Build a ServerHello / HRR flight for classification tests.
    func serverHello(random: [UInt8], extensions: [UInt8]) -> [UInt8] {
        var body: [UInt8] = [0x03, 0x03] + random + [0] + [0x13, 0x01, 0x00]
        body += u16(extensions.count) + extensions
        let hs: [UInt8] = [0x02, 0, UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
        return [0x16, 0x03, 0x03] + u16(hs.count) + hs
    }

    @Test func classifiesServerResponses() {
        let v13 = u16(0x002B) + u16(2) + [0x03, 0x04]
        let hrr = serverHello(random: QuantumReadiness.helloRetryRandom, extensions: v13 + u16(0x0033) + u16(2) + u16(0x11EC))
        #expect(QuantumReadiness.classify(serverFlight: hrr) == .hybridPostQuantum)

        let classical = serverHello(random: .init(repeating: 9, count: 32), extensions: v13 + u16(0x0033) + u16(36) + u16(0x001D) + u16(32) + .init(repeating: 5, count: 32))
        #expect(QuantumReadiness.classify(serverFlight: classical) == .tls13Classical(group: 0x001D))

        let tls12 = serverHello(random: .init(repeating: 9, count: 32), extensions: u16(0xFF01) + u16(1) + [0])
        #expect(QuantumReadiness.classify(serverFlight: tls12) == .tls12Only)

        #expect(QuantumReadiness.classify(serverFlight: [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]) == .noTLS("TLS alert 40"))
    }

    @Test func tlsFindingsAreCalm() {
        #expect(QuantumReadiness.tlsFinding(host: "192.168.31.1", port: 443, label: "Router", outcome: .tls12Only)?.severity == .low)
        #expect(QuantumReadiness.tlsFinding(host: "192.168.31.1", port: 443, label: nil, outcome: .hybridPostQuantum)?.severity == .info)
        #expect(QuantumReadiness.tlsFinding(host: "x", port: 443, label: nil, outcome: .noTLS("x")) == nil)
    }
}
