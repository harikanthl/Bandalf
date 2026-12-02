// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import SecurityKit

@Suite struct IntegrityTests {
    @Test func pwnedRangeMatchIsLocal() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        #expect(PasswordAudit.sha1Hex("password") == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")
        let body = "003D68EB55068C33ACE09247EE4C639306B:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n0000000000000000000000000000000000A:0"
        #expect(PasswordAudit.count(in: body, suffix: "1E4C9B93F3F0682250B6CF8331B7EE68FD8") == 9_659_365)
        #expect(PasswordAudit.count(in: body, suffix: "FFFF") == 0)
    }

    @Test func weakPasswords() {
        #expect(PasswordAudit.weakness("admin", username: "admin") != nil)
        #expect(PasswordAudit.weakness("Jiocentrum", username: "admin") != nil)
        #expect(PasswordAudit.weakness("12345678901", username: "admin") != nil)
        #expect(PasswordAudit.weakness("short1!", username: "admin") != nil)
        #expect(PasswordAudit.weakness("correct-horse-battery-staple", username: "admin") == nil)
        let f = PasswordAudit.findings(password: "admin", username: "admin", routerHost: "192.0.2.1", pwned: 5)
        #expect(f.map(\.rule).sorted() == ["router.password.pwned", "router.password.weak"])
    }

    @Test func arpParsingAndSpoofing() {
        let text = """
        ? (192.0.2.1) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]
        ? (192.0.2.20) at 0:0:5e:0:53:14 on en0 ifscope [ethernet]
        ? (192.0.2.66) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]
        ? (192.0.2.99) at (incomplete) on en0 ifscope [ethernet]
        """
        let table = NetworkIntegrity.parseARP(text)
        #expect(table["192.0.2.1"] == "00:00:5e:00:53:01")
        #expect(table["192.0.2.99"] == nil)
        #expect(NetworkIntegrity.impostors(table: table, gateway: "192.0.2.1") == ["192.0.2.66"])
        let f = NetworkIntegrity.arpFindings(table: table, gateway: "192.0.2.1", knownGatewayMAC: "00:00:5e:00:53:02")
        #expect(f.map(\.rule).sorted() == ["arp.gatewaychanged", "arp.spoof"])
    }

    @Test func dnsBogons() {
        #expect(NetworkIntegrity.isBogon("10.1.2.3"))
        #expect(NetworkIntegrity.isBogon("192.168.31.1"))
        #expect(NetworkIntegrity.isBogon("100.64.0.1"))
        #expect(!NetworkIntegrity.isBogon("17.253.144.10"))
        let f = NetworkIntegrity.dnsFindings(.init(nxdomainRewritten: ["198.51.100.7"], forged: ["www.apple.com": ["10.0.0.1"]]))
        #expect(f.map(\.rule).sorted() == ["dns.forged", "dns.nxdomain"])
    }

    @Test func wifiRanks() {
        #expect(NetworkIntegrity.wifiFindings(.init(ssid: "Home", security: "WEP", rank: 0, twins: 0)).first?.severity == .high)
        #expect(NetworkIntegrity.wifiFindings(.init(ssid: "Home", security: "WPA3", rank: 3, twins: 0)).isEmpty)
        #expect(NetworkIntegrity.wifiFindings(.init(ssid: "Home", security: "WPA2", rank: 2, twins: 1)).map(\.rule) == ["wifi.wpa3", "wifi.eviltwin"])
    }
}
