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

    @Test func arpSpoofing() {
        let table = ["192.0.2.1": "00:00:5e:00:53:01", "192.0.2.20": "00:00:5e:00:53:14", "192.0.2.66": "00:00:5e:00:53:01"]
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
        // A DNS answer round trip: query for example.com, then a response with one compressed A record.
        let q = [UInt8](DNSQuery.query("example.com", id: 0xBEEF)!)
        var r = q
        r[2] = 0x81; r[3] = 0x80; r[7] = 1
        r += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]
        #expect(DNSQuery.parse(Data(r), id: 0xBEEF) == .init(rcode: 0, addresses: ["93.184.216.34"]))
        #expect(DNSQuery.parse(Data(r), id: 1) == nil)
        #expect(f.map(\.rule).sorted() == ["dns.forged", "dns.nxdomain"])
    }

    @Test func wifiRanks() {
        #expect(NetworkIntegrity.wifiFindings(.init(ssid: "Home", security: "WEP", rank: 0, twins: 0)).first?.severity == .high)
        #expect(NetworkIntegrity.wifiFindings(.init(ssid: "Home", security: "WPA3", rank: 3, twins: 0)).isEmpty)
        #expect(NetworkIntegrity.wifiFindings(.init(ssid: nil, security: "WPA3", rank: 3, twins: 0)).map(\.rule) == ["wifi.eviltwin.unchecked"])
        #expect(NetworkIntegrity.wifiFindings(.init(ssid: "Home", security: "WPA2", rank: 2, twins: 1)).map(\.rule) == ["wifi.wpa3", "wifi.eviltwin"])
    }
}

@Suite struct DHCPTests {
    @Test func discoverAndOfferRoundTrip() throws {
        let mac: [UInt8] = [0x02, 0, 0x5e, 0, 0x53, 1]
        let d = DHCPProbe.discover(xid: 0xA1B2C3D4, mac: mac)
        #expect(d.count == 300 && d[0] == 1 && d[10] == 0x80 && Array(d[236...239]) == [99, 130, 83, 99] && d[240] == 53 && d[242] == 1)
        // Build an OFFER from server 192.0.2.1 offering 192.0.2.77, router 192.0.2.1, DNS 192.0.2.1 + 198.51.100.53.
        var o = d
        o[0] = 2
        o[16...19] = [192, 0, 2, 77]
        o.replaceSubrange(240..<o.count, with: [53, 1, 2, 54, 4, 192, 0, 2, 1, 3, 4, 192, 0, 2, 1, 6, 8, 192, 0, 2, 1, 198, 51, 100, 53, 255])
        let offer = try #require(DHCPProbe.parseOffer(o, xid: 0xA1B2C3D4))
        #expect(offer == .init(server: "192.0.2.1", offered: "192.0.2.77", router: "192.0.2.1", dns: ["192.0.2.1", "198.51.100.53"]))
        #expect(DHCPProbe.parseOffer(o, xid: 1) == nil)
        #expect(DHCPProbe.findings([offer], router: "192.0.2.1")?.isEmpty == true)
        #expect(DHCPProbe.findings([], router: "192.0.2.1") == nil)   // inconclusive
        var rogue = offer
        rogue.server = "192.0.2.66"
        #expect(DHCPProbe.findings([offer, rogue], router: "192.0.2.1")?.first?.rule == "dhcp.rogue")
    }
}
