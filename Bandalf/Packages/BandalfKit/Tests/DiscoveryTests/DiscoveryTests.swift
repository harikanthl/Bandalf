// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation
import Testing
@testable import Discovery

@Suite struct DiscoveryTests {
    @Test func ouiCSVParsesQuotedNamesWithCommas() {
        let csv = """
        Registry,Assignment,Organization Name,Organization Address
        MA-L,00005E,"ICANN, IANA Department","12025 Waterfront Drive Los Angeles CA US 90094"
        MA-L,AABBCC,"Example ""Quoted"" Ltd",Somewhere
        MA-M,AABBCCD,Not a block we read,Nowhere
        """
        let table = OUIRegistry.parse(csv)
        #expect(table["00005E"] == "ICANN, IANA Department")
        #expect(table["AABBCC"] == "Example \"Quoted\" Ltd")
        #expect(table.count == 2)
    }

    @Test func wiresharkManufParsesWholePrefixesOnly() {
        let text = "# comment\n00:00:5E         \tICANN       \tICANN, IANA Department\n00:1B:C5:00:00:00/36\tConverging\tConverging Systems Inc.\nAA:BB:CC\tShortOnly\n"
        let table = OUIRegistry.parseManuf(text)
        #expect(table["00005E"] == "ICANN, IANA Department")
        #expect(table["AABBCC"] == "ShortOnly")
        #expect(table.count == 2)
    }

    @Test func ssdpLocationAndDescription() throws {
        let response = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nlocation: http://192.0.2.7:8008/ssdp/device-desc.xml\r\nST: upnp:rootdevice\r\n\r\n"
        #expect(SSDP.header("LOCATION", in: response) == "http://192.0.2.7:8008/ssdp/device-desc.xml")
        let xml = Data("""
        <root><device><deviceType>urn:dial-multiscreen-org:device:dial:1</deviceType>
        <friendlyName>Living Room TV &amp; Speakers</friendlyName><manufacturer>Google Inc.</manufacturer>
        <modelName>Chromecast</modelName></device></root>
        """.utf8)
        let d = try #require(SSDPScan.describe(xml))
        #expect(d.friendlyName == "Living Room TV & Speakers")
        #expect(d.modelName == "Chromecast")
    }

    @Test func bonjourModelFromTXT() {
        #expect(BonjourScan.model(from: ["md": "Chromecast", "fn": "TV"]) == "Chromecast")
        #expect(BonjourScan.model(from: ["rpMd": "MacBookPro18,3"]) == "MacBookPro18,3")
        #expect(BonjourScan.model(from: ["ty": "HP LaserJet M110w"]) == "HP LaserJet M110w")
        #expect(BonjourScan.model(from: ["txtvers": "1"]) == nil)
    }

    @Test func profilesMergeCluesAndClassify() throws {
        let tv = LANScan.Device(id: try #require(DeviceID(mac: "00:00:5e:00:53:01")), hostname: nil, ipv4: "192.0.2.7", isWired: false)
        let p = LANScan.profile(for: tv, vendor: "Google, Inc.", bonjour: BonjourClues(names: ["Living Room TV"], services: ["_googlecast._tcp"], model: "Chromecast"),
                                upnp: nil)
        #expect(p.kind == .tv)
        #expect(p.summary == "Google · Chromecast")

        let phone = LANScan.Device(id: try #require(DeviceID(mac: "da:00:5e:00:53:02")), hostname: "Galaxy-S24", ipv4: nil, isWired: false)
        #expect(LANScan.profile(for: phone, vendor: nil, bonjour: nil, upnp: nil).kind == .phone)

        let printer = LANScan.Device(id: try #require(DeviceID(mac: "00:00:5e:00:53:03")), hostname: "NPI1A2B3C", ipv4: "192.0.2.9", isWired: false)
        let pp = LANScan.profile(for: printer, vendor: "HP Inc.", bonjour: BonjourClues(services: ["_ipp._tcp"]), upnp: nil)
        #expect(pp.kind == .printer)
    }

    @Test func classifierRules() {
        func k(_ host: String?, vendor: String? = nil, services: [String] = [], wired: Bool = false, priv: Bool = false) -> DeviceKind {
            DeviceClassifier.classify(hostname: host, vendor: vendor, model: nil, announcedName: nil, services: services,
                                      isWired: wired, isPrivateAddress: priv)
        }
        #expect(k("Johns-iPhone") == .phone)
        #expect(k("MacBook-Air") == .laptop)
        #expect(k("JioSetTopBox") == .tv)
        #expect(k("ESP_3A1B2C", vendor: "Espressif Inc.") == .smartHome)
        #expect(k(nil, vendor: "Sony Interactive Entertainment Inc.") == .console)
        #expect(k(nil, services: ["_airplay._tcp"]) == .tv)
        #expect(k(nil, priv: true) == .phone)
        #expect(k(nil) == .unknown)
        #expect(DeviceClassifier.shortVendor("Apple, Inc.") == "Apple")
        #expect(DeviceClassifier.shortVendor("Samsung Electronics Co.,Ltd") == "Samsung")
    }
}
