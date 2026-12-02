// SPDX-License-Identifier: GPL-3.0-or-later
//
// The NETGEAR adapter end to end against a fake that answers like the router's SOAP API, newer firmware (session
// cookie, GetAttachDevice2, Traffic Meter) and older (Authenticate, the "@"-separated list).

import BandalfCore
import Foundation
import RouterFakes
import Testing
@testable import RouterKit

private func netgear(_ server: FakeHTTPServer, password: String = Fake.password) -> NetgearAdapter {
    NetgearAdapter(RouterConnection(kind: .netgear, host: server.hostPort, username: Fake.user, pinnedFingerprint: nil, password: { password }))
}

private let tv = DeviceID(mac: Fake.macA)!, desk = DeviceID(mac: Fake.macB)!

@Suite struct NetgearIntegration {
    @Test func readsDevicesAndTheMonthsTotalAndRenewsSessions() async throws {
        let router = FakeNetgear()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = netgear(server)

        let snap = try await adapter.snapshot()
        let t = try #require(snap.clients.first { $0.id == tv })
        #expect(t.hostname == "Living-Room-TV" && t.ipv4 == "192.0.2.70" && t.medium == .wifi(band: "5 GHz"))
        #expect(snap.clients.first { $0.id == desk }?.hostname == nil, "<unknown> isn't a name")
        #expect(snap.clients.first { $0.id == desk }?.medium == .wired)
        #expect(snap.clients.first { $0.id == .wholeHome }?.reading?.counters == ByteCounters(download: 25_350_100_000, upload: 1_200_000_000))

        _ = try await adapter.snapshot()
        #expect(router.state.value.logins == 1, "the session cookie is reused")
        router.expireSessions()
        _ = try await adapter.snapshot()
        #expect(router.state.value.logins == 2, "a 401 in the answer signs in again")
    }

    @Test func pausesInsideAConfigurationSessionAndReboots() async throws {
        let router = FakeNetgear()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = netgear(server)
        try await adapter.setPaused(tv, paused: true)
        try await adapter.setPaused(tv, paused: false)
        #expect(router.state.value.blocked == ["Block 00:00:5E:00:53:01", "Allow 00:00:5E:00:53:01"])
        #expect(!router.state.value.configOpen, "every change is closed with ConfigurationFinished")
        #expect(router.state.value.rebooted == 0)
        try await adapter.reboot()
        #expect(router.state.value.rebooted == 1)
    }

    @Test func accessControlOffSaysWhatToTurnOn() async throws {
        let router = FakeNetgear()
        router.state.with { $0.accessControlOn = false }
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        do {
            try await netgear(server).setPaused(tv, paused: true)
            Issue.record("paused without Access Control")
        } catch RouterError.unsupported(let why) {
            #expect(why.contains("Access Control"))
        }
        #expect(!router.state.value.configOpen)
    }

    @Test func olderFirmwareSignsInTheOldWayAndListsTheOldWay() async throws {
        let router = FakeNetgear()
        router.state.with { $0.legacy = true; $0.trafficMeterOn = false }
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let snap = try await netgear(server).snapshot()
        #expect(Set(snap.clients.map(\.id)) == [tv, desk], "no household total with the meter off")
        #expect(snap.clients.first { $0.id == tv }?.medium == .wifi(band: nil))
        #expect(router.state.value.calls.contains("Authenticate"))
    }

    @Test func wrongPasswordAndFirmwareInfo() async throws {
        let router = FakeNetgear()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        do {
            _ = try await netgear(server, password: "nope").snapshot()
            Issue.record("signed in with a wrong password")
        } catch RouterError.badCredentials {}
        let info = try await netgear(server).deviceInfo()
        #expect(info.model == "RAX50" && info.cpeBases == ["cpe:2.3:o:netgear:rax50_firmware"] && info.cpeVersion == "1.0.13.120")
    }

    @Test func detectionAndEscaping() {
        var f = RouterDetect.Fingerprint(host: "192.0.2.1")
        f.title = "NETGEAR Router RAX50"
        #expect(RouterDetect.classify(f) == .builtIn(.netgear))
        var orbi = RouterDetect.Fingerprint(host: "192.0.2.1")
        orbi.body = "<a href=\"http://orbilogin.com\">"
        #expect(RouterDetect.classify(orbi) == .builtIn(.netgear))
        #expect(NetgearAdapter.envelope(service: "DeviceConfig", method: "SOAPLogin", params: ["Password": "a<b&c"]).contains("<Password>a&lt;b&amp;c</Password>"))
    }
}

@Suite struct NetgearRobustness {
    @Test func aDeviceNameCannotForgeEntriesInTheOldList() {
        // A name holding ";" and "@" tries to claim another MAC and add a fake device.
        let xml = "<r><NewAttachDevice>2@1;192.0.2.70;evil;00:00:5E:00:53:09@3;192.0.2.99;fake;00:00:5E:00:53:08;wired;1;1;Allow@2;192.0.2.71;Desk;00:00:5E:00:53:02;wired;1000;100;Allow</NewAttachDevice></r>"
        let list = NetgearAdapter.parseAttach1(Data(xml.utf8))
        // The forged fragments fail the shape check and are dropped; real entries survive.
        #expect(list.contains { $0.id == DeviceID(mac: "00:00:5E:00:53:02") && $0.hostname == "Desk" })
        #expect(!list.contains { $0.id == DeviceID(mac: "00:00:5E:00:53:09") || $0.id == DeviceID(mac: "00:00:5E:00:53:08") })
        let semicolonName = "<r><NewAttachDevice>1@1;192.0.2.70;Liv;ing;00:00:5E:00:53:01;wireless;144;80;Allow</NewAttachDevice></r>"
        let one = NetgearAdapter.parseAttach1(Data(semicolonName.utf8))
        #expect(one.count == 1 && one[0].id == DeviceID(mac: "00:00:5E:00:53:01") && one[0].hostname == "Liv;ing")
    }

    @Test func aWebPageOnTheFirstPortIsNotAWrongPassword() async throws {
        // Port A serves the router's web page (HTTP 401 to everything); port B is the SOAP API.
        let web = try await FakeHTTPServer { _ in .text("Unauthorized", status: 401) }
        defer { web.stop() }
        let router = FakeNetgear()
        let api = try await FakeHTTPServer(router.handle)
        defer { api.stop() }
        let adapter = NetgearAdapter(RouterConnection(kind: .netgear, host: "127.0.0.1", username: Fake.user, pinnedFingerprint: nil,
                                                      password: { Fake.password }),
                                     bases: [URL(string: web.baseURL)!, URL(string: api.baseURL)!])
        let snap = try await adapter.snapshot()
        #expect(!snap.clients.isEmpty && router.state.value.logins == 1)
    }

    @Test func aFailedRebootClosesTheConfigurationSession() async throws {
        let router = FakeNetgear()
        let server = try await FakeHTTPServer { r in
            if r.header("soapaction")?.hasSuffix("#Reboot") == true { return FakeNetgear.ok("Reboot", code: "500") }
            return router.handle(r)
        }
        defer { server.stop() }
        await #expect(throws: RouterError.self) { try await netgear(server).reboot() }
        #expect(!router.state.value.configOpen)
    }
}
