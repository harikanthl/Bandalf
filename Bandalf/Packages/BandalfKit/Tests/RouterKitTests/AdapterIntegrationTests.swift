// SPDX-License-Identifier: GPL-3.0-or-later
//
// The real router adapters, end to end over HTTP, against fake routers (Fakes/FakeRouters.swift): sign-in, session
// reuse, expiry and recovery, wrong passwords, logout, and actions that must happen only when asked.

import BandalfCore
import Foundation
import RouterFakes
import Testing
@testable import RouterKit

private func connection(_ kind: RouterKind, _ host: String, user: String = Fake.user, password: String = Fake.password) -> RouterConnection {
    RouterConnection(kind: kind, host: host, username: user, pinnedFingerprint: nil, password: { password })
}

/// The adapter's error, which must be a wrong-password error.
private func expectBadCredentials(_ body: () async throws -> Void, sourceLocation: SourceLocation = #_sourceLocation) async {
    do {
        try await body()
        Issue.record("expected a wrong-password error, got success", sourceLocation: sourceLocation)
    } catch RouterError.badCredentials {
    } catch {
        Issue.record("expected a wrong-password error, got \(error)", sourceLocation: sourceLocation)
    }
}

private let a = DeviceID(mac: Fake.macA)!, b = DeviceID(mac: Fake.macB)!

@Suite struct OpenWrtIntegration {
    @Test func readsReusesRecoversAndLogsOut() async throws {
        let router = FakeOpenWrt()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = OpenWrtAdapter(connection(.openWrt, server.baseURL, user: "root"))

        let first = try await adapter.snapshot()
        #expect(Set(first.clients.map(\.id)) == [a, b])
        let laptop = try #require(first.clients.first { $0.id == a })
        #expect(laptop.hostname == "laptop" && laptop.ipv4 == "192.0.2.10" && laptop.ipv6 == ["2001:db8::10"])
        #expect(laptop.reading?.counters == ByteCounters(download: 5_000_000, upload: 200_000))

        _ = try await adapter.snapshot()
        #expect(router.state.value.logins == 1, "the session is reused")

        router.expireSessions()
        #expect(try await adapter.snapshot().clients.count == 2, "recovers from an expired session")
        #expect(router.state.value.logins == 2)

        await adapter.logout()
        #expect(router.state.value.destroyed == 1)
        #expect(router.state.value.rebooted == 0, "nothing restarts unless asked")
    }

    @Test func wrongPasswordIsAWrongPassword() async throws {
        let router = FakeOpenWrt()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = OpenWrtAdapter(connection(.openWrt, server.baseURL, user: "root", password: "nope"))
        await expectBadCredentials { _ = try await adapter.snapshot() }
    }

    @Test func worksWithoutNlbwmonAndReboots() async throws {
        let router = FakeOpenWrt()
        router.state.with { $0.nlbwInstalled = false }
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = OpenWrtAdapter(connection(.openWrt, server.baseURL, user: "root"))
        let snap = try await adapter.snapshot()
        #expect(snap.clients.count == 2 && snap.clients.allSatisfy { $0.reading == nil })
        try await adapter.reboot()
        #expect(router.state.value.rebooted == 1)
    }
}

@Suite struct UniFiIntegration {
    @Test func readsReusesRecoversPausesAndLogsOut() async throws {
        let router = FakeUniFi()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = UniFiAdapter(connection(.unifi, server.baseURL))

        let snap = try await adapter.snapshot()
        let tv = try #require(snap.clients.first { $0.id == a })
        #expect(tv.reading?.counters == ByteCounters(download: 9_000, upload: 1_000) && tv.medium == .wifi(band: "5 GHz"))
        #expect(snap.clients.first { $0.id == b }?.reading?.counters.download == 700)

        _ = try await adapter.snapshot()
        #expect(router.state.value.logins == 1)

        router.expireSessions()
        _ = try await adapter.snapshot()
        #expect(router.state.value.logins == 2, "signs in again after the session expires")

        // The console rotates the CSRF token; the next write must carry the new one.
        router.state.with { $0.rotateCSRF = true }
        _ = try await adapter.snapshot()
        try await adapter.setPaused(a, paused: true)
        try await adapter.setPaused(a, paused: false)
        #expect(router.state.value.commands == ["block-sta 00:00:5e:00:53:01", "unblock-sta 00:00:5e:00:53:01"])

        await adapter.logout()
        #expect(router.state.value.loggedOut == 1)
    }

    @Test func wrongPasswordIsAWrongPassword() async throws {
        let server = try await FakeHTTPServer(FakeUniFi().handle)
        defer { server.stop() }
        await expectBadCredentials { _ = try await UniFiAdapter(connection(.unifi, server.baseURL, password: "nope")).snapshot() }
    }
}

@Suite struct MikroTikIntegration {
    @Test func readsLeasesAndKidControlCounters() async throws {
        let router = FakeMikroTik()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = MikroTikAdapter(connection(.mikrotik, server.baseURL))
        let snap = try await adapter.snapshot()
        #expect(snap.clients.first { $0.id == a }?.reading?.counters == ByteCounters(download: 123_456, upload: 789))
        #expect(snap.clients.first { $0.id == b }?.reading == nil)

        router.state.with { $0.kidControl = false }
        #expect(try await adapter.snapshot().clients.allSatisfy { $0.reading == nil }, "lists devices without Kid Control")

        try await adapter.reboot()
        #expect(router.state.value.rebooted == 1)
    }

    @Test func wrongPasswordIsAWrongPassword() async throws {
        let server = try await FakeHTTPServer(FakeMikroTik().handle)
        defer { server.stop() }
        await expectBadCredentials { _ = try await MikroTikAdapter(connection(.mikrotik, server.baseURL, password: "nope")).snapshot() }
    }
}

@Suite struct FritzIntegration {
    @Test func digestHostListTotalPauseAndReboot() async throws {
        let router = FakeFritz()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = FritzBoxAdapter(connection(.fritzbox, server.hostPort))

        // Pausing needs the device's address, which the host list provides.
        do {
            try await adapter.setPaused(a, paused: true)
            Issue.record("paused a device whose address isn't known yet")
        } catch RouterError.unsupported {}

        let snap = try await adapter.snapshot()
        #expect(snap.clients.first { $0.id == a }?.hostname == "Printer & Scanner")
        #expect(snap.clients.first { $0.id == b }?.medium == .wifi(band: nil))
        #expect(snap.clients.first { $0.id == .wholeHome }?.reading?.counters == ByteCounters(download: 98_765_432, upload: 1_234_567))

        try await adapter.setPaused(a, paused: true)
        try await adapter.setPaused(a, paused: false)
        try await adapter.reboot()
        #expect(router.state.value.calls == ["X_AVM-DE_GetHostListPath", "GetAddonInfos",
                                             "DisallowWANAccessByIP(1)", "DisallowWANAccessByIP(0)", "Reboot"])
    }

    @Test func wrongPasswordIsAWrongPassword() async throws {
        let server = try await FakeHTTPServer(FakeFritz().handle)
        defer { server.stop() }
        await expectBadCredentials { _ = try await FritzBoxAdapter(connection(.fritzbox, server.hostPort, password: "nope")).snapshot() }
    }
}

@Suite struct AsusIntegration {
    @Test func readsReusesRecoversRebootsAndLogsOut() async throws {
        let router = FakeAsus()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = AsusAdapter(connection(.asus, server.baseURL))

        let snap = try await adapter.snapshot()
        #expect(snap.clients.filter { $0.id != .wholeHome }.map(\.id) == [a], "offline devices are left out")
        #expect(snap.clients.first { $0.id == a }?.medium == .wifi(band: "5 GHz"))
        #expect(snap.clients.first { $0.id == .wholeHome }?.reading?.counters == ByteCounters(download: 1_000_000_000, upload: 100_000_000))

        _ = try await adapter.snapshot()
        #expect(router.state.value.logins == 1)
        router.expireSessions()
        _ = try await adapter.snapshot()
        #expect(router.state.value.logins == 2)

        try await adapter.reboot()
        await adapter.logout()
        #expect(router.state.value.rebooted == 1 && router.state.value.loggedOut == 1)
        #expect(router.state.value.wrongAgent == 0, "every request carries the app's User-Agent")
    }

    @Test func wrongPasswordIsAWrongPassword() async throws {
        let server = try await FakeHTTPServer(FakeAsus().handle)
        defer { server.stop() }
        await expectBadCredentials { _ = try await AsusAdapter(connection(.asus, server.baseURL, password: "nope")).snapshot() }
    }
}

@Suite struct UPnPIntegration {
    @Test func countersWrapRestartAndPersist() async throws {
        let igd = FakeIGD()
        let server = try await FakeHTTPServer(igd.handle)
        defer { server.stop() }
        let suite = "bandalf-test-\(UUID().uuidString)"
        defer { UserDefaults.standard.removePersistentDomain(forName: suite) }
        let location = URL(string: "\(server.baseURL)/rootDesc.xml")!
        func make() -> UPnPRouterAdapter { UPnPRouterAdapter(connection(.upnp, server.hostPort), location: location, defaultsSuite: suite) }
        func total(_ adapter: UPnPRouterAdapter) async throws -> ByteCounters? {
            try await adapter.snapshot().clients.first { $0.id == .wholeHome }?.reading?.counters
        }

        let adapter = make()
        #expect(try await total(adapter) == ByteCounters(download: 1_000, upload: 100))

        // A 32-bit wrap: the counter drops while the connection stays up.
        igd.state.with { $0.rx = 4_294_000_000; $0.uptime = 6_000 }
        _ = try await total(adapter)
        igd.state.with { $0.rx = 500; $0.uptime = 7_000 }
        #expect(try await total(adapter)?.download == (1 << 32) + 500)

        // A fresh adapter (an app relaunch) keeps the 64-bit count.
        igd.state.with { $0.rx = 600; $0.uptime = 8_000 }
        #expect(try await total(make())?.download == (1 << 32) + 600)

        // The router restarted: uptime and counters both went back.
        igd.state.with { $0.rx = 50; $0.uptime = 30 }
        #expect(try await total(make())?.download == 50)
    }
}

@Suite struct RecipeIntegration {
    static let recipe = RouterRecipe(
        name: "Example JSON router", base: "http://{{host}}",
        login: .init(request: .init(method: "POST", path: "/api/login", contentType: "json",
                                    body: #"{"user":"{{username}}","pass":"{{md5:password}}"}"#),
                     tokenFrom: "json", tokenPath: "data.token", useHeader: "Authorization", useFormat: "Bearer {{token}}"),
        clients: .init(request: .init(path: "/api/devices"), list: "data.devices", mac: "mac", ip: "addr", name: "label",
                       download: "stats.rx", upload: "stats.tx"))

    @Test func runsSignsInAgainAndOnlyReads() async throws {
        #expect(Self.recipe.problems.isEmpty)
        let router = FakeJSONRouter()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = RecipeAdapter(Self.recipe, connection(.recipe, server.hostPort))

        let snap = try await adapter.snapshot()
        let tablet = try #require(snap.clients.first { $0.id == a })
        #expect(tablet.hostname == "Tablet" && tablet.ipv4 == "192.0.2.60" && tablet.reading?.counters == ByteCounters(download: 900, upload: 100))
        #expect(snap.clients.first { $0.id == b }?.ipv4 == nil, "a field that isn't an IPv4 address is dropped")

        router.expireSessions()
        _ = try await adapter.snapshot()
        #expect(router.state.value.logins == 2)
        #expect(router.state.value.rebootCalls == 0)
    }

    @Test func linkNamesBecomeWiredOrWiFi() {
        let cases: [(Any?, LinkMedium)] = [
            (true, .wired), (0, .wifi(band: nil)), ("yes", .wired), ("lan", .wired), ("LAN1", .wired), ("eth0", .wired),
            ("Ethernet", .wired), ("wifi5g", .wifi(band: "5 GHz")), ("wifi2g", .wifi(band: "2.4 GHz")), ("2.4G", .wifi(band: "2.4 GHz")),
            ("wlan1", .wifi(band: nil)), ("802.11ax", .wifi(band: nil)), ("6G", .wifi(band: "6 GHz")), ("mesh-backhaul", .unknown), (nil, .unknown),
        ]
        for (value, expected) in cases { #expect(RecipeAdapter.medium(value) == expected, "\(value ?? "nil")") }
    }

    @Test func aRequestWithoutAMethodIsAGet() throws {
        let r = try JSONDecoder().decode(RouterRecipe.Request.self, from: Data(#"{"path":"/api/devices"}"#.utf8))
        #expect(r.method == "GET" && r.path == "/api/devices")
    }

    @Test func aRecipeThatWouldRebootIsRefused() {
        var r = Self.recipe
        r.clients?.request = .init(path: "/api/system/reboot")
        #expect(!r.problems.isEmpty)
    }
}
