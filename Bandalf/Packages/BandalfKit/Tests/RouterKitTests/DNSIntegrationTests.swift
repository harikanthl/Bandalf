// SPDX-License-Identifier: GPL-3.0-or-later
//
// Protective DNS at the router (C1), end to end against the fake routers: switch the whole home to a filtering
// resolver, read it back, and restore what was there. Only through APIs each vendor supports for this today:
// OpenWrt UCI over rpcd, RouterOS 7 REST, the UniFi Network Integration API (10.1.84). FRITZ!Box reads only (AVM
// marked TR-064's X_SetDNSServers unsupported).

import Foundation
import RouterFakes
import Testing
@testable import RouterKit

private func connection(_ kind: RouterKind, _ host: String, user: String = Fake.user, apiKey: String? = nil) -> RouterConnection {
    RouterConnection(kind: kind, host: host, username: user, pinnedFingerprint: nil, password: { Fake.password }, apiKey: { apiKey })
}

private let quad9 = ProtectiveDNS.named("quad9")!

@Suite struct ProtectiveDNSModel {
    @Test func onlyAddressesAndAtMostFour() {
        #expect(quad9.dns.problems.isEmpty)
        #expect(RouterDNS(servers: ["2620:fe::fe"], automatic: false).problems.isEmpty)
        #expect(!RouterDNS(servers: ["dns.example"], automatic: false).problems.isEmpty)
        #expect(!RouterDNS(servers: ["9.9.9.9; reboot"], automatic: false).problems.isEmpty)
        #expect(!RouterDNS(servers: [], automatic: false).problems.isEmpty)
        #expect(!RouterDNS(servers: Array(repeating: "9.9.9.9", count: 5), automatic: false).problems.isEmpty)
        #expect(RouterDNS(servers: [], automatic: true).problems.isEmpty)
    }

    @Test func recognisesAPreset() {
        #expect(ProtectiveDNS.matching(RouterDNS(servers: ["1.1.1.3", "1.0.0.3"], automatic: false))?.id == "cloudflare-family")
        #expect(ProtectiveDNS.matching(RouterDNS(servers: ["198.51.100.53"], automatic: false)) == nil)
        #expect(ProtectiveDNS.matching(RouterDNS(servers: ["9.9.9.9"], automatic: true)) == nil)
    }
}

@Suite struct OpenWrtDNS {
    @Test func protectsAndRestoresTheProvidersDNS() async throws {
        let router = FakeOpenWrt()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = OpenWrtAdapter(connection(.openWrt, server.baseURL, user: "root"))

        let before = try await adapter.readDNS()
        #expect(before == RouterDNS(servers: [], automatic: true))

        try await adapter.writeDNS(quad9.dns)
        #expect(router.state.value.committed["peerdns"] as? String == "0")
        #expect(router.state.value.committed["dns"] as? [String] == ["9.9.9.9", "149.112.112.112"])
        #expect(router.state.value.reloads == 1, "netifd reloads so dnsmasq picks it up")
        #expect(try await adapter.readDNS() == quad9.dns)

        try await adapter.writeDNS(before)
        #expect(router.state.value.committed["peerdns"] == nil && router.state.value.committed["dns"] == nil)
        #expect(try await adapter.readDNS() == before)
        #expect(router.state.value.reloads == 2 && router.state.value.rebooted == 0)
    }

    @Test func refusesAnythingButAddresses() async throws {
        let router = FakeOpenWrt()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = OpenWrtAdapter(connection(.openWrt, server.baseURL, user: "root"))
        await #expect(throws: RouterError.self) { try await adapter.writeDNS(RouterDNS(servers: ["evil.example"], automatic: false)) }
        #expect(router.state.value.reloads == 0 && router.state.value.committed.isEmpty)
    }
}

@Suite struct MikroTikDNS {
    @Test func setsStaticServersAndClearsThem() async throws {
        let router = FakeMikroTik()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = MikroTikAdapter(connection(.mikrotik, server.baseURL))
        #expect(try await adapter.readDNS() == RouterDNS(servers: [], automatic: true))
        try await adapter.writeDNS(ProtectiveDNS.named("adguard")!.dns)
        #expect(try await adapter.readDNS() == RouterDNS(servers: ["94.140.14.14", "94.140.15.15"], automatic: false))
        try await adapter.writeDNS(RouterDNS(servers: [], automatic: true))
        #expect(router.state.value.dnsSets == ["94.140.14.14,94.140.15.15", ""])
        #expect(router.state.value.rebooted == 0)
    }
}

@Suite struct UniFiDNS {
    @Test func changesOnlyTheGatewaysOwnDHCPThroughTheIntegrationAPI() async throws {
        let router = FakeUniFi()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = UniFiAdapter(connection(.unifi, server.baseURL, apiKey: "integration-key-1"))

        #expect(try await adapter.readDNS() == RouterDNS(servers: [], automatic: true))
        try await adapter.writeDNS(quad9.dns)
        #expect(router.state.value.dnsOverride == ["9.9.9.9", "149.112.112.112"])
        // One PUT, to the network whose DHCP the gateway serves; the relay and switch-managed ones are left alone.
        #expect(router.state.value.puts.count == 1)
        let put = try #require(router.state.value.puts.first)
        #expect(put["name"] as? String == "Default" && put["vlanId"] as? Int == 1 && put["id"] == nil)
        #expect(try await adapter.readDNS() == quad9.dns)

        try await adapter.writeDNS(RouterDNS(servers: [], automatic: true))
        #expect(router.state.value.dnsOverride == nil)
        #expect(router.state.value.logins == 0, "DNS uses the API key, never the admin login")
    }

    @Test func withoutAKeyItSaysHowToMakeOne() async throws {
        let router = FakeUniFi()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        do {
            try await UniFiAdapter(connection(.unifi, server.baseURL)).writeDNS(quad9.dns)
            Issue.record("changed DNS without an API key")
        } catch RouterError.unsupported(let why) {
            #expect(why.contains("API key"))
        }
        await #expect(throws: RouterError.self) {
            _ = try await UniFiAdapter(connection(.unifi, server.baseURL, apiKey: "wrong")).readDNS()
        }
        #expect(router.state.value.puts.isEmpty)
    }
}

@Suite struct FritzDNS {
    @Test func readsButDoesNotWrite() async throws {
        let router = FakeFritz()
        let server = try await FakeHTTPServer(router.handle)
        defer { server.stop() }
        let adapter = FritzBoxAdapter(connection(.fritzbox, server.hostPort))
        #expect(adapter.capabilities.contains(.dnsRead) && !adapter.capabilities.contains(.dnsSettings))
        #expect(try await adapter.readDNS() == RouterDNS(servers: ["198.51.100.53", "198.51.100.54"], automatic: true))
        do {
            try await adapter.writeDNS(quad9.dns)
            Issue.record("wrote DNS on a FRITZ!Box")
        } catch RouterError.unsupported(let why) {
            #expect(why.contains("Internet › Account Information"))
        }
    }
}
