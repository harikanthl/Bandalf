// SPDX-License-Identifier: GPL-3.0-or-later
//
// The Sentinel client against a fake AdGuard Home that answers like v1.0's API (basic auth, /control/status,
// /control/stats with its `recent` rules, /control/querylog filtered by reason).

import Foundation
import RouterFakes
import Testing
@testable import SecurityKit

@Suite struct SentinelTests {
    @Test func readsTheDaysBlocksAndMalwareHits() async throws {
        let agh = FakeAdGuardHome()
        let server = try await FakeHTTPServer(agh.handle)
        defer { server.stop() }
        let client = SentinelClient(base: URL(string: server.baseURL)!, user: FakeAdGuardHome.user, password: FakeAdGuardHome.password)

        let report = try await client.report()
        #expect(report.version == "v1.0.0" && report.protectionEnabled)
        #expect(report.queries == 48_210 && report.blocked == 6_041 && report.blockedMalware == 7)
        #expect(report.topBlocked.first == .init(name: "ads.example.net", count: 2_100))

        let hits = try await client.malwareHits()
        #expect(hits.map(\.domain) == ["login-verify.example", "dropper.example", "phish.example"])
        #expect(agh.state.value.requests.allSatisfy { $0.hasPrefix("GET ") }, "read-only")

        let f = SentinelClient.findings(hits: hits, report: report, labels: ["192.0.2.20": "Work laptop"])
        #expect(f.count == 2)
        #expect(f[0].target == "192.0.2.20" && f[0].severity == .high && f[0].title.hasPrefix("Work laptop (192.0.2.20) tried to reach 2"))
        #expect(f[1].target == "192.0.2.21" && f[1].severity == .medium)
    }

    @Test func aShorterStatisticsWindowFallsBackToTheDefault() async throws {
        let agh = FakeAdGuardHome()
        agh.state.with { $0.statsWindowHours = 6 }
        let server = try await FakeHTTPServer(agh.handle)
        defer { server.stop() }
        let report = try await SentinelClient(base: URL(string: server.baseURL)!, user: FakeAdGuardHome.user, password: FakeAdGuardHome.password).report()
        #expect(report.blocked == 6_041)
        #expect(agh.state.value.requests.filter { $0.hasPrefix("GET /control/stats") }.count == 2)
    }

    @Test func wrongLoginAndProtectionOff() async throws {
        let agh = FakeAdGuardHome()
        agh.state.with { $0.protection = false }
        let server = try await FakeHTTPServer(agh.handle)
        defer { server.stop() }
        await #expect(throws: SentinelClient.Failure.badLogin) {
            _ = try await SentinelClient(base: URL(string: server.baseURL)!, user: "bandalf", password: "nope").report()
        }
        let report = try await SentinelClient(base: URL(string: server.baseURL)!, user: FakeAdGuardHome.user, password: FakeAdGuardHome.password).report()
        #expect(SentinelClient.findings(hits: [], report: report).map(\.rule) == ["sentinel.protection-off"])
    }
}
