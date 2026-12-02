// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import SecurityKit

@Suite struct PostureTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    func f(_ rule: String, _ sev: Severity, source: FindingSource = .nuclei, kev: Bool = false) -> Finding {
        var x = Finding(source: source, rule: rule, severity: sev, title: rule, detail: "", target: "192.0.2.1")
        x.exploitedInTheWild = kev
        return x
    }

    @Test func cleanRecentScanIsAllClear() {
        let p = SecurityPosture(findings: [f("pq.ssh", .info, source: .quantum)], untrustedDevices: 0,
                                lastScan: now.addingTimeInterval(-3600), scannerProblems: 0, now: now)
        #expect(p.level == .good)
        #expect(p.headline == "All clear")
    }

    @Test func exploitedComesFirstEvenIfRatedLow() {
        let p = SecurityPosture(findings: [f("cve-x", .low, kev: true), f("upnp.map.tcp.80", .medium, source: .upnp)],
                                untrustedDevices: 2, lastScan: now, scannerProblems: 0, now: now)
        #expect(p.level == .act)
        #expect(p.exploited == 1 && p.serious == 1 && p.exposed == 1)
        #expect(p.headline == "1 flaw attackers are using right now")
        #expect(p.urgent == 3)
    }

    @Test func newDevicesAndExposureAreWatchNotAct() {
        let p = SecurityPosture(findings: [f("ipv6.global", .medium, source: .router)], untrustedDevices: 1,
                                lastScan: now, scannerProblems: 0, now: now)
        #expect(p.level == .watch)
        #expect(p.headline == "1 new device to check")
    }

    @Test func neverScannedOrStaleIsNeverAllClear() {
        #expect(SecurityPosture(findings: [], untrustedDevices: 0, lastScan: nil, scannerProblems: 0, now: now).headline == "Not scanned yet")
        let stale = SecurityPosture(findings: [], untrustedDevices: 0, lastScan: now.addingTimeInterval(-9 * 86_400), scannerProblems: 0, now: now)
        #expect(stale.level == .watch)
        #expect(stale.headline == "No scan in 9 days")
    }
}
