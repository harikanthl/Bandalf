// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import BandalfCore

@Suite struct DigestTests {
    func input(cap: UInt64? = 1_000_000_000_000, reach: Date? = nil, new: [String] = [], action: Bool = false) -> Digest.Input {
        Digest.Input(day: Date(timeIntervalSince1970: 1_800_000_000),
                     yesterday: ByteCounters(download: 9_000_000_000, upload: 1_000_000_000),
                     topDevices: [("Living room TV", 6_000_000_000), ("Mac", 3_000_000_000)],
                     cycleUsed: 120_000_000_000, cap: cap, projected: 600_000_000_000, capReachedAt: reach, daysLeft: 18,
                     newDevices: new, untrustedDevices: new.count, securityHeadline: action ? "1 serious issue to fix" : "All clear",
                     securityNeedsAction: action, alertsYesterday: 0)
    }

    @Test func quietDayLeadsWithUsage() {
        let d = Digest.build(input())
        #expect(d.title == "Yesterday: 10 GB")
        #expect(!d.needsAttention)
        #expect(d.points[0].contains("Living room TV 6 GB"))
        #expect(d.points[1].contains("12%") && d.points[1].contains("On track"))
        #expect(d.points.last == "Security: All clear.")
    }

    @Test func securityBeatsPlanBeatsNewDevices() {
        let reach = Date(timeIntervalSince1970: 1_800_900_000)
        #expect(Digest.build(input(reach: reach, new: ["Samsung phone"], action: true)).title == "Bandalf: 1 serious issue to fix")
        #expect(Digest.build(input(reach: reach, new: ["Samsung phone"])).title.hasPrefix("Your plan runs out around"))
        let n = Digest.build(input(new: ["Samsung phone"]))
        #expect(n.title == "1 new device joined")
        #expect(n.needsAttention)
        #expect(n.points.contains("New on your network: Samsung phone."))
    }

    @Test func outagesAreSummarised() {
        var i = input()
        let s = Date(timeIntervalSince1970: 1_799_950_000)
        i.outagesYesterday = [Outage(start: s, end: s + 600, cause: .internet), Outage(start: s + 3600, end: s + 3900, cause: .internet)]
        #expect(Digest.build(i).points.contains("The internet was down 2 times yesterday, 15 min in total (provider side)."))
    }

    @Test func unlimitedPlan() {
        #expect(Digest.build(input(cap: nil)).points[1] == "This cycle so far: 120 GB.")
    }
}
