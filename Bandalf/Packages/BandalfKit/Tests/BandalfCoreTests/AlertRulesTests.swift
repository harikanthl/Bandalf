// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import BandalfCore

@Suite struct AlertRulesTests {
    let tv = DeviceID(mac: "00:00:5e:00:53:02")!
    let t0 = Date(timeIntervalSince1970: 2_000_000_000)
    let cycleStart = Date(timeIntervalSince1970: 1_999_000_000)

    func run(_ rules: inout AlertRules, new: [DeviceID] = [], deltas: [DeviceID: ByteCounters] = [:],
             used: UInt64 = 0, cap: UInt64? = nil, at offset: TimeInterval) -> [NetworkAlert] {
        rules.evaluate(newDevices: new, deltas: deltas, names: [tv: "TV"], cycleStart: cycleStart,
                       cycleUsed: used, cap: cap, now: t0.addingTimeInterval(offset))
    }

    @Test func newDeviceAnnounced() {
        var r = AlertRules()
        #expect(run(&r, new: [tv], at: 0) == [.newDevice(id: tv, name: "TV")])
    }

    @Test func spikeOnceThenCooldown() {
        var r = AlertRules()
        let chunk = ByteCounters(download: 700_000_000, upload: 0)
        #expect(run(&r, deltas: [tv: chunk], at: 0).isEmpty)
        #expect(run(&r, deltas: [tv: chunk], at: 60).isEmpty)
        let third = run(&r, deltas: [tv: chunk], at: 120)
        #expect(third.count == 1)
        if case .usageSpike(_, _, let bytes, _) = third.first { #expect(bytes == 2_100_000_000) } else { Issue.record("expected spike") }
        #expect(run(&r, deltas: [tv: chunk], at: 180).isEmpty) // cooling down
    }

    @Test func slowUsageIsNotASpike() {
        var r = AlertRules()
        // 600 MB per 20 min = 1.8 GB/hour, under the 2 GB/hour threshold.
        for i in 0..<6 { #expect(run(&r, deltas: [tv: .init(download: 600_000_000, upload: 0)], at: Double(i) * 1_200).isEmpty) }
    }

    @Test func capThresholdsAnnouncedOncePerCycle() {
        var r = AlertRules()
        let cap: UInt64 = 1_000
        #expect(run(&r, used: 790, cap: cap, at: 0).isEmpty)
        #expect(run(&r, used: 810, cap: cap, at: 60) == [.capThreshold(percent: 80, used: 810, cap: cap)])
        #expect(run(&r, used: 850, cap: cap, at: 120).isEmpty)
        #expect(run(&r, used: 1_010, cap: cap, at: 180) == [.capThreshold(percent: 100, used: 1_010, cap: cap)])
    }

    @Test func jumpingStraightPastBothAnnouncesOnlyTheHighest() {
        var r = AlertRules()
        #expect(run(&r, used: 1_200, cap: 1_000, at: 0) == [.capThreshold(percent: 100, used: 1_200, cap: 1_000)])
        #expect(run(&r, used: 1_300, cap: 1_000, at: 60).isEmpty)
    }
}
