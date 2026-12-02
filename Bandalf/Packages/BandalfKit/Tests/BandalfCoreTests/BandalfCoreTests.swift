// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import BandalfCore

@Suite struct DeviceIDTests {
    @Test func normalisesSeparatorsAndCase() {
        #expect(DeviceID(mac: "00-00-5E-00-53-01")?.mac == "00:00:5e:00:53:01")
        #expect(DeviceID(mac: "0:0:5e:0:53:2")?.mac == "00:00:5e:00:53:02")
        #expect(DeviceID(mac: "not a mac") == nil)
        #expect(DeviceID(mac: "00:00:5e:00:53") == nil)
    }

    @Test func detectsPrivateAddresses() {
        #expect(DeviceID(mac: "da:00:00:00:00:01")!.isPrivateAddress)   // 0xda has bit 0x02 set
        #expect(!DeviceID(mac: "00:00:5e:00:53:01")!.isPrivateAddress)
        #expect(DeviceID(mac: "00:00:5e:00:53:01")!.oui == "00005E")
    }
}

@Suite struct UsageMathTests {
    let t0 = Date(timeIntervalSince1970: 1_000_000)

    func reading(_ down: UInt64, _ up: UInt64, session: Int? = nil, after seconds: TimeInterval = 60) -> CounterReading {
        CounterReading(counters: .init(download: down, upload: up), sessionSeconds: session, at: t0.addingTimeInterval(seconds))
    }

    @Test func firstReadingIsBaseline() {
        #expect(UsageMath.delta(from: nil, to: reading(500, 100)) == .zero)
    }

    @Test func normalGrowth() {
        let a = reading(1_000, 200, session: 600, after: 0)
        let b = reading(1_500, 260, session: 660, after: 60)
        #expect(UsageMath.delta(from: a, to: b) == .init(download: 500, upload: 60))
    }

    @Test func counterDropMeansReset() {
        let a = reading(10_000, 2_000, after: 0)
        let b = reading(300, 50, after: 60)
        #expect(UsageMath.delta(from: a, to: b) == .init(download: 300, upload: 50))
    }

    @Test func sessionRestartWithHigherCountersIsStillReset() {
        // Device reconnected 100 s after the last poll and has since used more than before.
        let a = reading(1_000, 100, session: 10, after: 0)
        let b = reading(5_000, 900, session: 3_500, after: 3_600)
        #expect(UsageMath.delta(from: a, to: b) == .init(download: 5_000, upload: 900))
    }

    @Test func lazilyRefreshedClockIsNotAReset() {
        // Router hadn't refreshed the uptime string between polls: same value 60 s later.
        let a = reading(65_500_000, 70_500_000, session: 7_200, after: 0)
        let b = reading(65_600_000, 70_700_000, session: 7_200, after: 60)
        #expect(UsageMath.delta(from: a, to: b) == .init(download: 100_000, upload: 200_000))
    }

    @Test func pollJitterIsNotAReset() {
        let a = reading(1_000, 100, session: 600, after: 0)
        let b = reading(1_200, 150, session: 655, after: 62) // session advanced 55 s over a 62 s gap
        #expect(UsageMath.delta(from: a, to: b) == .init(download: 200, upload: 50))
    }
}

@Suite struct BillingCycleTests {
    var calendar: Calendar {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "Asia/Kolkata")!
        return c
    }

    func date(_ y: Int, _ m: Int, _ d: Int, _ h: Int = 12) -> Date {
        calendar.date(from: DateComponents(year: y, month: m, day: d, hour: h))!
    }

    @Test func periodStartsOnStartDay() {
        let cycle = BillingCycle(startDay: 15, capBytes: nil)
        let p = cycle.period(containing: date(2026, 12, 2), calendar: calendar)
        #expect(p.start == calendar.startOfDay(for: date(2026, 11, 15)))
        #expect(p.end == calendar.startOfDay(for: date(2026, 12, 15)))
    }

    @Test func startDayClampsInShortMonths() {
        let cycle = BillingCycle(startDay: 31, capBytes: nil)
        let p = cycle.period(containing: date(2027, 3, 5), calendar: calendar)
        #expect(p.start == calendar.startOfDay(for: date(2027, 2, 28)))
        #expect(p.end == calendar.startOfDay(for: date(2027, 3, 31)))
    }

    @Test func forecastHalfwayAtHalfCapIsOnTrackish() {
        let cap: UInt64 = 1_000_000_000_000 // 1000 GB
        let cycle = BillingCycle(startDay: 1, capBytes: cap)
        // Start of day 16 of a 30-day November = 15 days elapsed; 400 GB used → projects 800 GB: on track.
        let f = Forecast(cycle: cycle, used: 400_000_000_000, now: date(2026, 11, 16, 0), calendar: calendar)
        #expect(f.status == .onTrack)
        #expect(f.capReachedAt == nil)
        #expect(f.projectedTotal > 790_000_000_000 && f.projectedTotal < 810_000_000_000)
    }

    @Test func forecastPredictsCapDate() {
        let cap: UInt64 = 1_000_000_000_000
        let cycle = BillingCycle(startDay: 1, capBytes: cap)
        // Day 11 of November, 600 GB used → on pace for ~1.8 TB, cap reached around the 17th.
        let now = date(2026, 11, 11, 0)
        let f = Forecast(cycle: cycle, used: 600_000_000_000, now: now, calendar: calendar)
        #expect(f.status == .watch)
        let reach = try! #require(f.capReachedAt)
        #expect(calendar.component(.day, from: reach) == 17)
    }

    @Test func overCap() {
        let cycle = BillingCycle(startDay: 1, capBytes: 100)
        let f = Forecast(cycle: cycle, used: 150, now: date(2026, 11, 20), calendar: calendar)
        #expect(f.status == .over)
    }
}
