// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import BandalfCore

@Suite struct UsageBaselineTests {
    var cal: Calendar = {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "UTC")!
        return c
    }()
    let mb: UInt64 = 1_000_000

    /// `days` of hourly history before `end`; `usage(hourOfDay)` gives (down, up).
    func history(days: Int, before end: Date, _ usage: (Int) -> (UInt64, UInt64)) -> [HourUsage] {
        (1...(days * 24)).map { i in
            let start = end.addingTimeInterval(-Double(i) * 3600)
            let (d, u) = usage(cal.component(.hour, from: start))
            return HourUsage(start: start, bytes: ByteCounters(download: d, upload: u))
        }
    }

    var threeAM: Date { cal.date(from: DateComponents(year: 2026, month: 12, day: 20, hour: 3))! }

    @Test func aCameraUploadingAtNightIsUnusual() {
        // A camera: about 20 MB up an hour, all day.
        let h = history(days: 14, before: threeAM) { _ in (2 * mb, 20 * mb) }
        let hour = HourUsage(start: threeAM, bytes: ByteCounters(download: 3 * mb, upload: 1_200 * mb))
        let found = UsageBaseline.check(hour, history: h, knownSince: .distantPast, calendar: cal)
        #expect(found.count == 1)
        #expect(found[0].direction == .upload && found[0].usual == 20 * mb && found[0].ratio >= 50)
    }

    @Test func aHabitAtTheSameHourIsNot() {
        // A console that downloads ~5 GB every night at 03:00.
        let h = history(days: 14, before: threeAM) { hour in hour == 3 ? (5_000 * mb, 50 * mb) : (100 * mb, 10 * mb) }
        let hour = HourUsage(start: threeAM, bytes: ByteCounters(download: 6_000 * mb, upload: 40 * mb))
        #expect(UsageBaseline.check(hour, history: h, knownSince: .distantPast, calendar: cal).isEmpty)
    }

    @Test func smallDevicesStayQuietAndOneOldSpikeDoesNotSkew() {
        // A smart plug: 2 MB an hour, one 900 MB spike ten days ago.
        var h = history(days: 14, before: threeAM) { _ in (2 * mb, 1 * mb) }
        h[10 * 24] = HourUsage(start: h[10 * 24].start, bytes: ByteCounters(download: 900 * mb, upload: 1 * mb))
        let small = HourUsage(start: threeAM, bytes: ByteCounters(download: 40 * mb, upload: 1 * mb))
        #expect(UsageBaseline.check(small, history: h, knownSince: .distantPast, calendar: cal).isEmpty, "under the floor")
        let big = HourUsage(start: threeAM, bytes: ByteCounters(download: 800 * mb, upload: 1 * mb))
        #expect(UsageBaseline.check(big, history: h, knownSince: .distantPast, calendar: cal).map(\.direction) == [.download])
    }

    @Test func needsAWeekAndRespectsTheFloorOverride() {
        let h = history(days: 14, before: threeAM) { _ in (2 * mb, 20 * mb) }
        let hour = HourUsage(start: threeAM, bytes: ByteCounters(download: 3 * mb, upload: 1_200 * mb))
        let fiveDaysAgo = threeAM.addingTimeInterval(-5 * 86_400)
        #expect(UsageBaseline.check(hour, history: h, knownSince: fiveDaysAgo, calendar: cal).isEmpty, "five days isn't enough")
        #expect(UsageBaseline.check(hour, history: h, knownSince: .distantPast, floorOverride: 2_000 * mb, calendar: cal).isEmpty,
                "the person said: only above 2 GB an hour")
    }
}
