// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import BandalfCore

@Suite struct LedgerTests {
    var calendar: Calendar {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "Asia/Kolkata")!
        return c
    }
    let mac = DeviceID(mac: "da:00:00:00:00:01")!
    let tv = DeviceID(mac: "00:00:5e:00:53:02")!

    func at(_ day: Int, _ hour: Int, _ minute: Int = 0) -> Date {
        calendar.date(from: DateComponents(year: 2026, month: 12, day: day, hour: hour, minute: minute))!
    }

    func obs(_ down: UInt64, _ up: UInt64, session: Int, when: Date) -> DeviceObservation {
        DeviceObservation(id: mac, hostname: "Mac", ipv4: "192.168.31.69", isWired: false,
                          reading: CounterReading(counters: .init(download: down, upload: up), sessionSeconds: session, at: when))
    }

    @Test func firstPollIsBaselineThenDeltasAccrue() {
        var ledger = UsageLedger()
        ledger.ingest([obs(1_000, 100, session: 600, when: at(2, 10))], at: at(2, 10), calendar: calendar)
        ledger.ingest([obs(1_600, 160, session: 660, when: at(2, 10, 1))], at: at(2, 10, 1), calendar: calendar)
        let today = calendar.dateInterval(of: .day, for: at(2, 12))!
        #expect(ledger.usage(of: mac, in: today, calendar: calendar) == .init(download: 600, upload: 60))
        #expect(ledger.record(mac)?.displayName == "Mac")
    }

    @Test func usageLandsOnTheRightDayAndCycle() {
        var ledger = UsageLedger()
        ledger.ingest([obs(0, 0, session: 100, when: at(1, 23, 59))], at: at(1, 23, 59), calendar: calendar)
        ledger.ingest([obs(5_000, 0, session: 160, when: at(2, 0, 0))], at: at(2, 0, 0), calendar: calendar)
        let dec1 = calendar.dateInterval(of: .day, for: at(1, 12))!
        let dec2 = calendar.dateInterval(of: .day, for: at(2, 12))!
        #expect(ledger.usage(of: mac, in: dec1, calendar: calendar) == .zero)
        #expect(ledger.usage(of: mac, in: dec2, calendar: calendar).download == 5_000)

        let cycle = BillingCycle(startDay: 1, capBytes: nil).period(containing: at(2, 12), calendar: calendar)
        #expect(ledger.total(in: cycle, calendar: calendar).download == 5_000)
    }

    @Test func unmeasuredDevicesAreTrackedButNeverCounted() {
        var ledger = UsageLedger()
        let wired = DeviceObservation(id: tv, hostname: "SetTopBox-0750", ipv4: "192.168.31.29", isWired: true, reading: nil)
        ledger.ingest([wired], at: at(2, 10), calendar: calendar)
        ledger.ingest([wired], at: at(2, 11), calendar: calendar)
        #expect(ledger.record(tv)?.isMeasured == false)
        #expect(ledger.record(tv)?.isWired == true)
        #expect(ledger.total(in: calendar.dateInterval(of: .day, for: at(2, 12))!, calendar: calendar) == .zero)
    }

    @Test func renameAndClear() {
        var ledger = UsageLedger()
        ledger.ingest([obs(0, 0, session: 1, when: at(2, 10))], at: at(2, 10), calendar: calendar)
        ledger.rename(mac, to: "  Hari's Mac ")
        #expect(ledger.record(mac)?.displayName == "Hari's Mac")
        ledger.rename(mac, to: "")
        #expect(ledger.record(mac)?.displayName == "Mac")
    }

    @Test func survivesJSONRoundTrip() throws {
        var ledger = UsageLedger()
        ledger.ingest([obs(0, 0, session: 1, when: at(2, 10))], at: at(2, 10), calendar: calendar)
        ledger.ingest([obs(10, 5, session: 61, when: at(2, 10, 1))], at: at(2, 10, 1), calendar: calendar)
        let data = try JSONEncoder().encode(ledger)
        #expect(try JSONDecoder().decode(UsageLedger.self, from: data) == ledger)
    }

    @Test func pruneDropsOldDays() {
        var ledger = UsageLedger()
        ledger.ingest([obs(0, 0, session: 1, when: at(1, 10))], at: at(1, 10), calendar: calendar)
        ledger.ingest([obs(10, 0, session: 61, when: at(1, 10, 1))], at: at(1, 10, 1), calendar: calendar)
        ledger.ingest([obs(30, 0, session: 3_600 * 24, when: at(2, 10, 1))], at: at(2, 10, 1), calendar: calendar)
        ledger.prune(before: at(2, 0), calendar: calendar)
        #expect(ledger.record(mac)?.daily.keys.sorted() == ["2026-12-02"])
    }
}
