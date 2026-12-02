// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation
import SecurityKit
import Testing
@testable import BandalfStore

@Suite struct StoreUsageTests {
    let mac = DeviceID(mac: "da:00:00:00:00:01")!
    let tv = DeviceID(mac: "00:00:5e:00:53:02")!
    let t0 = Date(timeIntervalSince1970: 1_800_000_000) // multiple of 300

    func obs(_ down: UInt64, _ up: UInt64, session: Int, at: Date) -> DeviceObservation {
        DeviceObservation(id: mac, hostname: "Mac", ipv4: "192.168.31.69", isWired: false,
                          reading: CounterReading(counters: .init(download: down, upload: up), sessionSeconds: session, at: at))
    }

    @Test func deltasLandInBucketsAndSum() throws {
        let s = try BandalfStore.inMemory()
        try s.recordPoll([obs(1_000, 100, session: 600, at: t0)], at: t0)
        let d1 = try s.recordPoll([obs(1_500, 150, session: 660, at: t0 + 60)], at: t0 + 60)
        #expect(d1[mac] == .init(download: 500, upload: 50))
        try s.recordPoll([obs(2_500, 250, session: 960, at: t0 + 360)], at: t0 + 360)
        let all = DateInterval(start: t0, duration: 3_600)
        #expect(try s.totalUsage(in: all) == .init(download: 1_500, upload: 150))
        let series = try s.series(in: all, step: 300)
        #expect(series.count == 12)
        #expect(series[0].bytes.download == 500)
        #expect(series[1].bytes.download == 1_000)
        #expect(try s.devices().first?.displayName == "Mac")
    }

    @Test func wiredDeviceTrackedNotMeasured() throws {
        let s = try BandalfStore.inMemory()
        try s.recordPoll([DeviceObservation(id: tv, hostname: "SetTopBox-0750", ipv4: nil, isWired: true, reading: nil)], at: t0)
        let d = try #require(try s.devices().first)
        #expect(d.isWired && !d.isMeasured)
    }

    @Test func renameAndImportLedger() throws {
        let s = try BandalfStore.inMemory()
        var ledger = UsageLedger()
        let cal = Calendar(identifier: .gregorian)
        ledger.ingest([obs(0, 0, session: 1, at: t0)], at: t0, calendar: cal)
        ledger.ingest([obs(900, 90, session: 61, at: t0 + 60)], at: t0 + 60, calendar: cal)
        try s.importLedger(ledger, calendar: cal)
        try s.rename(mac, to: "  Hari's Mac ")
        #expect(try s.devices().first?.displayName == "Hari's Mac")
        let day = cal.dateInterval(of: .day, for: t0)!
        #expect(try s.totalUsage(in: day).download == 900)
        // The imported last reading lets the next poll continue the delta chain.
        let d = try s.recordPoll([obs(1_000, 100, session: 121, at: t0 + 120)], at: t0 + 120)
        #expect(d[mac] == .init(download: 100, upload: 10))
    }
}

@Suite struct StoreFindingTests {
    func f(_ rule: String, _ sev: Severity = .high) -> Finding {
        Finding(source: .nuclei, rule: rule, severity: sev, title: rule, detail: "d", target: "192.168.31.29")
    }

    @Test func findingsTrackNewStillOpenAndResolved() throws {
        let s = try BandalfStore.inMemory()
        let t = Date(timeIntervalSince1970: 1_800_000_000)
        let a = try s.beginScan(tool: "nuclei", at: t)
        #expect(try s.finishScan(a, source: .nuclei, findings: [f("x"), f("y", .low)], at: t) == [f("x").id, f("y").id])
        #expect(try s.openFindings().map(\.finding.rule) == ["x", "y"])

        let b = try s.beginScan(tool: "nuclei", at: t + 86_400)
        #expect(try s.finishScan(b, source: .nuclei, findings: [f("x")], at: t + 86_400).isEmpty) // x still open, y fixed
        let open = try s.openFindings()
        #expect(open.map(\.finding.rule) == ["x"])
        #expect(open.first?.firstSeen == t)

        let c = try s.beginScan(tool: "nuclei", at: t + 172_800)
        #expect(try s.finishScan(c, source: .nuclei, findings: [f("x"), f("y", .low)], at: t + 172_800) == [f("y").id]) // y reopened
        #expect(try s.lastScan(tool: "nuclei")?.count == 2)
    }

    @Test func failedScanDoesNotResolveAnything() throws {
        let s = try BandalfStore.inMemory()
        let a = try s.beginScan(tool: "nuclei")
        try s.finishScan(a, source: .nuclei, findings: [f("x")])
        let b = try s.beginScan(tool: "nuclei")
        try s.finishScan(b, source: .nuclei, findings: [], error: "nuclei timed out")
        #expect(try s.openFindings().count == 1)
    }

    @Test func checksSharingASourceDontResolveEachOther() throws {
        let store = try BandalfStore.inMemory()
        let pw = Finding(source: .router, rule: "router.password.weak", severity: .high, title: "weak", detail: "", target: "r")
        let dns = Finding(source: .router, rule: "dns.forged", severity: .high, title: "dns", detail: "", target: "DNS")
        let s1 = try store.beginScan(tool: "router-password")
        #expect(try store.finishScan(s1, source: .router, findings: [pw]) == [pw.id])
        let s2 = try store.beginScan(tool: "dns")
        #expect(try store.finishScan(s2, source: .router, findings: [dns]) == [dns.id])
        // Both stay open: the DNS check didn't resolve the password finding.
        #expect(Set(try store.openFindings().map(\.id)) == [pw.id, dns.id])
        // The next password scan sees it again: not "new".
        let s3 = try store.beginScan(tool: "router-password")
        #expect(try store.finishScan(s3, source: .router, findings: [pw]).isEmpty)
        // A clean DNS check resolves only the DNS finding.
        let s4 = try store.beginScan(tool: "dns")
        _ = try store.finishScan(s4, source: .router, findings: [])
        #expect(try store.openFindings().map(\.id) == [pw.id])
    }

    @Test func gapsAreSpreadAndPartsAddUp() {
        let now = Date(timeIntervalSince1970: 1_800_003_000)
        let bucket = Int64(now.timeIntervalSince1970) / 300 * 300
        let parts = BandalfStore.spread(ByteCounters(download: 1_000_003, upload: 7), from: now - 3600, to: now, bucket: bucket)
        #expect(parts.count == 12)
        #expect(parts.reduce(UInt64(0)) { $0 + $1.1.download } == 1_000_003)
        #expect(parts.reduce(UInt64(0)) { $0 + $1.1.upload } == 7)
        #expect(BandalfStore.spread(ByteCounters(download: 5, upload: 0), from: now - 60, to: now, bucket: bucket).count == 1)
    }

    @Test func dailySeriesFollowsCalendarDays() throws {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(identifier: "America/New_York")!
        let store = try BandalfStore.inMemory()
        // 2026-03-08 is 23 hours long in New York (DST starts).
        let start = cal.date(from: DateComponents(year: 2026, month: 3, day: 7))!
        let end = cal.date(from: DateComponents(year: 2026, month: 3, day: 10))!
        let days = try store.dailySeries(in: DateInterval(start: start, end: end), calendar: cal)
        #expect(days.map { cal.component(.day, from: $0.start) } == [7, 8, 9])
        #expect(days.allSatisfy { cal.component(.hour, from: $0.start) == 0 })
    }
}

@Suite struct FindingEPSSStorage {
    @Test func epssSurvivesAScan() throws {
        let s = try BandalfStore.inMemory()
        var f = Finding(source: .nvd, rule: "firmware.CVE-2023-1389", severity: .high, title: "t", detail: "d", target: "192.0.2.1", cves: ["CVE-2023-1389"])
        f.epss = 0.944
        f.epssPercentile = 0.9996
        let scan = try s.beginScan(tool: "firmware")
        _ = try s.finishScan(scan, source: .nvd, findings: [f])
        let stored = try #require(try s.openFindings().first)
        #expect(stored.finding.epss == 0.944 && stored.finding.epssPercentile == 0.9996)
    }
}


@Suite struct ObservationLedger {
    @Test func firstAndLastSeenWithSources() throws {
        let s = try BandalfStore.inMemory()
        let cam = LedgerObservation.device(DeviceID(mac: "00:00:5e:00:53:01")!)
        let t0 = Date(timeIntervalSince1970: 1_796_000_000), t1 = t0.addingTimeInterval(86_400)
        try s.recordObservations([LedgerObservation(subject: cam, kind: "open-port", value: "554", source: "portprobe", reference: "scan:1"),
                                  LedgerObservation(subject: cam, kind: "open-port", value: "80", source: "portprobe", reference: "scan:1")], at: t0)
        try s.recordObservations([LedgerObservation(subject: cam, kind: "open-port", value: "554", source: "portprobe", reference: "scan:2"),
                                  LedgerObservation(subject: cam, kind: "open-port", value: "23", source: "portprobe", reference: "scan:2")], at: t1)
        let ports = try s.observations(subject: cam, kind: "open-port")
        #expect(Set(ports.map(\.value)) == ["554", "80", "23"])
        let rtsp = try #require(ports.first { $0.value == "554" })
        #expect(rtsp.firstSeen == t0 && rtsp.lastSeen == t1 && rtsp.count == 2 && rtsp.reference == "scan:2")
        // Port 80 wasn't seen in the latest scan: it's closed now.
        #expect(try s.lastObserved(kind: "open-port") == t1)
        #expect(ports.first { $0.value == "80" }?.lastSeen == t0)
        #expect(try s.observations(subject: cam, since: t1).count == 2)
    }

    @Test func findingHistoryIncludesResolved() throws {
        let s = try BandalfStore.inMemory()
        let telnet = Finding(source: .portProbe, rule: "open.23", severity: .high, title: "Telnet open", detail: "d", target: "192.0.2.40:23")
        let other = Finding(source: .portProbe, rule: "open.21", severity: .medium, title: "FTP open", detail: "d", target: "192.0.2.41:21")
        _ = try s.finishScan(try s.beginScan(tool: "portprobe"), source: .portProbe, findings: [telnet, other])
        _ = try s.finishScan(try s.beginScan(tool: "portprobe"), source: .portProbe, findings: [other])
        let h = try s.findingHistory(targets: ["192.0.2.40"])
        #expect(h.count == 1 && h[0].finding.finding.rule == "open.23" && h[0].resolvedAt != nil)
    }
}
