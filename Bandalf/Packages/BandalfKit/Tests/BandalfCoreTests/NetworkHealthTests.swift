// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import BandalfCore

@Suite struct NetworkHealthTests {
    @Test func speedParse() throws {
        let json = #"{"base_rtt":67.1,"dl_bytes_transferred":22314205,"dl_throughput":14740825,"interface_name":"en1","responsiveness":90.98,"test_endpoint":"edge.aaplimg.com","ul_bytes_transferred":65404922,"ul_throughput":47940624}"#
        let s = try #require(SpeedResult.parse(Data(json.utf8)))
        #expect(SpeedResult.mbps(s.downloadBps) == "14.7 Mbit/s")
        #expect(s.bytesUsed == 87_719_127 && s.responsivenessLabel == "Low" && s.interface == "en1")
        #expect(SpeedResult.parse(Data("{}".utf8)) == nil)
    }

    @Test func outagesNeedTwoFailuresAndKnowTheCause() {
        var t = OutageTracker()
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(t.record(routerOK: true, internetOK: false, at: t0) == nil)                       // one blip
        #expect(t.record(routerOK: true, internetOK: true, at: t0 + 60) == nil)                   // recovered
        #expect(t.record(routerOK: true, internetOK: false, at: t0 + 120) == nil)
        guard case .started(let o)? = t.record(routerOK: true, internetOK: false, at: t0 + 180) else { Issue.record("no start"); return }
        #expect(o.cause == .internet && o.start == t0 + 120)
        #expect(t.record(routerOK: true, internetOK: false, at: t0 + 240) == nil)
        guard case .ended(let e)? = t.record(routerOK: true, internetOK: true, at: t0 + 300) else { Issue.record("no end"); return }
        #expect(e.duration == 180)
        _ = t.record(routerOK: false, internetOK: false, at: t0 + 400)
        guard case .started(let r)? = t.record(routerOK: false, internetOK: false, at: t0 + 460) else { Issue.record("no router start"); return }
        #expect(r.cause == .router)
    }

    @Test func appUsagePerProcess() {
        let a = AppUsage.parse(",bytes_in,bytes_out,\nSafari.123,1000,100,\nSafari.456,500,50,\nzoom.us.77,9000,8000,\nbadline\n")
        #expect(a[123]?.name == "Safari" && a[77]?.name == "zoom.us" && a.count == 3)
        // 456 exited; 123 grew; 78 is new; pid 77 now belongs to another program.
        let b = AppUsage.parse(",bytes_in,bytes_out,\nSafari.123,1600,100,\nNotes.78,40,4,\nmdworker.77,10,0,\n")
        let d = AppUsage.delta(a, b)
        #expect(d[123] == ByteCounters(download: 600, upload: 0))
        #expect(d[78] == ByteCounters(download: 40, upload: 4))
        #expect(d[77] == ByteCounters(download: 10, upload: 0))
        #expect(d[456] == nil)
    }

    @Test func sleepEndsAnOutageAtItsLastFailingCheck() {
        var t = OutageTracker()
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        _ = t.record(routerOK: true, internetOK: false, at: t0)
        _ = t.record(routerOK: true, internetOK: false, at: t0 + 60)
        _ = t.record(routerOK: true, internetOK: false, at: t0 + 120)
        guard case .ended(let o)? = t.paused(at: t0 + 30_000) else { Issue.record("not ended"); return }
        #expect(o.end == t0 + 120)            // not the 8 hours of sleep
        #expect(t.current == nil)
        // A single failure before sleep doesn't backdate the next outage.
        _ = t.record(routerOK: true, internetOK: false, at: t0 + 40_000)
        _ = t.paused(at: t0 + 50_000)
        _ = t.record(routerOK: true, internetOK: false, at: t0 + 60_000)
        guard case .started(let n)? = t.record(routerOK: true, internetOK: false, at: t0 + 60_060) else { Issue.record("no start"); return }
        #expect(n.start == t0 + 60_000)
    }
}
