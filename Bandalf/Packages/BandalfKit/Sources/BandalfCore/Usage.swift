// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// Cumulative byte counters as a router reports them, always from the **device's** point of view.
public struct ByteCounters: Hashable, Sendable, Codable {
    public var download: UInt64
    public var upload: UInt64
    public init(download: UInt64, upload: UInt64) {
        self.download = download
        self.upload = upload
    }
    public static let zero = ByteCounters(download: 0, upload: 0)
    public var total: UInt64 { download &+ upload }
    public static func + (a: ByteCounters, b: ByteCounters) -> ByteCounters {
        ByteCounters(download: a.download &+ b.download, upload: a.upload &+ b.upload)
    }
}

/// One raw reading of a counter, plus how long the device's current session has lasted if the router says so.
public struct CounterReading: Hashable, Sendable, Codable {
    public var counters: ByteCounters
    /// Seconds since the device (re)connected. A drop means the router started counting again from zero.
    public var sessionSeconds: Int?
    public var at: Date
    public init(counters: ByteCounters, sessionSeconds: Int? = nil, at: Date) {
        self.counters = counters
        self.sessionSeconds = sessionSeconds
        self.at = at
    }
}

/// Turns successive raw readings into usage deltas, surviving counter resets (reconnects, router reboots).
///
/// Rule (vnStat/nlbwmon style): if a counter went *down*, or the session clock went backwards, the router
/// reset it, so everything it now shows is new usage. The very first reading is only a baseline (we can't
/// know when those bytes were used), so it yields zero.
public enum UsageMath {
    public static func delta(from previous: CounterReading?, to current: CounterReading) -> ByteCounters {
        guard let previous else { return .zero }
        let reset =
            current.counters.download < previous.counters.download
            || current.counters.upload < previous.counters.upload
            || isSessionRestart(previous.sessionSeconds, current.sessionSeconds, elapsed: current.at.timeIntervalSince(previous.at))
        if reset { return current.counters }
        return ByteCounters(
            download: current.counters.download - previous.counters.download,
            upload: current.counters.upload - previous.counters.upload
        )
    }

    /// A session restarted between two readings if its clock went backwards, or if the current session is
    /// shorter than the time since the previous reading (it must have begun after that reading).
    ///
    /// Deliberately *not* "the clock advanced less than the wall-clock gap": routers refresh these clocks
    /// lazily (Jio updates uptime only every so often), which would look like a restart and double-count.
    static func isSessionRestart(_ before: Int?, _ after: Int?, elapsed: TimeInterval) -> Bool {
        guard let before, let after else { return false }
        if after < before { return true }
        let jitter = 30.0 // polling delay + router rounding
        return Double(after) + jitter < elapsed
    }
}
