// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// An ISP plan: a data cap that resets on a fixed day each month.
public struct BillingCycle: Hashable, Sendable, Codable {
    /// Day of month the cycle starts (1–31). Months shorter than this start on their last day.
    public var startDay: Int
    /// Cap in bytes (decimal: 1000 GB = 1_000_000_000_000), or nil for unlimited.
    public var capBytes: UInt64?

    public init(startDay: Int, capBytes: UInt64?) {
        self.startDay = min(max(startDay, 1), 31)
        self.capBytes = capBytes
    }

    /// The cycle containing `date`.
    public func period(containing date: Date, calendar: Calendar = .current) -> DateInterval {
        let thisMonthStart = start(inMonthOf: date, calendar: calendar)
        let start: Date
        if date >= thisMonthStart {
            start = thisMonthStart
        } else {
            let lastMonth = calendar.date(byAdding: .month, value: -1, to: date)!
            start = self.start(inMonthOf: lastMonth, calendar: calendar)
        }
        let nextMonth = calendar.date(byAdding: .month, value: 1, to: start)!
        let end = self.start(inMonthOf: nextMonth, calendar: calendar)
        return DateInterval(start: start, end: end)
    }

    private func start(inMonthOf date: Date, calendar: Calendar) -> Date {
        var comps = calendar.dateComponents([.year, .month], from: date)
        let days = calendar.range(of: .day, in: .month, for: calendar.date(from: comps)!)!.count
        comps.day = min(startDay, days)
        return calendar.startOfDay(for: calendar.date(from: comps)!)
    }
}

/// Where this cycle is heading if usage continues at the average rate so far.
public struct Forecast: Hashable, Sendable {
    public let used: UInt64
    public let projectedTotal: UInt64
    /// When the cap is reached at the current pace; nil if it won't be this cycle (or there's no cap).
    public let capReachedAt: Date?
    public let fractionOfCapUsed: Double?

    public enum Status: Sendable { case onTrack, watch, over }
    /// on track < 90% projected; watch: projected to exceed or ≥ 90%; over: already past the cap.
    public var status: Status {
        guard let fractionOfCapUsed, let projected = projectedFraction else { return .onTrack }
        if fractionOfCapUsed >= 1 { return .over }
        return projected >= 0.9 ? .watch : .onTrack
    }
    let projectedFraction: Double?

    public init(cycle: BillingCycle, used: UInt64, now: Date, calendar: Calendar = .current) {
        let period = cycle.period(containing: now, calendar: calendar)
        let elapsed = max(now.timeIntervalSince(period.start), 3600) // avoid wild projections in the first hour
        let rate = Double(used) / elapsed // bytes per second
        let projected = Double(used) + rate * max(period.end.timeIntervalSince(now), 0)
        self.used = used
        self.projectedTotal = UInt64(projected.rounded())
        if let cap = cycle.capBytes, cap > 0 {
            fractionOfCapUsed = Double(used) / Double(cap)
            projectedFraction = projected / Double(cap)
            if used >= cap {
                capReachedAt = now
            } else if rate > 0 {
                let reach = now.addingTimeInterval((Double(cap) - Double(used)) / rate)
                capReachedAt = reach < period.end ? reach : nil
            } else {
                capReachedAt = nil
            }
        } else {
            fractionOfCapUsed = nil
            projectedFraction = nil
            capReachedAt = nil
        }
    }
}
