// SPDX-License-Identifier: GPL-3.0-or-later
//
// "Unusual for this device", not "a lot": each device is compared with itself. For the hour that just ended,
// its download and upload are set against what it did at the same time of day over the last two weeks (that
// hour and the ones either side, so a habit that drifts by an hour still counts as normal). The typical value is
// the median and the spread the median absolute deviation, so one past spike can't drag either.
//
// An hour is unusual only when all three hold: far outside the device's own spread, several times its usual
// amount, and above a floor (so a smart plug going from 2 MB to 12 MB stays quiet). Upload has its own, lower
// floor: a camera or plug suddenly *sending* a lot is the more telling change. Nothing is said until the device
// has a week of history. Pure: the app passes hourly totals in and decides what to do with what comes out.

import Foundation

public struct HourUsage: Sendable, Hashable {
    public var start: Date
    public var bytes: ByteCounters

    public init(start: Date, bytes: ByteCounters) {
        self.start = start
        self.bytes = bytes
    }
}

public enum UsageBaseline {
    public enum Direction: String, Sendable, Hashable { case download, upload }

    public struct Unusual: Sendable, Hashable {
        public var direction: Direction
        public var bytes: UInt64
        /// The device's typical amount for that hour (median).
        public var usual: UInt64
        public var hourStart: Date
        /// How far outside its spread, in robust standard deviations.
        public var score: Double

        public var ratio: Double { Double(bytes) / Double(max(usual, 1)) }
    }

    public struct Settings: Sendable, Hashable {
        public var minDays = 7
        public var lookbackDays = 14
        public var neighbourHours = 1
        public var minScore = 6.0
        public var minRatio = 5.0
        public var downloadFloor: UInt64 = 300_000_000
        public var uploadFloor: UInt64 = 100_000_000
        /// The spread never counts as smaller than this, so a device that's always idle doesn't alarm at 30 MB.
        public var spreadFloor: Double = 5_000_000
        /// Its usual never counts as smaller than this, for the ratio.
        public var usualFloor: UInt64 = 10_000_000

        public init() {}
    }

    /// Whether `hour` is unusual for a device with this `history` (hourly totals, older hours, zero hours included).
    /// `knownSince` is when Bandalf first saw the device: hours before it are unknown, not zero.
    /// `floorOverride` raises both floors (a person's "only above N GB an hour" preference).
    public static func check(_ hour: HourUsage, history: [HourUsage], knownSince: Date, settings: Settings = Settings(),
                             floorOverride: UInt64? = nil, calendar: Calendar = .current) -> [Unusual] {
        let windowStart = max(knownSince, calendar.date(byAdding: .day, value: -settings.lookbackDays, to: hour.start) ?? knownSince)
        let past = history.filter { $0.start >= windowStart && $0.start < hour.start }
        let days = Set(past.map { calendar.startOfDay(for: $0.start) }).count
        guard days >= settings.minDays else { return [] }

        // Each nearby hour of day on its own (that hour, and `neighbourHours` either side): the busiest of them is
        // "usual", so a habit that drifts by an hour is still a habit. Pooling them would let quiet neighbours
        // outvote a real 3 am routine.
        let targetHour = calendar.component(.hour, from: hour.start)
        let groups = (-settings.neighbourHours...settings.neighbourHours).map { offset -> [HourUsage] in
            let h = (targetHour + offset + 24) % 24
            return past.filter { calendar.component(.hour, from: $0.start) == h }
        }.filter { $0.count >= settings.minDays }
        guard !groups.isEmpty else { return [] }

        var out: [Unusual] = []
        for direction in [Direction.download, .upload] {
            let value: (HourUsage) -> UInt64 = { direction == .download ? $0.bytes.download : $0.bytes.upload }
            let x = value(hour)
            let floor = max(direction == .download ? settings.downloadFloor : settings.uploadFloor, floorOverride ?? 0)
            guard x >= floor else { continue }
            // The busiest nearby hour's median, with that hour's own spread.
            let stats = groups.map { g -> (median: Double, mad: Double) in
                let values = g.map { Double(value($0)) }.sorted()
                let median = Self.median(values)
                return (median, Self.median(values.map { abs($0 - median) }.sorted()))
            }
            let (median, mad) = stats.max { $0.median < $1.median }!
            let spread = max(1.4826 * mad, settings.spreadFloor)
            let score = (Double(x) - median) / spread
            let usual = UInt64(max(median, 0))
            let ratio = Double(x) / Double(max(usual, settings.usualFloor))
            if score >= settings.minScore, ratio >= settings.minRatio {
                out.append(Unusual(direction: direction, bytes: x, usual: usual, hourStart: hour.start, score: (score * 10).rounded() / 10))
            }
        }
        return out
    }

    static func median(_ sorted: [Double]) -> Double {
        guard !sorted.isEmpty else { return 0 }
        let m = sorted.count / 2
        return sorted.count % 2 == 1 ? sorted[m] : (sorted[m - 1] + sorted[m]) / 2
    }
}
