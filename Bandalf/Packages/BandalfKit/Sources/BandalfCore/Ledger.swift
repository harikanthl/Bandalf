// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// What the hub saw for one device in one poll (router-agnostic).
public struct DeviceObservation: Sendable, Hashable {
    public var id: DeviceID
    public var hostname: String?
    public var ipv4: String?
    public var isWired: Bool
    /// nil when the router doesn't count bytes for this device (e.g. wired on Jio AirFiber).
    public var reading: CounterReading?

    public init(id: DeviceID, hostname: String?, ipv4: String?, isWired: Bool, reading: CounterReading?) {
        self.id = id
        self.hostname = hostname
        self.ipv4 = ipv4
        self.isWired = isWired
        self.reading = reading
    }
}

/// Everything Bandalf remembers about one device.
public struct DeviceRecord: Codable, Sendable, Hashable, Identifiable {
    public var id: DeviceID
    public var hostname: String?
    /// The user's own name for it ("Dad's iPhone"). Wins over the hostname.
    public var customName: String?
    public var ipv4: String?
    public var isWired: Bool
    public var firstSeen: Date
    public var lastSeen: Date
    /// Last raw counter reading, to compute the next delta.
    public var lastReading: CounterReading?
    /// Usage per local calendar day, keyed "yyyy-MM-dd".
    public var daily: [String: ByteCounters]

    public var displayName: String {
        if let customName, !customName.isEmpty { return customName }
        if let hostname, !hostname.isEmpty { return hostname }
        return id.isPrivateAddress ? "Private device" : id.mac
    }

    /// True when the router gives us byte counts for this device.
    public var isMeasured: Bool { lastReading != nil }
}

/// Per-device daily usage, built from successive router polls. Pure value type: the app persists it.
public struct UsageLedger: Codable, Sendable, Hashable {
    /// Keyed by MAC string (JSON-friendly).
    public private(set) var records: [String: DeviceRecord] = [:]

    public init() {}

    public var devices: [DeviceRecord] { Array(records.values) }

    public func record(_ id: DeviceID) -> DeviceRecord? { records[id.mac] }

    /// Fold one poll into the ledger. Usage between two polls is attributed to the day of the later poll.
    /// - Returns: what each device used since the previous poll (devices with no counter are omitted).
    @discardableResult
    public mutating func ingest(_ observations: [DeviceObservation], at now: Date, calendar: Calendar = .current) -> [DeviceID: ByteCounters] {
        let day = Self.dayKey(now, calendar: calendar)
        var deltas: [DeviceID: ByteCounters] = [:]
        for obs in observations {
            var rec = records[obs.id.mac] ?? DeviceRecord(
                id: obs.id, hostname: nil, customName: nil, ipv4: nil, isWired: obs.isWired,
                firstSeen: now, lastSeen: now, lastReading: nil, daily: [:]
            )
            if let host = obs.hostname, !host.isEmpty { rec.hostname = host }
            if let ip = obs.ipv4 { rec.ipv4 = ip }
            rec.isWired = obs.isWired
            rec.lastSeen = now
            if let reading = obs.reading {
                let delta = UsageMath.delta(from: rec.lastReading, to: reading)
                deltas[obs.id] = delta
                if delta.total > 0 { rec.daily[day, default: .zero] = rec.daily[day, default: .zero] + delta }
                rec.lastReading = reading
            }
            records[obs.id.mac] = rec
        }
        return deltas
    }

    public mutating func rename(_ id: DeviceID, to name: String?) {
        let trimmed = name?.trimmingCharacters(in: .whitespacesAndNewlines)
        records[id.mac]?.customName = (trimmed?.isEmpty ?? true) ? nil : trimmed
    }

    public func usage(of id: DeviceID, in interval: DateInterval, calendar: Calendar = .current) -> ByteCounters {
        guard let rec = records[id.mac] else { return .zero }
        return Self.dayKeys(in: interval, calendar: calendar).reduce(.zero) { $0 + (rec.daily[$1] ?? .zero) }
    }

    public func total(in interval: DateInterval, calendar: Calendar = .current) -> ByteCounters {
        let keys = Self.dayKeys(in: interval, calendar: calendar)
        return records.values.reduce(.zero) { sum, rec in keys.reduce(sum) { $0 + (rec.daily[$1] ?? .zero) } }
    }

    /// Drop day buckets older than `date` (keeps the ledger small; ~400 days is plenty).
    public mutating func prune(before date: Date, calendar: Calendar = .current) {
        let cutoff = Self.dayKey(date, calendar: calendar)
        for (key, rec) in records {
            records[key]?.daily = rec.daily.filter { $0.key >= cutoff }
        }
    }

    // MARK: Day keys

    public static func dayKey(_ date: Date, calendar: Calendar) -> String {
        let c = calendar.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", c.year!, c.month!, c.day!)
    }

    static func dayKeys(in interval: DateInterval, calendar: Calendar) -> [String] {
        var keys: [String] = []
        var day = calendar.startOfDay(for: interval.start)
        while day < interval.end {
            keys.append(dayKey(day, calendar: calendar))
            guard let next = calendar.date(byAdding: .day, value: 1, to: day) else { break }
            day = next
        }
        return keys
    }
}
