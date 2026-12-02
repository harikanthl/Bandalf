// SPDX-License-Identifier: GPL-3.0-or-later
//
// Preferences that change what Bandalf tells the person. Each is the machine half of an approved memory ("No
// notifications at night", "The PS5's downloads are game updates; only tell me above 20 GB an hour"): the memory
// keeps the words and where they came from, the rule string next to it says exactly what to do. Rules are a
// small fixed vocabulary, so nothing a model writes can do more than these three things, and only once the person
// approves it.
//
//   quiet-hours 23:00-07:00         no notifications or pop-outs in that window (alerts are still listed)
//   mute-spikes                     no usage-spike alerts for the memory's device
//   spike-threshold 20000000000     usage-spike alerts for the memory's device only above this many bytes an hour

import Foundation

public enum AlertPreference: Hashable, Sendable {
    /// Minutes after midnight, local time. A window that crosses midnight (23:00–07:00) is fine.
    case quietHours(start: Int, end: Int)
    case muteSpikes(DeviceID)
    case spikeThreshold(DeviceID, bytes: UInt64)

    /// Parse a memory's rule. `device` is the memory's device scope; device rules need one.
    public static func parse(_ rule: String, device: DeviceID?) -> AlertPreference? {
        let parts = rule.trimmingCharacters(in: .whitespaces).split(separator: " ", maxSplits: 1).map(String.init)
        switch parts.first {
        case "quiet-hours":
            guard parts.count == 2 else { return nil }
            let range = parts[1].split(separator: "-").map(String.init)
            guard range.count == 2, let a = minutes(range[0]), let b = minutes(range[1]), a != b else { return nil }
            return .quietHours(start: a, end: b)
        case "mute-spikes":
            return device.map { .muteSpikes($0) }
        case "spike-threshold":
            // Between 100 MB and 1 TB an hour: above that it's muting in disguise, which `mute-spikes` says openly.
            guard let device, parts.count == 2, let bytes = UInt64(parts[1]), (100_000_000...1_000_000_000_000).contains(bytes) else { return nil }
            return .spikeThreshold(device, bytes: bytes)
        default:
            return nil
        }
    }

    /// The rule string, the inverse of `parse`.
    public var rule: String {
        switch self {
        case .quietHours(let a, let b): "quiet-hours \(Self.clock(a))-\(Self.clock(b))"
        case .muteSpikes: "mute-spikes"
        case .spikeThreshold(_, let bytes): "spike-threshold \(bytes)"
        }
    }

    /// The plain-words memory text for a rule, when the person adds one without writing their own.
    public func sentence(deviceName: String?) -> String {
        let name = deviceName ?? "this device"
        switch self {
        case .quietHours(let a, let b):
            return "No notifications between \(Self.clock(a)) and \(Self.clock(b)); security alerts still come through."
        case .muteSpikes:
            return "Don't alert about \(name)'s heavy data use."
        case .spikeThreshold(_, let bytes):
            return "Only alert about \(name)'s data use above \(ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .decimal)) in an hour."
        }
    }

    static func minutes(_ s: String) -> Int? {
        let hm = s.split(separator: ":").compactMap { Int($0) }
        guard hm.count == 2, (0..<24).contains(hm[0]), (0..<60).contains(hm[1]) else { return nil }
        return hm[0] * 60 + hm[1]
    }

    public static func clock(_ minutes: Int) -> String { String(format: "%02d:%02d", minutes / 60, minutes % 60) }
}

/// All approved preferences, applied to what the alert rules raised.
public struct AlertPreferences: Sendable, Hashable {
    public var items: [AlertPreference]

    public init(_ items: [AlertPreference] = []) { self.items = items }

    /// Per-device spike thresholds that replace the default.
    public var spikeThresholds: [DeviceID: UInt64] {
        var out: [DeviceID: UInt64] = [:]
        for case .spikeThreshold(let id, let bytes) in items { out[id] = max(out[id] ?? 0, bytes) }
        return out
    }

    public func isMuted(_ alert: NetworkAlert) -> Bool {
        guard case .usageSpike(let id, _, _, _) = alert else { return false }
        return items.contains(.muteSpikes(id))
    }

    /// Inside any quiet-hours window at `now` (local time by default).
    public func isQuiet(at now: Date, calendar: Calendar = .current) -> Bool {
        let c = calendar.dateComponents([.hour, .minute], from: now)
        let m = (c.hour ?? 0) * 60 + (c.minute ?? 0)
        return items.contains { p in
            guard case .quietHours(let a, let b) = p else { return false }
            return a < b ? (m >= a && m < b) : (m >= a || m < b)
        }
    }
}
