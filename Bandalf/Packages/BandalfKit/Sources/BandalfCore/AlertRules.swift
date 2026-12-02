// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// Something worth telling the user about. The app decides how to show it (notch pop-out, notification).
public enum NetworkAlert: Hashable, Sendable {
    case newDevice(id: DeviceID, name: String)
    case usageSpike(id: DeviceID, name: String, bytes: UInt64, window: TimeInterval)
    case capThreshold(percent: Int, used: UInt64, cap: UInt64)
}

/// Pure alert logic: feed it each poll, it says what to raise. Keeps its own memory of what it already said,
/// so the same thing is never announced twice. Codable so the app can persist it across launches.
public struct AlertRules: Codable, Sendable, Hashable {
    /// A device using more than this inside `spikeWindow` triggers a spike alert.
    public var spikeBytes: UInt64 = 2_000_000_000
    public var spikeWindow: TimeInterval = 3_600
    /// Don't repeat a spike alert for the same device within this period.
    public var spikeCooldown: TimeInterval = 3 * 3_600
    public var capThresholds: [Int] = [80, 100]

    private var recent: [String: [Sample]] = [:]
    private var lastSpike: [String: Date] = [:]
    /// "cycleStartISO|percent" keys already announced.
    private var announcedCaps: Set<String> = []

    struct Sample: Codable, Hashable, Sendable {
        var at: Date
        var bytes: UInt64
    }

    public init() {}

    /// - Parameters:
    ///   - newDevices: devices seen for the first time this poll (pass none on the very first poll ever).
    ///   - deltas: what each device used since the last poll.
    ///   - names: display names for the message.
    public mutating func evaluate(
        newDevices: [DeviceID],
        deltas: [DeviceID: ByteCounters],
        names: [DeviceID: String],
        cycleStart: Date,
        cycleUsed: UInt64,
        cap: UInt64?,
        now: Date,
        spikeThresholds: [DeviceID: UInt64] = [:]
    ) -> [NetworkAlert] {
        var alerts: [NetworkAlert] = newDevices.map { .newDevice(id: $0, name: names[$0] ?? $0.mac) }

        for (id, delta) in deltas where delta.total > 0 {
            var samples = (recent[id.mac] ?? []).filter { now.timeIntervalSince($0.at) < spikeWindow }
            samples.append(Sample(at: now, bytes: delta.total))
            recent[id.mac] = samples
            let inWindow = samples.reduce(UInt64(0)) { $0 &+ $1.bytes }
            let cooledDown = lastSpike[id.mac].map { now.timeIntervalSince($0) > spikeCooldown } ?? true
            // A preference can raise one device's bar ("the PS5 downloads big game updates").
            if inWindow >= (spikeThresholds[id] ?? spikeBytes), cooledDown {
                lastSpike[id.mac] = now
                alerts.append(.usageSpike(id: id, name: names[id] ?? id.mac, bytes: inWindow, window: spikeWindow))
            }
        }
        // Forget devices that went quiet.
        recent = recent.filter { !$0.value.isEmpty && now.timeIntervalSince($0.value.last!.at) <= spikeWindow }

        if let cap, cap > 0 {
            let percent = Int((Double(cycleUsed) / Double(cap) * 100).rounded(.down))
            let cycleKey = ISO8601DateFormatter().string(from: cycleStart)
            // Announce only the highest newly-crossed threshold.
            if let crossed = capThresholds.sorted().last(where: { percent >= $0 }) {
                let key = "\(cycleKey)|\(crossed)"
                if !announcedCaps.contains(key) {
                    capThresholds.filter { $0 <= crossed }.forEach { announcedCaps.insert("\(cycleKey)|\($0)") }
                    alerts.append(.capThreshold(percent: crossed, used: cycleUsed, cap: cap))
                }
            }
        }
        return alerts
    }
}
