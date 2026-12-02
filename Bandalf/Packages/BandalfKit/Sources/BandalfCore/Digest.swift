// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// The morning summary: yesterday's data, the plan, what joined the network, and the security state, in a few plain
/// lines. Pure: the app gathers the numbers, this decides what's worth saying and in what order.
public struct Digest: Codable, Sendable, Hashable, Identifiable {
    public struct Input: Sendable {
        public var day: Date
        public var yesterday: ByteCounters
        /// Busiest devices yesterday, most first.
        public var topDevices: [(name: String, bytes: UInt64)]
        public var cycleUsed: UInt64
        public var cap: UInt64?
        public var projected: UInt64
        public var capReachedAt: Date?
        public var daysLeft: Int
        /// Devices that joined in the last day (names, or "unknown Samsung phone" style descriptions).
        public var newDevices: [String]
        public var untrustedDevices: Int
        /// The security posture's headline and whether it needs action.
        public var securityHeadline: String
        public var securityNeedsAction: Bool
        public var alertsYesterday: Int
        /// Outages that started yesterday.
        public var outagesYesterday: [Outage] = []

        public init(day: Date, yesterday: ByteCounters, topDevices: [(name: String, bytes: UInt64)], cycleUsed: UInt64,
                    cap: UInt64?, projected: UInt64, capReachedAt: Date?, daysLeft: Int, newDevices: [String],
                    untrustedDevices: Int, securityHeadline: String, securityNeedsAction: Bool, alertsYesterday: Int,
                    outagesYesterday: [Outage] = []) {
            self.day = day; self.yesterday = yesterday; self.topDevices = topDevices; self.cycleUsed = cycleUsed
            self.cap = cap; self.projected = projected; self.capReachedAt = capReachedAt; self.daysLeft = daysLeft
            self.newDevices = newDevices; self.untrustedDevices = untrustedDevices; self.securityHeadline = securityHeadline
            self.securityNeedsAction = securityNeedsAction; self.alertsYesterday = alertsYesterday
            self.outagesYesterday = outagesYesterday
        }
    }

    public var id: Date { day }
    public var day: Date
    /// Notification title: the one thing that matters most today.
    public var title: String
    /// Notification body: two short sentences.
    public var summary: String
    /// The full digest, one point per line (shown in the app, sent to assistants).
    public var points: [String]
    /// True when something needs the person (plan at risk, new or untrusted device, security action).
    public var needsAttention: Bool
    /// An AI-written version, when the person turned that on and a model answered.
    public var prose: String?

    static func size(_ b: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: b), countStyle: .decimal)
    }

    public static func build(_ i: Input) -> Digest {
        var points: [String] = []
        let used = size(i.yesterday.total)
        let top = i.topDevices.prefix(3).filter { $0.bytes > 0 }
        if i.yesterday.total == 0 {
            points.append("No data was used yesterday (or Bandalf couldn't reach the router).")
        } else {
            let who = top.map { "\($0.name) \(size($0.bytes))" }.joined(separator: ", ")
            points.append("Yesterday: \(used) (↓ \(size(i.yesterday.download)), ↑ \(size(i.yesterday.upload)))" + (who.isEmpty ? "." : ". Most: \(who)."))
        }

        var planAtRisk = false
        if let cap = i.cap, cap > 0 {
            let pct = Int((Double(i.cycleUsed) / Double(cap) * 100).rounded())
            var line = "Plan: \(size(i.cycleUsed)) of \(size(cap)) used (\(pct)%), \(i.daysLeft) day\(i.daysLeft == 1 ? "" : "s") left."
            if let at = i.capReachedAt {
                planAtRisk = true
                line += " At this pace you'll hit the cap on \(at.formatted(.dateTime.month(.abbreviated).day()))."
            } else {
                line += " On track for about \(size(i.projected))."
            }
            points.append(line)
        } else {
            points.append("This cycle so far: \(size(i.cycleUsed)).")
        }

        if !i.newDevices.isEmpty {
            points.append("New on your network: \(i.newDevices.prefix(4).joined(separator: ", "))\(i.newDevices.count > 4 ? " and \(i.newDevices.count - 4) more" : "").")
        }
        if i.untrustedDevices > 0 {
            points.append("\(i.untrustedDevices) device\(i.untrustedDevices == 1 ? " isn't" : "s aren't") marked as yours yet.")
        }
        points.append("Security: \(i.securityHeadline).")
        if !i.outagesYesterday.isEmpty {
            let minutes = Int((i.outagesYesterday.compactMap(\.duration).reduce(0, +) / 60).rounded())
            let provider = i.outagesYesterday.filter { $0.cause == .internet }.count
            let side = provider == i.outagesYesterday.count ? " (provider side)" : provider == 0 ? " (router side)" : ""
            points.append("The internet was down \(i.outagesYesterday.count) time\(i.outagesYesterday.count == 1 ? "" : "s") yesterday, \(minutes) min in total\(side).")
        }
        if i.alertsYesterday > 0 {
            points.append("\(i.alertsYesterday) alert\(i.alertsYesterday == 1 ? "" : "s") yesterday.")
        }

        let attention = planAtRisk || !i.newDevices.isEmpty || i.untrustedDevices > 0 || i.securityNeedsAction
        let title: String
        if i.securityNeedsAction {
            title = "Bandalf: \(i.securityHeadline)"
        } else if planAtRisk, let at = i.capReachedAt {
            title = "Your plan runs out around \(at.formatted(.dateTime.month(.abbreviated).day()))"
        } else if !i.newDevices.isEmpty {
            title = "\(i.newDevices.count) new device\(i.newDevices.count == 1 ? "" : "s") joined"
        } else {
            title = "Yesterday: \(used)"
        }
        let summary = Array(points.prefix(2)).joined(separator: " ")
        return Digest(day: i.day, title: title, summary: summary, points: points, needsAttention: attention)
    }
}
