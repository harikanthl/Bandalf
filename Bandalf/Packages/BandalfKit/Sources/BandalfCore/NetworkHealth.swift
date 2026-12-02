// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

// MARK: - Speed

/// One speed test from macOS's built-in `networkQuality -c` (Apple's test servers; the same measurement as
/// System Settings › Network). Throughput in bits per second; responsiveness in round trips per minute (RPM,
/// higher is better: how the connection holds up under load).
public struct SpeedResult: Codable, Sendable, Hashable, Identifiable {
    public var id: Date { at }
    public var at: Date
    public var downloadBps: Double
    public var uploadBps: Double
    public var responsivenessRPM: Double?
    public var baseRTTms: Double?
    public var bytesUsed: UInt64
    public var interface: String?
    public var server: String?

    public init(at: Date, downloadBps: Double, uploadBps: Double, responsivenessRPM: Double?, baseRTTms: Double?,
                bytesUsed: UInt64, interface: String?, server: String?) {
        self.at = at; self.downloadBps = downloadBps; self.uploadBps = uploadBps; self.responsivenessRPM = responsivenessRPM
        self.baseRTTms = baseRTTms; self.bytesUsed = bytesUsed; self.interface = interface; self.server = server
    }

    public static func parse(_ data: Data, at: Date = .now) -> SpeedResult? {
        guard let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let dl = (o["dl_throughput"] as? NSNumber)?.doubleValue, let ul = (o["ul_throughput"] as? NSNumber)?.doubleValue else { return nil }
        let used = ((o["dl_bytes_transferred"] as? NSNumber)?.uint64Value ?? 0) + ((o["ul_bytes_transferred"] as? NSNumber)?.uint64Value ?? 0)
        return SpeedResult(at: at, downloadBps: dl, uploadBps: ul, responsivenessRPM: (o["responsiveness"] as? NSNumber)?.doubleValue,
                           baseRTTms: (o["base_rtt"] as? NSNumber)?.doubleValue, bytesUsed: used,
                           interface: o["interface_name"] as? String, server: o["test_endpoint"] as? String)
    }

    /// Apple's own bands for responsiveness.
    public var responsivenessLabel: String? {
        guard let r = responsivenessRPM else { return nil }
        return r >= 1000 ? "High" : r >= 300 ? "Medium" : "Low"
    }

    public static func mbps(_ bps: Double) -> String {
        bps >= 100_000_000 ? "\(Int((bps / 1_000_000).rounded())) Mbit/s" : String(format: "%.1f Mbit/s", bps / 1_000_000)
    }
}

// MARK: - Outages

/// A stretch of time without internet, and whose side it was on.
public struct Outage: Codable, Sendable, Hashable, Identifiable {
    public enum Cause: String, Codable, Sendable {
        /// The router didn't answer: Wi-Fi, power, or the router itself.
        case router
        /// The router answered but the internet didn't: the provider (ISP) side.
        case internet
    }
    public var id: Date { start }
    public var start: Date
    public var end: Date?
    public var cause: Cause
    public var duration: TimeInterval? { end.map { $0.timeIntervalSince(start) } }
}

/// Turns one-a-minute reachability checks into outages. Two failed checks in a row start one (a single lost
/// probe isn't an outage); the first good check ends it.
public struct OutageTracker: Codable, Sendable, Hashable {
    public private(set) var current: Outage?
    private var pendingCause: Outage.Cause?
    private var pendingSince: Date?
    private var lastCheck: Date?

    public init() {}

    /// The checks stopped for a while (this Mac slept or went offline): nobody saw what happened meanwhile, so an
    /// outage in progress ends at its last failing check and a half-confirmed one is forgotten.
    public mutating func paused(at now: Date) -> Event? {
        pendingCause = nil
        pendingSince = nil
        defer { lastCheck = nil }
        guard var o = current else { return nil }
        o.end = lastCheck ?? o.start
        current = nil
        return .ended(o)
    }

    public enum Event: Equatable, Sendable { case started(Outage), ended(Outage) }

    public mutating func record(routerOK: Bool, internetOK: Bool, at now: Date) -> Event? {
        defer { lastCheck = now }
        let failing: Outage.Cause? = !routerOK ? .router : (!internetOK ? .internet : nil)
        guard let cause = failing else {
            pendingCause = nil
            pendingSince = nil
            guard var o = current else { return nil }
            o.end = now
            current = nil
            return .ended(o)
        }
        if current != nil { return nil }
        if pendingCause == nil {
            pendingCause = cause
            pendingSince = now
            return nil
        }
        let o = Outage(start: pendingSince ?? now, end: nil, cause: cause)
        current = o
        pendingCause = nil
        pendingSince = nil
        return .started(o)
    }
}

// MARK: - Apps on this Mac

/// Per-app traffic on this Mac from `nettop -P -L 1 -J bytes_in,bytes_out -x`: cumulative bytes per process
/// (`name.pid`). Deltas are taken per process (pid), so a helper exiting never makes another's total look reset;
/// the app sums them under a resolved app name.
public enum AppUsage {
    public struct Sample: Sendable, Hashable {
        public let name: String
        public let pid: Int32
        public let bytes: ByteCounters
    }

    /// One nettop run → samples keyed by pid.
    public static func parse(_ csv: String) -> [Int32: Sample] {
        var out: [Int32: Sample] = [:]
        for line in csv.split(whereSeparator: \.isNewline).dropFirst() {
            let f = line.split(separator: ",", omittingEmptySubsequences: false)
            guard f.count >= 3, let i = UInt64(f[1]), let o = UInt64(f[2]),
                  let dot = f[0].lastIndex(of: "."), let pid = Int32(f[0][f[0].index(after: dot)...]) else { continue }
            out[pid] = Sample(name: String(f[0][..<dot]), pid: pid, bytes: ByteCounters(download: i, upload: o))
        }
        return out
    }

    /// Usage per pid between two runs: growth for a process seen both times, the whole value for a new one (its
    /// traffic began after the earlier run, or its pid was reused by another program), nothing when a counter went
    /// backwards for the same program.
    public static func delta(_ before: [Int32: Sample], _ after: [Int32: Sample]) -> [Int32: ByteCounters] {
        var out: [Int32: ByteCounters] = [:]
        for (pid, now) in after {
            guard let was = before[pid], was.name == now.name else {
                if now.bytes.total > 0 { out[pid] = now.bytes }
                continue
            }
            guard now.bytes.download >= was.bytes.download, now.bytes.upload >= was.bytes.upload else { continue }
            let d = ByteCounters(download: now.bytes.download - was.bytes.download, upload: now.bytes.upload - was.bytes.upload)
            if d.total > 0 { out[pid] = d }
        }
        return out
    }
}
