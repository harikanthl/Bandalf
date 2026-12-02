// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// The network's security at a glance: one level, a few counts, one plain sentence. What the notch, the menu panel and
/// AI assistants show. Ordering follows current practice: actively exploited (CISA KEV) first, then severity, then
/// exposure to the internet; a scanner that isn't running or a stale scan is never shown as "all clear".
public struct SecurityPosture: Equatable, Sendable {
    public enum Level: Int, Comparable, Sendable {
        case good, watch, act
        public static func < (a: Level, b: Level) -> Bool { a.rawValue < b.rawValue }
    }

    public var level: Level
    /// Findings on CISA's Known Exploited Vulnerabilities list.
    public var exploited: Int
    /// High or critical findings (exploited ones included).
    public var serious: Int
    /// Reachable from the internet: UPnP port forwards and devices with public IPv6 addresses.
    public var exposed: Int
    /// Devices the person hasn't marked as theirs.
    public var untrustedDevices: Int
    /// Services that would be readable by a future quantum computer (no post-quantum key exchange).
    public var notQuantumReady: Int
    /// Days since the last full scan; nil = never scanned.
    public var scanAgeDays: Int?
    /// Tools that couldn't run in the last scan.
    public var scannerProblems: Int
    public var headline: String

    public static let staleAfterDays = 7

    public init(findings: [Finding], untrustedDevices: Int, lastScan: Date?, scannerProblems: Int, now: Date = .now) {
        exploited = findings.filter(\.exploitedInTheWild).count
        serious = findings.filter { $0.priority >= .high }.count
        exposed = findings.filter { $0.rule.hasPrefix("upnp.map.") || $0.rule == "ipv6.global" }.count
        notQuantumReady = findings.filter { $0.source == .quantum && $0.severity >= .low }.count
        self.untrustedDevices = untrustedDevices
        self.scannerProblems = scannerProblems
        scanAgeDays = lastScan.map { max(0, Int(now.timeIntervalSince($0) / 86_400)) }
        let medium = findings.filter { $0.priority == .medium }.count
        let stale = scanAgeDays.map { $0 > Self.staleAfterDays } ?? true

        if serious > 0 {
            level = .act
        } else if untrustedDevices > 0 || exposed > 0 || medium > 0 || stale || scannerProblems > 0 {
            level = .watch
        } else {
            level = .good
        }

        func plural(_ n: Int, _ one: String, _ many: String) -> String { "\(n) \(n == 1 ? one : many)" }
        if exploited > 0 {
            headline = plural(exploited, "flaw attackers are using right now", "flaws attackers are using right now")
        } else if serious > 0 {
            headline = plural(serious, "serious issue to fix", "serious issues to fix")
        } else if untrustedDevices > 0 {
            headline = plural(untrustedDevices, "new device to check", "new devices to check")
        } else if exposed > 0 {
            headline = plural(exposed, "thing reachable from the internet", "things reachable from the internet")
        } else if scanAgeDays == nil {
            headline = "Not scanned yet"
        } else if stale {
            headline = "No scan in \(scanAgeDays!) days"
        } else if scannerProblems > 0 {
            headline = plural(scannerProblems, "check couldn't run", "checks couldn't run")
        } else if medium > 0 {
            headline = plural(medium, "issue worth a look", "issues worth a look")
        } else {
            headline = "All clear"
        }
    }

    /// What needs the person now: exploited/serious findings and unknown devices.
    public var urgent: Int { serious + untrustedDevices }
}
