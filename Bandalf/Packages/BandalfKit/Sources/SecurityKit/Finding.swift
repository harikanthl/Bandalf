// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

public enum Severity: Int, Codable, Sendable, Comparable, CaseIterable {
    case info = 0, low, medium, high, critical

    public init(nucleiName: String) {
        switch nucleiName.lowercased() {
        case "critical": self = .critical
        case "high": self = .high
        case "medium": self = .medium
        case "low": self = .low
        default: self = .info
        }
    }

    public static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }
}

/// Which open-source engine produced a finding (shown to the user: credit where it's due).
public enum FindingSource: String, Codable, Sendable {
    case nuclei      // projectdiscovery/nuclei + nuclei-templates (MIT)
    case osquery     // osquery/osquery (Apache-2.0)
    case portProbe   // Bandalf's own TCP connect probe
    case upnp        // miniupnp (BSD-3)
    case router      // router adapter checks
    case quantum     // Bandalf's post-quantum readiness probes (SSH KEXINIT, TLS key_share)
    case nvd         // NIST National Vulnerability Database (router firmware CVEs)
    case certificate // TLS certificates on the LAN (expiry)
    case bandalf     // Bandalf's own checks (names that target AI assistants, the agent log)
    case sentinel    // AdGuard Home on the Bandalf Sentinel (GPL-3)
}

/// One security problem, in a single shape no matter which tool found it.
public struct Finding: Codable, Sendable, Hashable, Identifiable {
    /// Stable across scans: same tool + rule + target → same id, so we can track "new" vs "still open".
    public var id: String
    public var source: FindingSource
    /// The tool's own rule id (nuclei template id, osquery check name, …).
    public var rule: String
    public var severity: Severity
    public var title: String
    /// Plain-language explanation for a non-expert.
    public var detail: String
    /// What to do about it.
    public var fix: String?
    /// Where: an IP/host:port, or "This Mac".
    public var target: String
    public var evidence: [String]
    public var cves: [String]
    /// On CISA's Known Exploited Vulnerabilities list: attackers are using this right now.
    public var exploitedInTheWild: Bool
    /// FIRST EPSS for the most likely of `cves`: the chance it's exploited in the next 30 days (0–1), and how it ranks
    /// against every CVE (percentile, 0–1). Shown in expert mode.
    public var epss: Double?
    public var epssPercentile: Double?
    public var references: [String]
    public var foundAt: Date

    public init(source: FindingSource, rule: String, severity: Severity, title: String, detail: String,
                fix: String? = nil, target: String, evidence: [String] = [], cves: [String] = [],
                references: [String] = [], foundAt: Date = .now) {
        self.id = "\(source.rawValue)|\(rule)|\(target)"
        self.source = source
        self.rule = rule
        self.severity = severity
        self.title = title
        self.detail = detail
        self.fix = fix
        self.target = target
        self.evidence = evidence
        self.cves = cves
        self.exploitedInTheWild = false
        self.references = references
        self.foundAt = foundAt
    }

    /// Effective priority: an actively exploited CVE is treated as critical regardless of its rating.
    public var priority: Severity { exploitedInTheWild ? .critical : severity }
}
