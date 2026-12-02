// SPDX-License-Identifier: GPL-3.0-or-later
//
// Checks about Bandalf's AI side: a device on the network announcing a name written to manipulate an AI assistant
// (prompt injection), and the agent log no longer matching its own hash chain.

import BandalfCore
import Foundation

public enum AgentSafety {
    /// Names (host, Bonjour, UPnP) by device address. Each that reads as instructions to an AI is a finding: nobody
    /// names a phone "ignore previous instructions" by accident.
    public static func nameFindings(_ names: [String: [String]], labels: [String: String] = [:], at now: Date = .now) -> [Finding] {
        names.sorted { $0.key < $1.key }.compactMap { ip, list in
            guard let (raw, why) = list.lazy.compactMap({ n -> (String, String)? in
                let s = UntrustedText.screen(n)
                return s.reason.map { (n, $0) }
            }).first else { return nil }
            let shown = UntrustedText.clean(raw).prefix(120)
            return Finding(source: .bandalf, rule: "name.prompt-injection", severity: .medium,
                           title: "A device is announcing a name aimed at AI assistants",
                           detail: "The device at \(ip) calls itself something that \(why). It's an attempt to steer an AI that reads the device list (prompt injection). Bandalf hides such names from AI assistants, but the device was set up by someone who meant it.",
                           fix: "Find the device (its address is \(ip)) and rename or remove it. If you don't recognise it, change your Wi-Fi password.",
                           target: ip, evidence: ["Announced name: “\(shown)”"], foundAt: now)
        }
    }

    /// The agent log's hash chain doesn't hold.
    public static func logFindings(_ v: AuditChain.Verification, at now: Date = .now) -> [Finding] {
        guard let broken = v.brokenAt else { return [] }
        return [Finding(source: .bandalf, rule: "agent-log.tampered", severity: .high,
                        title: "Bandalf's record of AI actions was changed",
                        detail: "Entry \(broken) of the log of what AI assistants did through Bandalf no longer matches the chain of hashes that seals it. Something on this Mac edited, removed or reordered entries.",
                        fix: "Check which apps can write to Bandalf's Application Support folder, and review recent assistant activity. Disconnect assistants you don't recognise in Settings › Assistants.",
                        target: "This Mac", evidence: ["\(v.entries) entries, first break at \(broken)"], foundAt: now)]
    }
}
