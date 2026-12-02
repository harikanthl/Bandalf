// SPDX-License-Identifier: GPL-3.0-or-later
//
// Which MITRE ATT&CK techniques (and, for attacks on AI assistants, MITRE ATLAS) each of Bandalf's findings is
// about. A fixed table, written by hand and checked against attack.mitre.org (ATT&CK v20) and MITRE's ATLAS data
// on 2 Dec 2026. It says what a finding *relates to*, never that the technique was observed. A finding with no
// clear technique gets none: a wrong label is worse than no label.

import Foundation

public struct TechniqueRef: Sendable, Hashable, Codable {
    public let id: String
    public let name: String
    /// "ATT&CK" or "ATLAS".
    public let framework: String

    public var url: URL {
        framework == "ATLAS"
            ? URL(string: "https://atlas.mitre.org/techniques/\(id)")!
            : URL(string: "https://attack.mitre.org/techniques/\(id.replacingOccurrences(of: ".", with: "/"))/")!
    }
}

public enum AttackMapping {
    static func t(_ id: String, _ name: String) -> TechniqueRef { TechniqueRef(id: id, name: name, framework: "ATT&CK") }

    static let aitm = t("T1557", "Adversary-in-the-Middle")
    static let arp = t("T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning")
    static let dhcp = t("T1557.003", "Adversary-in-the-Middle: DHCP Spoofing")
    static let publicApp = t("T1190", "Exploit Public-Facing Application")
    static let remoteExploit = t("T1210", "Exploitation of Remote Services")
    static let defaultAccounts = t("T1078.001", "Valid Accounts: Default Accounts")
    static let bruteForce = t("T1110", "Brute Force")
    static let remoteServices = t("T1021", "Remote Services")
    static let rdp = t("T1021.001", "Remote Services: Remote Desktop Protocol")
    static let smb = t("T1021.002", "Remote Services: SMB/Windows Admin Shares")
    static let ssh = t("T1021.004", "Remote Services: SSH")
    static let vnc = t("T1021.005", "Remote Services: VNC")
    static let sniffing = t("T1040", "Network Sniffing")
    static let externalRemote = t("T1133", "External Remote Services")
    static let phishingLink = t("T1566.002", "Phishing: Spearphishing Link")
    static let driveBy = t("T1189", "Drive-by Compromise")
    static let indicatorRemoval = t("T1070", "Indicator Removal")
    static let promptInjection = TechniqueRef(id: "AML.T0051.001", name: "LLM Prompt Injection: Indirect", framework: "ATLAS")

    /// The techniques a finding relates to, most specific first. Empty when none fits.
    public static func techniques(for f: Finding) -> [TechniqueRef] {
        let rule = f.rule
        if rule.hasPrefix("open.") {
            switch rule.dropFirst(5) {
            case "23": return [remoteServices, bruteForce, sniffing]       // Telnet: logins, in the clear
            case "21": return [sniffing, bruteForce]                       // FTP: cleartext passwords
            case "445", "139": return [smb]
            case "3389": return [rdp]
            case "5900": return [vnc]
            case "22": return [ssh, bruteForce]
            case "7547": return [externalRemote]                           // TR-069 remote management
            default: return []
            }
        }
        if rule.hasPrefix("outside.open.") || rule.hasPrefix("upnp.map.") { return [publicApp, externalRemote] }
        if rule.hasPrefix("firmware.") { return [publicApp] }
        switch rule {
        case "arp.spoof", "arp.gatewaychanged": return [arp]
        case "dhcp.rogue": return [dhcp]
        case "dns.forged", "wifi.eviltwin": return [aitm]
        case "wifi.weak": return [sniffing]
        case "router.password.pwned", "router.password.weak": return [bruteForce]
        case "dns.malware": return [phishingLink, driveBy]
        case "agent-log.tampered": return [indicatorRemoval]
        case "name.prompt-injection": return [promptInjection]
        default: break
        }
        if f.source == .nuclei {
            if rule.contains("default-login") || rule.contains("default-credential") { return [defaultAccounts] }
            if !f.cves.isEmpty { return [remoteExploit] }
        }
        return []
    }
}
