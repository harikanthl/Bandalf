// SPDX-License-Identifier: GPL-3.0-or-later
//
// osquery (github.com/osquery/osquery, Apache-2.0): the Mac as a SQL database. Bandalf asks it the questions a
// security engineer would ask about this Mac and turns the answers into plain-language findings.

import Foundation

public enum OsqueryAudit {
    /// One check: a query plus a pure function from its rows to findings. Exposed so it can be unit-tested.
    public struct Check: Sendable {
        public let id: String
        public let sql: String
        public let evaluate: @Sendable ([[String: String]]) -> [Finding]
    }

    static let target = "This Mac"

    static func finding(_ rule: String, _ sev: Severity, _ title: String, _ detail: String, fix: String,
                        evidence: [String] = []) -> Finding {
        Finding(source: .osquery, rule: rule, severity: sev, title: title, detail: detail, fix: fix,
                target: target, evidence: evidence)
    }

    public static let checks: [Check] = [
        Check(id: "filevault",
              sql: "SELECT de.encrypted AS encrypted FROM mounts m JOIN disk_encryption de ON m.device_alias = de.name WHERE m.path = '/';") { rows in
            guard let row = rows.first, row["encrypted"] != "1" else { return [] }
            return [finding("filevault", .high, "Disk isn't encrypted",
                            "If this Mac is lost or stolen, anyone can read everything on it.",
                            fix: "Turn on FileVault in System Settings → Privacy & Security.")]
        },
        Check(id: "firewall",
              sql: "SELECT global_state FROM alf;") { rows in
            guard let s = rows.first?["global_state"], s == "0" else { return [] }
            return [finding("firewall", .medium, "Firewall is off",
                            "Apps on this Mac can accept connections from any device on your network.",
                            fix: "Turn on the Firewall in System Settings → Network → Firewall.")]
        },
        Check(id: "sip",
              sql: "SELECT enabled FROM sip_config WHERE config_flag = 'sip';") { rows in
            guard let e = rows.first?["enabled"], e == "0" else { return [] }
            return [finding("sip", .high, "System Integrity Protection is off",
                            "macOS's core self-protection is disabled, so malware can modify the system.",
                            fix: "Restart into Recovery and run `csrutil enable`.")]
        },
        Check(id: "gatekeeper",
              sql: "SELECT assessments_enabled FROM gatekeeper;") { rows in
            guard let e = rows.first?["assessments_enabled"], e == "0" else { return [] }
            return [finding("gatekeeper", .high, "Gatekeeper is off",
                            "This Mac will open any app, including unsigned or tampered ones, without warning.",
                            fix: "Run `sudo spctl --master-enable`, or reset it in Privacy & Security.")]
        },
        Check(id: "autoupdate",
              sql: "SELECT key, value FROM preferences WHERE domain = 'com.apple.SoftwareUpdate' AND key IN ('AutomaticCheckEnabled','CriticalUpdateInstall','ConfigDataInstall');") { rows in
            let off = rows.filter { $0["value"] == "0" }.compactMap { $0["key"] }
            guard !off.isEmpty else { return [] }
            return [finding("autoupdate", .medium, "Automatic security updates are off",
                            "Security fixes won't install on their own, so known holes stay open longer.",
                            fix: "Turn on automatic updates in System Settings → General → Software Update.",
                            evidence: off)]
        },
        Check(id: "sharing",
              sql: "SELECT screen_sharing, file_sharing, remote_login, remote_management, remote_apple_events, internet_sharing, printer_sharing, content_caching FROM sharing_preferences;") { rows in
            guard let r = rows.first else { return [] }
            let risky: [(String, String, Severity)] = [
                ("remote_login", "Remote Login (SSH)", .medium),
                ("remote_management", "Remote Management", .medium),
                ("screen_sharing", "Screen Sharing", .medium),
                ("remote_apple_events", "Remote Apple Events", .medium),
                ("file_sharing", "File Sharing", .low),
                ("internet_sharing", "Internet Sharing", .low),
                ("printer_sharing", "Printer Sharing", .low),
            ]
            return risky.filter { r[$0.0] == "1" }.map { key, name, sev in
                finding("sharing.\(key)", sev, "\(name) is on",
                        "Other devices on your network can reach this Mac through \(name). Fine if you use it, a risk if you don't.",
                        fix: "Turn it off in System Settings → General → Sharing if you don't need it.")
            }
        },
        Check(id: "listening",
              sql: "SELECT DISTINCT p.name AS name, l.port AS port, l.address AS address FROM listening_ports l JOIN processes p USING (pid) WHERE l.address IN ('0.0.0.0', '::') AND l.port != 0 AND l.protocol = 6;") { rows in
            let services = rows.compactMap { r -> String? in
                guard let n = r["name"], let p = r["port"] else { return nil }
                return "\(n) on port \(p)"
            }
            guard !services.isEmpty else { return [] }
            return [finding("listening", .info, "\(services.count) app\(services.count == 1 ? "" : "s") accept connections from the network",
                            "These programs listen on every network interface, so other devices on your Wi-Fi can connect to them.",
                            fix: "Quit or reconfigure any you don't recognise.",
                            evidence: services.sorted())]
        },
        // Rows are launchd entries; `run()` adds `exec`, `signed` and `authority` from a second, exact signature query.
        Check(id: "persistence",
              sql: "SELECT label, path AS plist, program, program_arguments FROM launchd WHERE run_at_load = '1' AND path NOT LIKE '/System/%' AND path NOT LIKE '/Library/Apple/%';") { rows in
            var seen = Set<String>()
            return rows.compactMap { r -> Finding? in
                guard let label = r["label"], !label.isEmpty, seen.insert(label).inserted else { return nil }
                let exec = r["exec"] ?? ""
                let authority = r["authority"].flatMap { $0.isEmpty ? nil : $0 }
                if exec.hasPrefix("/System/") || exec.hasPrefix("/Library/Apple/") || isApple(authority) { return nil }
                let unsigned = r["signed"] == "0" || (authority == nil && r["signed"] != "1")
                let who = authority ?? "not signed"
                return Finding(
                    source: .osquery, rule: "persistence", severity: unsigned ? .medium : .info,
                    title: unsigned ? "Unsigned program starts automatically: \(label)" : "Starts automatically: \(label)",
                    detail: unsigned
                        ? "A program that isn't signed by any developer runs every time this Mac starts. Malware often hides this way, though developer tools (Homebrew services, your own builds) are often unsigned too."
                        : "This program runs every time this Mac starts.",
                    fix: unsigned ? "If you don't recognise it, remove it in System Settings → General → Login Items & Extensions." : nil,
                    target: "\(target): \(label)",
                    evidence: [exec.isEmpty ? r["program_arguments"] : exec, r["plist"], "Signed by: \(who)"].compactMap { $0 }
                )
            }
        },
    ]

    static func isApple(_ authority: String?) -> Bool {
        guard let a = authority else { return false }
        return a == "Software Signing" || a.hasPrefix("Apple ") || a == "Apple Mac OS Application Signing"
    }

    /// The executable a launchd entry runs. `program_arguments` is space-joined, and paths can contain spaces
    /// ("/Applications/Logi Tune.app/…"), so take the longest leading run of words that names an existing file.
    static func executable(program: String?, arguments: String?, exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }) -> String? {
        if let p = program, !p.isEmpty { return p }
        guard let args = arguments, !args.isEmpty else { return nil }
        let words = args.split(separator: " ", omittingEmptySubsequences: false).map(String.init)
        var best: String?
        for n in 1...words.count {
            let candidate = words.prefix(n).joined(separator: " ")
            if exists(candidate) { best = candidate }
        }
        return best ?? words.first
    }

    /// osqueryi --json returns an array of objects whose values are all strings.
    public static func parseRows(_ data: Data) -> [[String: String]] {
        guard let raw = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return [] }
        return raw.map { $0.mapValues { "\($0)" } }
    }

    #if os(macOS)
    public static func locate() -> URL? {
        ToolLocator.find("osqueryi", extra: ["/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd"])
    }

    /// Runs every check. A check whose table isn't available on this macOS is skipped, not fatal.
    public static func run() async throws -> (findings: [Finding], skipped: [String]) {
        guard let bin = locate() else {
            throw ToolError.notInstalled(tool: "osquery", install: "Install it with: brew install --cask osquery (needs your password).")
        }
        // osqueryd only behaves like osqueryi when told to.
        let base = bin.lastPathComponent == "osqueryd" ? ["-S", "--json"] : ["--json"]
        var findings: [Finding] = [], skipped: [String] = []
        for check in checks {
            do {
                let r = try await ProcessRunner.run(bin, base + [check.sql], timeout: .seconds(30))
                guard r.status == 0 else { skipped.append(check.id); continue }
                var rows = parseRows(r.stdout)
                if check.id == "persistence" { rows = try await addSignatures(rows, bin: bin, base: base) }
                findings += check.evaluate(rows)
            } catch {
                skipped.append(check.id)
            }
        }
        return (findings, skipped)
    }
    static func addSignatures(_ rows: [[String: String]], bin: URL, base: [String]) async throws -> [[String: String]] {
        var out = rows.map { r -> [String: String] in
            var r = r
            r["exec"] = executable(program: r["program"], arguments: r["program_arguments"]) ?? ""
            return r
        }
        let paths = Array(Set(out.compactMap { $0["exec"] }.filter { !$0.isEmpty }))
        guard !paths.isEmpty else { return out }
        let list = paths.map { "'" + $0.replacingOccurrences(of: "'", with: "''") + "'" }.joined(separator: ",")
        let r = try await ProcessRunner.run(bin, base + ["SELECT path, signed, authority FROM signature WHERE path IN (\(list));"], timeout: .seconds(60))
        var sig: [String: [String: String]] = [:]
        for row in parseRows(r.stdout) {
            guard let p = row["path"] else { continue }
            // A binary can have several rows (one per architecture); prefer a signed one.
            if sig[p] == nil || row["signed"] == "1" { sig[p] = row }
        }
        for i in out.indices {
            if let s = sig[out[i]["exec"] ?? ""] {
                out[i]["signed"] = s["signed"]
                out[i]["authority"] = s["authority"]
            }
        }
        return out
    }
    #endif
}
