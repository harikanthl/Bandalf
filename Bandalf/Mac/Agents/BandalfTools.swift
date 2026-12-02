// SPDX-License-Identifier: GPL-3.0-or-later
//
// The tools themselves. Read-only ones answer from what the Monitor and SecurityCenter already hold (plus small
// SQLite aggregates); the two that change something (a scan that probes every device, a rename) need the person's
// yes when an outside agent asks.
//
// Privacy: a device's MAC address never leaves through these tools. Agents get a short id derived from it
// (`d-` + 10 hex of its SHA-256), stable across calls, which they pass back to name the device.

import BandalfCore
import CryptoKit
import Foundation
import RouterKit
import SecurityKit

extension ToolRegistry {
    func bandalfTools() -> [AgentTool] {
        [
            AgentTool(name: "router_status", title: "Router status",
                      description: "Is Bandalf connected to the router, when it last read it, which plan it tracks, and how many devices are online.",
                      readOnly: true) { [unowned self] _ in routerStatus() },

            AgentTool(name: "quota_status", title: "Data plan status",
                      description: "This billing cycle's usage against the plan's cap: used, cap, percent, days left, and the forecast (projected total, when the cap would be reached at the current pace, status on_track / watch / over).",
                      readOnly: true) { [unowned self] _ in quotaStatus() },

            AgentTool(name: "list_devices", title: "List devices",
                      description: "Every device Bandalf has seen, busiest first: id, name, online, wired, metered, IPv4 address, and today's and this cycle's download/upload in bytes.",
                      properties: ["online_only": ["type": "boolean", "description": "Only devices online right now."]],
                      readOnly: true) { [unowned self] args in listDevices(onlineOnly: args["online_only"] as? Bool ?? false) },

            AgentTool(name: "get_usage", title: "Get usage",
                      description: "Bytes downloaded and uploaded over a period, for the whole household or one device. Without `device`, also the per-device breakdown.",
                      properties: ["period": Self.period, "from": Self.from, "to": Self.to, "device": Schema.device],
                      readOnly: true) { [unowned self] args in try usage(args) },

            AgentTool(name: "usage_series", title: "Usage over time",
                      description: "Usage in hourly or daily buckets over a period (household or one device), for spotting when data was used. At most 200 buckets.",
                      properties: ["period": Self.period, "from": Self.from, "to": Self.to, "device": Schema.device,
                                   "step": Schema.string("Bucket size (default: hour for periods up to 2 days, else day).", enum: ["hour", "day"])],
                      readOnly: true) { [unowned self] args in try series(args) },

            AgentTool(name: "pause_device", title: "Pause or resume a device's internet",
                      description: "Block (paused: true) or allow (paused: false) one device's internet access through the router. The person approves it on their Mac. Only on routers that support it (router_status › router_can).",
                      properties: ["device": Schema.device, "paused": ["type": "boolean", "description": "true to pause, false to resume."]],
                      required: ["device", "paused"], confirm: true) { [unowned self] args in
                          let r = try row(for: JSON.string(args, "device") ?? "")
                          let on = (args["paused"] as? Bool) ?? true
                          try await monitor.setPaused(r.id, paused: on)
                          return on ? "Paused \(r.name)'s internet." : "\(r.name) is back online."
                      },

            AgentTool(name: "reboot_router", title: "Restart the router",
                      description: "Restart the home router (everyone is offline for a minute or two). The person approves it on their Mac. Only on routers that support it.",
                      confirm: true) { [unowned self] _ in
                          try await monitor.rebootRouter()
                          return "The router is restarting. Bandalf reconnects when it's back."
                      },

            AgentTool(name: "agent_activity", title: "What assistants did",
                      description: "The latest entries of Bandalf's tamper-evident log of assistant activity: each tool call from outside the app and every change, who asked (as they named themselves), whether the person allowed it, and whether it worked. Also whether the log's hash chain is intact.",
                      properties: ["limit": Schema.integer("How many recent entries (default 20).", min: 1, max: 100)],
                      readOnly: true) { [unowned self] args in
                          let v = audit.verify()
                          let entries = audit.recent(JSON.int(args, "limit") ?? 20).reversed().map { e -> [String: Any] in
                              ["seq": e.seq, "at": e.at.ISO8601Format(), "client": Self.screened(e.client), "tool": e.tool, "from_outside": e.outside,
                               "approval": e.approval.rawValue, "worked": e.ok]
                          }
                          return ["intact": v.ok, "entries_total": v.entries, "first_broken_entry": v.brokenAt ?? NSNull(), "recent": entries]
                      },

            AgentTool(name: "sentinel_status", title: "Sentinel (whole-home DNS filter)",
                      description: "The Bandalf Sentinel (AdGuard Home on an always-on box, if the person set one up): whether its protection is on, DNS lookups and how many it blocked in the last day (ads, trackers, malware), the most blocked domains, and which devices tried to reach malware or phishing sites. Read-only.",
                      readOnly: true) { [unowned self] _ in
                          guard security.sentinelConfig != nil else { return ["connected": false, "how": "Set up the Sentinel (sentinel/README.md in Bandalf's repository) and connect it in Settings › Sentinel."] }
                          await security.refreshSentinel()
                          var out: [String: Any] = ["connected": true]
                          if let e = security.sentinelError { out["error"] = e }
                          if let s = security.sentinel {
                              out["adguard_home"] = s.version
                              out["protection_on"] = s.protectionEnabled
                              out["last_day"] = ["lookups": s.queries, "blocked": s.blocked, "blocked_malware_or_phishing": s.blockedMalware,
                                                 "blocked_share": (s.blockedShare * 1000).rounded() / 1000]
                              out["most_blocked"] = s.topBlocked.map { ["domain": Self.screenedText($0.name), "times": $0.count] }
                          }
                          out["malware_findings"] = security.findings.filter { $0.finding.rule == "dns.malware" }
                              .map { ["device": $0.finding.target, "title": Self.screenedText($0.finding.title)] }
                          return out
                      },

            AgentTool(name: "router_dns", title: "Whole-home DNS",
                      description: "Which DNS servers the router uses or hands to every device, whether they filter malware (and which protective resolver it is), what the router had before Bandalf changed it, and whether Bandalf can change it on this router.",
                      readOnly: true) { [unowned self] _ in
                          await monitor.refreshRouterDNS()
                          var out: [String: Any] = ["can_read": monitor.canReadRouterDNS, "can_change": monitor.canSetRouterDNS,
                                                    "choices": ProtectiveDNS.all.map { ["id": $0.id, "name": $0.name, "blocks": $0.blocks] }]
                          if let d = monitor.routerDNS {
                              out["servers"] = d.servers
                              out["providers_dns"] = d.automatic
                              out["protective"] = ProtectiveDNS.matching(d).map { ["id": $0.id, "name": $0.name, "blocks": $0.blocks] } ?? NSNull()
                          }
                          if let e = monitor.routerDNSError { out["error"] = e }
                          if let b = monitor.routerDNSBefore { out["before_bandalf"] = ["servers": b.servers, "providers_dns": b.automatic] }
                          if monitor.needsAPIKey { out["needs"] = "a UniFi API key (UniFi console › Integrations), entered on Bandalf's Connection page" }
                          return out
                      },

            AgentTool(name: "set_router_dns", title: "Change the whole home's DNS",
                      description: "Point every device in the home at a protective DNS through the router (choice: quad9, cloudflare-family or adguard; see router_dns for what each blocks), or choice \"restore\" to put back what the router had before. The person approves it on their Mac. Devices pick it up as their address leases renew (minutes to a day); restarting Wi-Fi on a device applies it at once.",
                      properties: ["choice": Schema.string("Which resolver, or restore.", enum: ProtectiveDNS.all.map(\.id) + ["restore"])],
                      required: ["choice"], confirm: true) { [unowned self] args in
                          let choice = JSON.string(args, "choice") ?? ""
                          if choice == "restore" {
                              let now = try await monitor.setRouterDNS(nil)
                              return now.automatic ? "Restored: the router uses your internet provider's DNS again." : "Restored the router's previous DNS (\(now.servers.joined(separator: ", ")))."
                          }
                          guard let preset = ProtectiveDNS.named(choice) else { throw ToolError("Unknown choice \(choice).") }
                          try await monitor.setRouterDNS(preset)
                          return "Every device in the home now uses \(preset.name), which blocks \(preset.blocks). Devices switch over as they renew their connection."
                      },

            AgentTool(name: "connection_health", title: "Connection health",
                      description: "Is the internet up right now (and if not, whether it's the router or the provider), uptime over the last 7 days, recent outages with causes and durations, the latest speed test (download, upload, responsiveness, latency), and whether this Mac's DNS blocks malware.",
                      readOnly: true) { [unowned self] _ in
                          guard let h = health else { throw ToolError("Health monitoring isn't running.") }
                          var out: [String: Any] = ["uptime_7_days": h.uptime(), "dns_servers": h.dnsServers, "dns_blocks_malware": h.dnsProtected]
                          out["now"] = h.current.map { ["down": true, "cause": $0.cause.rawValue, "since": ISO8601DateFormatter().string(from: $0.start)] as [String: Any] }
                              ?? ["down": false]
                          out["recent_outages"] = h.outages.prefix(10).map { ["start": ISO8601DateFormatter().string(from: $0.start), "minutes": Int(($0.duration ?? 0) / 60), "cause": $0.cause.rawValue] as [String: Any] }
                          if let s = h.speeds.first {
                              out["last_speed_test"] = ["at": ISO8601DateFormatter().string(from: s.at), "download": SpeedResult.mbps(s.downloadBps),
                                                        "upload": SpeedResult.mbps(s.uploadBps), "responsiveness_rpm": s.responsivenessRPM ?? NSNull(),
                                                        "latency_ms": s.baseRTTms ?? NSNull()] as [String: Any]
                          }
                          return out
                      },

            AgentTool(name: "run_speed_test", title: "Run a speed test",
                      description: "Measure download, upload and responsiveness now with Apple's networkQuality (about 20 seconds; uses roughly 50–300 MB of the plan, so the person approves it).",
                      confirm: true) { [unowned self] _ in
                          guard let h = health else { throw ToolError("Health monitoring isn't running.") }
                          if let error = await h.runSpeedTest() { throw ToolError(error) }
                          guard let s = h.speeds.first else { throw ToolError("No result.") }
                          return "Download \(SpeedResult.mbps(s.downloadBps)), upload \(SpeedResult.mbps(s.uploadBps)), responsiveness \(Int(s.responsivenessRPM ?? 0)) RPM (\(s.responsivenessLabel ?? "?")), latency \(Int(s.baseRTTms ?? 0)) ms."
                      },

            AgentTool(name: "mac_app_usage", title: "Apps using the network on this Mac",
                      description: "Which apps on this Mac sent and received the most data today (from macOS nettop; includes local-network traffic).",
                      readOnly: true) { [unowned self] _ in
                          guard let h = health else { throw ToolError("Health monitoring isn't running.") }
                          return ["apps": h.topApps.prefix(15).map { ["app": $0.name, "usage": Self.bytes($0.bytes)] as [String: Any] }]
                      },

            AgentTool(name: "daily_digest", title: "Daily digest",
                      description: "Today's summary of the home network in a few plain lines: yesterday's data and the busiest devices, the plan and forecast, devices that joined, and the security state. Good for 'how's my network doing' or a morning check.",
                      readOnly: true) { [unowned self] _ in
                          let d = digest?.build()
                          return ["title": d?.title ?? "", "points": d?.points ?? [], "needs_attention": d?.needsAttention ?? false] as [String: Any]
                      },

            AgentTool(name: "security_overview", title: "Security at a glance",
                      description: "The network's security in one view: a level (good, watch, act), a plain headline, and counts of actively exploited flaws (CISA KEV), serious findings, devices not yet marked as the person's own, things reachable from the internet, services without post-quantum key exchange, days since the last scan, and checks that couldn't run. Start here for any safety question.",
                      readOnly: true) { [unowned self] _ in securityOverview() },

            AgentTool(name: "list_findings", title: "List security findings",
                      description: "Open security findings from the last scans, worst first (an actively exploited vulnerability counts as critical), plus whether a scan is running and when the last one ran.",
                      properties: ["min_severity": Schema.string("Leave out lower ones (default: info, i.e. all).", enum: ["info", "low", "medium", "high", "critical"])],
                      readOnly: true) { [unowned self] args in listFindings(min: JSON.string(args, "min_severity")) },

            AgentTool(name: "explain_finding", title: "Explain a finding",
                      description: "One finding in full: what it means in plain words, how to fix it, evidence, CVEs, whether attackers are using it now (CISA KEV), and references.",
                      properties: ["id": Schema.string("The finding's id from list_findings.")], required: ["id"],
                      readOnly: true) { [unowned self] args in try explainFinding(JSON.string(args, "id") ?? "") },

            AgentTool(name: "run_security_scan", title: "Run a security scan",
                      description: "Scan the home network now: this Mac (osquery), every device for risky open services, UPnP and IPv6 exposure, quantum readiness, and known vulnerabilities (nuclei). Probes devices on the person's own network only. Takes a few minutes: returns at once; read list_findings afterwards. The person approves it on their Mac.",
                      confirm: true) { [unowned self] _ in startScan() },

            AgentTool(name: "rename_device", title: "Rename a device",
                      description: "Give a device a friendly name the person will recognise (\"Mum's iPad\"). An empty name goes back to the device's own. The person approves it on their Mac.",
                      properties: ["device": Schema.device, "name": Schema.string("The new name, up to 40 characters; empty to reset.")],
                      required: ["device", "name"], confirm: true) { [unowned self] args in try rename(args) },

            AgentTool(name: "recent_alerts", title: "Recent alerts",
                      description: "The alerts Bandalf showed recently (new devices, usage spikes, plan thresholds, new security findings), newest first.",
                      readOnly: true) { [unowned self] _ in
                          alerts.recent.map { ["title": Self.screenedText($0.title), "body": Self.screenedText($0.body), "at": $0.at.ISO8601Format()] }
                      },
        ]
    }

    // MARK: Arguments

    static let period = Schema.string("Which period (default: cycle). custom needs from and to.",
                                      enum: ["today", "cycle", "last_24h", "last_7d", "last_30d", "custom"])
    static let from = Schema.string("custom period: start, ISO 8601 (2026-12-01 or 2026-12-01T09:00:00+05:30).")
    static let to = Schema.string("custom period: end, ISO 8601.")

    /// A short, stable id for a device that doesn't reveal its MAC.
    static func publicID(_ id: DeviceID) -> String {
        let digest = SHA256.hash(data: Data(id.mac.utf8))
        return "d-" + digest.prefix(5).map { String(format: "%02x", $0) }.joined()
    }

    func row(for reference: String) throws -> Monitor.Row {
        let rows = monitor.rows
        if let r = rows.first(where: { Self.publicID($0.id) == reference }) { return r }
        let named = rows.filter { $0.name.localizedCaseInsensitiveCompare(reference) == .orderedSame }
        if named.count == 1 { return named[0] }
        if named.count > 1 { throw ToolError("More than one device is called \"\(reference)\": pass its id from list_devices.") }
        // "Mac mini" for a device named "Mac", or "Sony" for "Sony TV": a match in either direction, if only one.
        let partial = rows.filter { r in
            let name = r.name.lowercased(), ref = reference.lowercased()
            return ref.count >= 3 && (name.contains(ref) || (name.count >= 3 && ref.contains(name)))
        }
        if partial.count == 1 { return partial[0] }
        throw ToolError("No device \"\(reference)\". list_devices shows the ids and names.")
    }

    func interval(_ args: [String: Any]) throws -> (DateInterval, String) {
        let now = Date.now
        switch JSON.string(args, "period") ?? "cycle" {
        case "today": return (monitor.todayPeriod, "today")
        case "cycle": return (monitor.cyclePeriod, "cycle")
        case "last_24h": return (DateInterval(start: now.addingTimeInterval(-86_400), end: now), "last_24h")
        case "last_7d": return (DateInterval(start: now.addingTimeInterval(-7 * 86_400), end: now), "last_7d")
        case "last_30d": return (DateInterval(start: now.addingTimeInterval(-30 * 86_400), end: now), "last_30d")
        case "custom":
            guard let a = JSON.string(args, "from").flatMap(Self.date), let b = JSON.string(args, "to").flatMap(Self.date) else {
                throw ToolError("A custom period needs `from` and `to` as ISO 8601 dates or times.")
            }
            guard a < b else { throw ToolError("`from` must be before `to`.") }
            return (DateInterval(start: a, end: b), "custom")
        case let other: throw ToolError("Unknown period \(other): use today, cycle, last_24h, last_7d, last_30d or custom.")
        }
    }

    static func date(_ s: String) -> Date? {
        if let d = try? Date(s, strategy: .iso8601) { return d }
        // A bare day: midnight local time.
        if let d = try? Date(s, strategy: Date.ISO8601FormatStyle(timeZone: .current).year().month().day()) { return d }
        return nil
    }

    static func bytes(_ c: ByteCounters) -> [String: Any] {
        ["download": c.download, "upload": c.upload, "total": c.total, "total_readable": Format.bytes(c.total)]
    }

    static func span(_ i: DateInterval) -> [String: Any] { ["from": i.start.ISO8601Format(), "to": i.end.ISO8601Format()] }

    // MARK: Handlers

    private func routerStatus() -> [String: Any] {
        let phase: String
        var problem: String?
        switch monitor.phase {
        case .needsSetup: phase = "not_set_up"
        case .connecting: phase = "connecting"
        case .live: phase = "connected"
        case .failed(let why): phase = "failed"; problem = why
        }
        var out: [String: Any] = [
            "router": monitor.routerName, "router_can": Self.capabilityNames(monitor.capabilities), "address": monitor.config.host, "status": phase,
            "devices_known": monitor.rows.count, "devices_online": monitor.rows.filter(\.isOnline).count,
            "poll_every_seconds": 60,
            "plan": ["cap_gb": monitor.config.capGB > 0 ? monitor.config.capGB as Any : "unlimited", "cycle_start_day": monitor.config.cycleStartDay],
        ]
        if let problem { out["problem"] = problem }
        if let last = monitor.lastUpdate { out["last_update"] = last.ISO8601Format() }
        return out
    }

    private func quotaStatus() -> [String: Any] {
        let cycle = monitor.cyclePeriod
        let f = monitor.forecast
        let status = switch f.status { case .onTrack: "on_track"; case .watch: "watch"; case .over: "over" }
        let daysLeft = Calendar.current.dateComponents([.day], from: Calendar.current.startOfDay(for: .now), to: cycle.end).day ?? 0
        var out: [String: Any] = [
            "cycle": Self.span(cycle), "days_left": daysLeft,
            "used": Self.bytes(monitor.cycleTotal), "today": Self.bytes(monitor.todayTotal),
            "projected_total": f.projectedTotal, "projected_total_readable": Format.bytes(f.projectedTotal),
            "status": status,
        ]
        if let cap = monitor.config.cycle.capBytes {
            out["cap"] = cap
            out["cap_readable"] = Format.bytes(cap)
            // NSDecimalNumber: JSON shows 0.3, not 0.29999999999999999.
            out["percent_used"] = NSDecimalNumber(string: String(format: "%.1f", (f.fractionOfCapUsed ?? 0) * 100))
            out["left"] = cap > monitor.cycleTotal.total ? cap - monitor.cycleTotal.total : 0
        } else {
            out["cap"] = "unlimited"
        }
        if let reach = f.capReachedAt { out["cap_reached_at"] = reach.ISO8601Format() }
        if monitor.hasUnmeasuredDevices { out["note"] = "Wired devices aren't metered per device by this router; household totals may be low." }
        return out
    }

    /// A name a device chose (or could have): screened before any model reads it (UntrustedText).
    static func screened(_ s: String) -> String { UntrustedText.screen(s).text }
    /// Our own sentences that quote device text (finding titles, alert bodies, evidence): instruction-like passages
    /// withheld in place.
    static func screenedText(_ s: String) -> String { UntrustedText.neutralize(String(s.prefix(1_000))) }

    /// Online, offline, or unknown while Bandalf can't read the router (a device isn't offline because the router
    /// refused a login).
    func onlineState(_ r: Monitor.Row) -> Any {
        if case .live = monitor.phase { return r.isOnline }
        return "unknown: Bandalf can't read the router right now"
    }

    private func device(_ r: Monitor.Row) -> [String: Any] {
        var d: [String: Any] = ["id": Self.publicID(r.id), "name": Self.screened(r.name), "online": onlineState(r), "wired": r.isWired,
                                "metered": r.isMeasured, "today": Self.bytes(r.today), "cycle": Self.bytes(r.cycle),
                                "private_address": r.id.isPrivateAddress]
        if let ip = r.ipv4 { d["ipv4"] = ip }
        if let p = r.profile {
            d["kind"] = p.kind.rawValue
            if let v = p.vendor { d["maker"] = v }
            if let m = p.model { d["model"] = Self.screened(m) }
            // Announced by the device itself: untrusted, like its name.
            if let n = p.announcedName { d["announced_name"] = Self.screened(n) }
        }
        return d
    }

    static func capabilityNames(_ c: RouterCapabilities) -> [String] {
        [(RouterCapabilities.listClients, "list_devices"), (.perDeviceBytes, "per_device_usage"), (.wanBytes, "household_total"),
         (.pauseDevice, "pause_device"), (.reboot, "reboot"), (.dnsRead, "read_dns"), (.dnsSettings, "change_dns")].filter { c.contains($0.0) }.map(\.1)
    }

    private func securityOverview() -> [String: Any] {
        let p = security.posture(untrustedDevices: monitor.untrusted.count)
        let level = switch p.level { case .good: "good"; case .watch: "watch"; case .act: "act" }
        var out: [String: Any] = ["level": level, "headline": p.headline, "exploited": p.exploited, "serious": p.serious,
                                  "untrusted_devices": p.untrustedDevices, "exposed_to_internet": p.exposed,
                                  "not_quantum_ready": p.notQuantumReady, "checks_that_could_not_run": p.scannerProblems]
        out["days_since_scan"] = p.scanAgeDays ?? NSNull()
        out["untrusted"] = monitor.untrusted.map { ["id": Self.publicID($0.id), "name": Self.screened($0.name), "kind": $0.profile?.kind.rawValue ?? "unknown",
                                                    "maker": $0.profile?.vendor ?? NSNull()] as [String: Any] }
        return out
    }

    private func listDevices(onlineOnly: Bool) -> [String: Any] {
        let rows = monitor.rows.filter { !onlineOnly || $0.isOnline }
        return ["devices": rows.map(device), "count": rows.count]
    }

    private func usage(_ args: [String: Any]) throws -> [String: Any] {
        let (span, name) = try interval(args)
        if let ref = JSON.string(args, "device") {
            let r = try row(for: ref)
            let byDevice = try monitor.store.usageByDevice(in: span)
            return ["period": name, "span": Self.span(span), "device": ["id": Self.publicID(r.id), "name": Self.screened(r.name)],
                    "usage": Self.bytes(byDevice[r.id] ?? .zero)]
        }
        let byDevice = try monitor.store.usageByDevice(in: span)
        let names = Dictionary(uniqueKeysWithValues: monitor.rows.map { ($0.id, $0.name) })
        let breakdown = byDevice.filter { $0.value.total > 0 }.sorted { $0.value.total > $1.value.total }.map { id, c in
            ["id": Self.publicID(id), "name": Self.screened(names[id] ?? "Unknown device"), "usage": Self.bytes(c)] as [String: Any]
        }
        return ["period": name, "span": Self.span(span), "household": Self.bytes(byDevice.values.reduce(.zero, +)), "by_device": breakdown]
    }

    private func series(_ args: [String: Any]) throws -> [String: Any] {
        let (span, name) = try interval(args)
        let step: TimeInterval = switch JSON.string(args, "step") {
        case "hour": 3600
        case "day": 86_400
        default: span.duration <= 2 * 86_400 ? 3600 : 86_400
        }
        guard span.duration / step <= 200 else {
            throw ToolError("That's more than 200 buckets: use step day, or a shorter period.")
        }
        var device: [String: Any]?
        var id: DeviceID?
        if let ref = JSON.string(args, "device") {
            let r = try row(for: ref)
            id = r.id
            device = ["id": Self.publicID(r.id), "name": Self.screened(r.name)]
        }
        let points = monitor.series(in: span, step: step, device: id).map { p -> [String: Any] in
            ["start": p.start.ISO8601Format(), "download": p.bytes.download, "upload": p.bytes.upload]
        }
        var out: [String: Any] = ["period": name, "span": Self.span(span), "step": step == 3600 ? "hour" : "day", "points": points]
        if let device { out["device"] = device }
        return out
    }

    static func severityName(_ s: Severity) -> String {
        switch s { case .info: "info"; case .low: "low"; case .medium: "medium"; case .high: "high"; case .critical: "critical" }
    }

    private func listFindings(min: String?) -> [String: Any] {
        let floor = Severity.allCases.first { Self.severityName($0) == min } ?? .info
        let list = security.findings.filter { $0.finding.priority >= floor }
            .sorted { ($0.finding.priority, $0.lastSeen) > ($1.finding.priority, $1.lastSeen) }
            .map { s -> [String: Any] in
                let f = s.finding
                return ["id": f.id, "title": Self.screenedText(f.title), "severity": Self.severityName(f.priority), "target": f.target,
                        "found_by": f.source.rawValue, "exploited_in_the_wild": f.exploitedInTheWild,
                        "first_seen": s.firstSeen.ISO8601Format()]
            }
        var scan: [String: Any] = [:]
        switch security.state {
        case .idle: scan["running"] = false
        case .running(let step): scan["running"] = true; scan["step"] = step
        }
        if let last = security.lastScanAt { scan["last_scan"] = last.ISO8601Format() }
        if !security.problems.isEmpty { scan["tool_problems"] = security.problems }
        return ["findings": list, "count": list.count, "scan": scan]
    }

    private func explainFinding(_ id: String) throws -> [String: Any] {
        guard let s = security.findings.first(where: { $0.id == id }) else {
            throw ToolError("No open finding \(id). list_findings shows the ids (fixed ones drop off after the next scan).")
        }
        let f = s.finding
        var out: [String: Any] = ["id": f.id, "title": Self.screenedText(f.title), "severity": Self.severityName(f.priority),
                                  "rated_severity": Self.severityName(f.severity), "what_it_means": Self.screenedText(f.detail),
                                  "target": f.target, "found_by": f.source.rawValue, "rule": f.rule,
                                  "exploited_in_the_wild": f.exploitedInTheWild, "evidence": f.evidence.map(Self.screenedText), "cves": f.cves,
                                  "references": f.references, "first_seen": s.firstSeen.ISO8601Format(),
                                  "last_seen": s.lastSeen.ISO8601Format()]
        if let fix = f.fix { out["how_to_fix"] = fix }
        if let p = f.epss, let pct = f.epssPercentile { out["epss"] = ["probability_30_days": p, "percentile": pct, "plain": EPSS.describe(probability: p, percentile: pct)] }
        let techniques = AttackMapping.techniques(for: f)
        if !techniques.isEmpty {
            out["related_techniques"] = techniques.map { ["id": $0.id, "name": $0.name, "framework": $0.framework, "url": $0.url.absoluteString] }
            out["techniques_note"] = "What this kind of finding relates to in MITRE's catalogues, not an observed attack."
        }
        return out
    }

    private func startScan() -> String {
        if case .running(let step) = security.state { return "A scan is already running (\(step)). Check list_findings in a few minutes." }
        guard monitor.phase == .live else { return "Bandalf isn't connected to the router yet, so it doesn't know which devices to scan. Ask the person to finish setup." }
        let context = monitor.scanContext
        Task { await security.scan(context) }
        return "Scan started on \(context.hosts.count) addresses. It takes a few minutes; then call list_findings."
    }

    private func rename(_ args: [String: Any]) throws -> String {
        let r = try row(for: JSON.string(args, "device") ?? "")
        let raw = (args["name"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard raw.count <= 40 else { throw ToolError("Keep the name to 40 characters.") }
        guard !raw.contains(where: { $0.isNewline || $0.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) } }) else {
            throw ToolError("The name can't contain line breaks or control characters.")
        }
        monitor.rename(r.id, to: raw)
        return raw.isEmpty ? "\(r.name) now goes by its own name again." : "Renamed \(r.name) to \(raw)."
    }
}
