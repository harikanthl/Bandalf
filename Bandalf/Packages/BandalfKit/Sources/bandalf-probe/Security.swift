// SPDX-License-Identifier: GPL-3.0-or-later
// `bandalf-probe security [host …]` — run Bandalf's security pipeline from the terminal.
import Foundation
import SecurityKit

/// LAN hosts this Mac has talked to recently (ARP cache), private IPv4 only.
func lanHostsFromARP() async -> [String] {
    guard let r = try? await ProcessRunner.run(URL(fileURLWithPath: "/usr/sbin/arp"), ["-an"], timeout: .seconds(10)),
          let text = String(data: r.stdout, encoding: .utf8) else { return [] }
    let ips = text.split(separator: "\n").compactMap { line -> String? in
        guard let open = line.firstIndex(of: "("), let close = line.firstIndex(of: ")"), !line.contains("incomplete") else { return nil }
        let ip = String(line[line.index(after: open)..<close])
        let o = ip.split(separator: ".").compactMap { Int($0) }
        guard o.count == 4, o[3] != 255, o[3] != 0 else { return nil }
        let isPrivate = o[0] == 10 || (o[0] == 192 && o[1] == 168) || (o[0] == 172 && (16...31).contains(o[1]))
        return isPrivate ? ip : nil
    }
    return Array(Set(ips)).sorted { $0.split(separator: ".").last.flatMap { Int($0) } ?? 0 < $1.split(separator: ".").last.flatMap { Int($0) } ?? 0 }
}

func show(_ findings: [Finding]) {
    let sorted = findings.sorted { ($0.priority, $0.title) > ($1.priority, $1.title) }
    if sorted.isEmpty { print("    ✓ nothing found"); return }
    for f in sorted {
        let tag = f.exploitedInTheWild ? "EXPLOITED" : "\(f.priority)".uppercased()
        print("    [\(tag)] \(f.title)  — \(f.target)")
        if !f.detail.isEmpty { print("        \(f.detail.prefix(160))") }
        if let fix = f.fix, !fix.isEmpty { print("        Fix: \(fix.prefix(160))") }
        for e in f.evidence.prefix(4) { print("        · \(e.prefix(120))") }
    }
}

func runSecurity(_ args: [String]) async {
    var all: [Finding] = []

    print("① This Mac — osquery audit")
    do {
        let (f, skipped) = try await OsqueryAudit.run()
        show(f); all += f
        if !skipped.isEmpty { print("    (skipped on this macOS: \(skipped.joined(separator: ", ")))") }
    } catch { print("    ✗ \(error)") }

    let hosts = args.isEmpty ? await lanHostsFromARP() : args
    print("\n② Devices on your network — port probe of \(hosts.count) hosts: \(hosts.joined(separator: ", "))")
    let ports = await PortProbe.scan(hosts: hosts)
    for r in ports where !r.open.isEmpty { print("    \(r.host): open \(r.open.map(String.init).joined(separator: ", "))") }
    let portFindings = PortProbe.findings(for: ports)
    show(portFindings); all += portFindings

    print("\n②b Quantum readiness — SSH key exchange and TLS (X25519MLKEM768)")
    for r in ports {
        if r.open.contains(22), let ssh = await QuantumReadiness.probeSSH(host: r.host) {
            print("    \(r.host):22 \(ssh.banner) — PQ kex: \(ssh.postQuantum.isEmpty ? "none" : ssh.postQuantum.joined(separator: ", "))")
        }
        for port in r.open where [443, 8443].contains(port) {
            print("    \(r.host):\(port) → \(await QuantumReadiness.probeTLS(host: r.host, port: port))")
        }
    }

    print("\n③ Known vulnerabilities — nuclei + nuclei-templates (non-intrusive, no password guessing)")
    do {
        print("    updating community templates…")
        try await NucleiScan.updateTemplates()
        var opts = NucleiOptions()
        opts.includeDefaultLogins = false // needs the user's consent in the app
        let targets = PortProbe.nucleiTargets(for: ports.filter { !$0.open.isEmpty })
        print("    scanning \(targets.count) targets…")
        var f = targets.isEmpty ? [] : try await NucleiScan.run(targets: targets, options: opts)
        let cache = URL.cachesDirectory.appending(path: "Bandalf")
        if let kev = await KEVCatalog.load(cacheDirectory: cache) {
            print("    CISA KEV catalog: \(kev.entries.count) actively exploited CVEs loaded")
            f = kev.annotate(f)
        }
        show(f); all += f
    } catch { print("    ✗ \(error)") }

    let bySev = Dictionary(grouping: all, by: \.priority).mapValues(\.count)
    print("\nSummary: " + Severity.allCases.reversed().map { "\(bySev[$0] ?? 0) \($0)" }.joined(separator: " · "))
}

/// `bandalf-probe certs <host[:port]> …`: the certificate each TLS service presents and its expiry finding.
func runCerts(_ args: [String]) async {
    for target in args {
        let parts = target.split(separator: ":")
        let host = String(parts[0]), port = parts.count > 1 ? UInt16(parts[1]) ?? 443 : 443
        guard let o = await CertificateExpiry.observe(host: host, port: port) else { print("\(host):\(port)  no TLS certificate read"); continue }
        print("\(host):\(port)  \(o.subject ?? "(no subject)")  valid until \(o.notAfter.formatted(date: .abbreviated, time: .shortened))")
        show(CertificateExpiry.findings([o]))
    }
}

/// `bandalf-probe firmware <cpe-base> <version>`: the NVD firmware check with KEV and EPSS, without a router login.
func runFirmware(_ args: [String]) async {
    guard args.count == 2 else { print("usage: bandalf-probe firmware cpe:2.3:o:<vendor>:<product> <version>"); return }
    let id = FirmwareIdentity(vendor: "", model: args[0], firmware: args[1], cpeBases: [args[0]], cpeVersion: args[1])
    do {
        let records = try await FirmwareCVEs.lookup(id, cacheDirectory: URL.cachesDirectory.appending(path: "Bandalf"))
        var f = FirmwareCVEs.findings(records, identity: id, router: "router")
        if let kev = await KEVCatalog.load(cacheDirectory: URL.cachesDirectory.appending(path: "Bandalf")) { f = kev.annotate(f) }
        f = EPSS.annotate(f, scores: (try? await EPSS.fetch(Set(f.flatMap(\.cves)))) ?? [:])
        print("\(records.count) CVEs for \(args[0]):\(id.escapedVersion)")
        show(f)
        for x in f where x.epss != nil { print("    EPSS \(x.cves.first ?? ""): \(EPSS.describe(probability: x.epss!, percentile: x.epssPercentile!))") }
    } catch { print("✗ \(error)") }
}

/// `SENTINEL_PASSWORD=… bandalf-probe sentinel <url> <user>`: what Bandalf reads from a Sentinel (AdGuard Home).
func runSentinel(_ args: [String]) async {
    guard args.count == 2, let url = URL(string: args[0]), let pw = ProcessInfo.processInfo.environment["SENTINEL_PASSWORD"] else {
        print("usage: SENTINEL_PASSWORD=… bandalf-probe sentinel http://<address> <user>"); return
    }
    let client = SentinelClient(base: url, user: args[1], password: pw)
    do {
        let r = try await client.report()
        print("AdGuard Home \(r.version), protection \(r.protectionEnabled ? "on" : "off")")
        print("Last day: \(r.queries) lookups, \(r.blocked) blocked (\(r.blockedMalware) malware or phishing)")
        for t in r.topBlocked { print("    \(t.count)×  \(t.name)") }
        let hits = try await client.malwareHits()
        print("Malware/phishing lookups refused: \(hits.count)")
        show(SentinelClient.findings(hits: hits, report: r))
    } catch { print("✗ \(error)") }
}
