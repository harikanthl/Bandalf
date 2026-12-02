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
