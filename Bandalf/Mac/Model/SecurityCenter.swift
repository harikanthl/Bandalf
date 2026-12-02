// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import BandalfStore
import Foundation
import Observation
import SecurityKit

/// Runs the real security tools (osquery, port probe, nuclei + CISA KEV), stores results, raises alerts.
@Observable
final class SecurityCenter {
    enum State: Equatable {
        case idle
        case running(step: String)
    }

    private(set) var state: State = .idle
    private(set) var findings: [StoredFinding] = []
    private(set) var lastScanAt: Date?
    private(set) var problems: [String] = []

    struct Context {
        var hosts: [String]
        var labels: [String: String]
        var ipv6: [(name: String, ipv6: [String])]
        /// The router's address and admin user (the password itself is read from the Keychain only for the check).
        var routerHost: String = ""
        var routerUser: String = ""
    }

    /// nil = not asked yet. Testing factory passwords means logging in to the user's devices, so it's opt-in.
    var defaultLoginConsent: Bool? {
        didSet { UserDefaults.standard.set(defaultLoginConsent.map { $0 ? 1 : 0 } ?? -1, forKey: "consent.defaultLogins") }
    }

    /// Minimum gap between automatic scans.
    static let autoInterval: TimeInterval = 24 * 3600

    private let store: BandalfStore
    private let alerts: AlertCenter
    private var autoTask: Task<Void, Never>?

    init(store: BandalfStore, alerts: AlertCenter) {
        self.store = store
        self.alerts = alerts
        switch UserDefaults.standard.object(forKey: "consent.defaultLogins") as? Int {
        case 1: defaultLoginConsent = true
        case 0: defaultLoginConsent = false
        default: defaultLoginConsent = nil
        }
        reload()
    }

    var openCount: Int { findings.filter { $0.finding.priority >= .low }.count }

    /// The at-a-glance summary (the notch, the panel, assistants). Unknown devices come from the monitor.
    func posture(untrustedDevices: Int) -> SecurityPosture {
        SecurityPosture(findings: findings.map(\.finding), untrustedDevices: untrustedDevices, lastScan: lastScanAt,
                        scannerProblems: problems.count)
    }
    var worst: Severity? { findings.map(\.finding.priority).max() }

    /// Daily automatic scan once the router is connected (targets come from the monitor).
    func startAutomaticScans(context: @escaping @MainActor () -> Context) {
        autoTask?.cancel()
        autoTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(120)) // let the first polls fill the device list
            while !Task.isCancelled, let self {
                let due = self.lastScanAt.map { Date.now.timeIntervalSince($0) > Self.autoInterval } ?? true
                if due, case .idle = self.state { await self.scan(context()) }
                try? await Task.sleep(for: .seconds(3600))
            }
        }
    }

    func scan(_ ctx: Context) async {
        let hosts = ctx.hosts
        guard case .idle = state else { return }
        problems = []
        var fresh = Set<String>()

        state = .running(step: "Checking this Mac (osquery)…")
        fresh.formUnion(await record(tool: "osquery", source: .osquery) {
            try await OsqueryAudit.run().findings
        })

        state = .running(step: "Probing \(hosts.count) devices for risky services…")
        let ports = await PortProbe.scan(hosts: hosts)
        fresh.formUnion(await record(tool: "portprobe", source: .portProbe) { PortProbe.findings(for: ports, labels: ctx.labels) })

        state = .running(step: "Checking which devices are quantum-ready…")
        fresh.formUnion(await record(tool: "quantum", source: .quantum) {
            await Self.quantumFindings(ports: ports, labels: ctx.labels)
        })

        state = .running(step: "Checking what's exposed to the internet (UPnP, IPv6)…")
        fresh.formUnion(await record(tool: "upnp", source: .upnp) { await UPnPAudit.run(labels: ctx.labels) })
        fresh.formUnion(await record(tool: "ipv6", source: .router) { UPnPAudit.ipv6Findings(devices: ctx.ipv6) })

        state = .running(step: "Checking the router's password, Wi-Fi and DNS…")
        if !ctx.routerHost.isEmpty, let password = Keychain.routerPassword(host: ctx.routerHost, username: ctx.routerUser) {
            fresh.formUnion(await record(tool: "router-password", source: .router) {
                // Only the first 5 characters of the password's SHA-1 leave the Mac (k-anonymity).
                let pwned = try? await PasswordAudit.pwnedCount(password)
                return PasswordAudit.findings(password: password, username: ctx.routerUser, routerHost: ctx.routerHost, pwned: pwned)
            })
        }
        fresh.formUnion(await record(tool: "wifi", source: .router) { NetworkIntegrity.wifiFindings(NetworkIntegrity.wifi()) })
        fresh.formUnion(await record(tool: "dns", source: .router) { NetworkIntegrity.dnsFindings(await NetworkIntegrity.checkDNS()) })
        if !ctx.routerHost.isEmpty {
            fresh.formUnion(await record(tool: "arp", source: .router) {
                let table = NetworkIntegrity.readARP()
                let key = "integrity.gatewayMAC"
                let known = UserDefaults.standard.string(forKey: key)
                let findings = NetworkIntegrity.arpFindings(table: table, gateway: ctx.routerHost, knownGatewayMAC: known)
                if known == nil, let mac = table[ctx.routerHost] { UserDefaults.standard.set(mac, forKey: key) }
                return findings
            })
        }

        state = .running(step: "Testing devices for known vulnerabilities (nuclei)…")
        let targets = PortProbe.nucleiTargets(for: ports.filter { !$0.open.isEmpty })
        fresh.formUnion(await record(tool: "nuclei", source: .nuclei) {
            var opts = NucleiOptions()
            opts.includeDefaultLogins = self.defaultLoginConsent == true
            var f = targets.isEmpty ? [] : try await NucleiScan.run(targets: targets, options: opts, timeout: .seconds(600))
            if let kev = await KEVCatalog.load(cacheDirectory: URL.cachesDirectory.appending(path: "Bandalf")) {
                f = kev.annotate(f)
            }
            return f
        })

        state = .idle
        lastScanAt = .now
        reload()
        let newOnes = findings.filter { fresh.contains($0.id) && $0.finding.priority >= .medium }
        if let top = newOnes.max(by: { $0.finding.priority < $1.finding.priority }) {
            alerts.newFindings(count: newOnes.count, worst: top.finding.title)
        }
    }

    /// SSH on 22 and TLS admin pages on 443/8443 of every device that has them open.
    static func quantumFindings(ports: [PortProbe.HostResult], labels: [String: String]) async -> [Finding] {
        var out: [Finding] = []
        for r in ports {
            if r.open.contains(22), let ssh = await QuantumReadiness.probeSSH(host: r.host) {
                out.append(QuantumReadiness.sshFinding(host: r.host, label: labels[r.host], result: ssh))
            }
            for port in r.open where [443, 8443].contains(port) {
                let outcome = await QuantumReadiness.probeTLS(host: r.host, port: port)
                if let f = QuantumReadiness.tlsFinding(host: r.host, port: Int(port), label: labels[r.host], outcome: outcome) { out.append(f) }
            }
        }
        return out
    }

    /// Runs one tool and stores its findings; a tool that isn't installed or fails is reported, never fatal.
    private func record(tool: String, source: FindingSource, _ body: () async throws -> [Finding]) async -> Set<String> {
        guard let scanID = try? store.beginScan(tool: tool) else { return [] }
        do {
            let found = try await body()
            return (try? store.finishScan(scanID, source: source, findings: found)) ?? []
        } catch {
            problems.append(String(describing: error))
            _ = try? store.finishScan(scanID, source: source, findings: [], error: String(describing: error))
            return []
        }
    }

    private func reload() {
        findings = (try? store.openFindings()) ?? []
        lastScanAt = (try? store.lastScan(tool: "portprobe"))??.startedAt ?? lastScanAt
    }
}
