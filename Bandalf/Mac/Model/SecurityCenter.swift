// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import BandalfStore
import CoreLocation
import Foundation
import Observation
import RouterKit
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
        /// What each device calls itself (host name, announced name, model), unscreened, by address.
        var deviceNames: [String: [String]] = [:]
        /// Which device has each address, for the observation ledger.
        var deviceByIP: [String: DeviceID] = [:]

        /// The ledger subject for an address: the device when known, else the address itself.
        func subject(_ ip: String) -> String {
            if ip == routerHost || ip == RouterHTTP.bareHost(routerHost) { return "router" }
            return deviceByIP[ip].map(LedgerObservation.device) ?? LedgerObservation.address(ip)
        }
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
        startSentinelPolling()
        autoTask?.cancel()
        autoTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(120)) // let the first polls fill the device list
            while !Task.isCancelled {
                guard let self else { return }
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
        try? store.recordObservations(ports.flatMap { r in
            r.open.map { LedgerObservation(subject: ctx.subject(r.host), kind: "open-port", value: String($0), source: "portprobe") }
        })
        fresh.formUnion(await record(tool: "portprobe", source: .portProbe) { PortProbe.findings(for: ports, labels: ctx.labels) })

        state = .running(step: "Checking which devices are quantum-ready…")
        fresh.formUnion(await record(tool: "quantum", source: .quantum) {
            await Self.quantumFindings(ports: ports, labels: ctx.labels)
        })

        state = .running(step: "Checking what's exposed to the internet (UPnP, IPv6)…")
        fresh.formUnion(await record(tool: "upnp", source: .upnp) { await UPnPAudit.run(gateway: ctx.routerHost.isEmpty ? nil : RouterHTTP.bareHost(ctx.routerHost), labels: ctx.labels) })
        fresh.formUnion(await record(tool: "ipv6", source: .router) { UPnPAudit.ipv6Findings(devices: ctx.ipv6) })

        state = .running(step: "Checking the router's password, Wi-Fi and DNS…")
        if !ctx.routerHost.isEmpty, let password = Keychain.routerPassword(host: ctx.routerHost, username: ctx.routerUser) {
            fresh.formUnion(await record(tool: "router-password", source: .router) {
                // Only the first 5 characters of the password's SHA-1 leave the Mac (k-anonymity).
                let pwned: Int?
                do { pwned = try await PasswordAudit.pwnedCount(password) } catch {
                    pwned = nil
                    self.problems.append("Couldn't check the router password against breach lists (\(error.localizedDescription)).")
                }
                return PasswordAudit.findings(password: password, username: ctx.routerUser, routerHost: ctx.routerHost, pwned: pwned)
            })
        }
        // CoreWLAN's scan takes seconds: off the main actor.
        LocationAccess.shared.requestIfNeeded()
        let wifi = await Task.detached(priority: .utility) { NetworkIntegrity.wifi() }.value
        fresh.formUnion(await record(tool: "wifi", source: .router) { NetworkIntegrity.wifiFindings(wifi) })
        if !ctx.routerHost.isEmpty {
            let dns = await NetworkIntegrity.checkDNS(resolver: RouterHTTP.bareHost(ctx.routerHost))
            if dns.unreachable {
                problems.append("The router's DNS didn't answer, so the DNS-forgery check couldn't run.")
            } else {
                fresh.formUnion(await record(tool: "dns", source: .router) { NetworkIntegrity.dnsFindings(dns) })
            }
        }
        if !ctx.routerHost.isEmpty {
            state = .running(step: "Listening for rogue DHCP servers…")
            fresh.formUnion(await rogueDHCPStep(router: ctx.routerHost))
            fresh.formUnion(await record(tool: "arp", source: .router) {
                let table = await Task.detached(priority: .utility) { NetworkIntegrity.readARP(interface: NetInfo.primaryInterface()) }.value
                let key = "integrity.gatewayMAC"
                let known = UserDefaults.standard.string(forKey: key)
                let findings = NetworkIntegrity.arpFindings(table: table, gateway: ctx.routerHost, knownGatewayMAC: known)
                if known == nil, let mac = table[ctx.routerHost] { UserDefaults.standard.set(mac, forKey: key) }
                return findings
            })
        }

        if let outsideScan {
            state = .running(step: "Checking what the internet can reach (from your relay)…")
            if let result = await outsideScan() {
                fresh.formUnion(await record(tool: "outside", source: .router) { Self.outsideFindings(ip: result.ip, open: result.open) })
            }
        }

        state = .running(step: "Checking certificates and the router's firmware…")
        fresh.formUnion(await record(tool: "certificates", source: .certificate) {
            let certs = await Self.certificateObservations(ports: ports)
            try? self.store.recordObservations(certs.map {
                LedgerObservation(subject: ctx.subject($0.host), kind: "certificate",
                            value: "port \($0.port) · \(UntrustedText.screen($0.subject ?? "no name", maxLength: 80, maxWords: nil).text) · valid until \($0.notAfter.formatted(.iso8601.year().month().day()))",
                            source: "certificates")
            })
            return CertificateExpiry.findings(certs, labels: ctx.labels)
        })
        if let routerFirmware {
            do {
                let id = try await routerFirmware()
                try? store.recordObservations([LedgerObservation(subject: "router", kind: "firmware",
                                                           value: "\(id.vendor) \(id.model) · \(id.firmware)", source: "firmware")])
                fresh.formUnion(await record(tool: "firmware", source: .nvd) {
                    let records = try await FirmwareCVEs.lookup(id, cacheDirectory: Self.cache)
                    return await self.enrich(FirmwareCVEs.findings(records, identity: id, router: ctx.routerHost))
                })
            } catch {
                problems.append("Couldn't check the router's firmware for known vulnerabilities: \(error)")
            }
        }
        if let client = sentinelClient {
            fresh.formUnion(await record(tool: "sentinel", source: .sentinel) {
                let report = try await client.report()
                self.sentinel = report
                let hits = try await client.malwareHits()
                try? self.store.recordObservations(hits.map {
                    LedgerObservation(subject: ctx.subject($0.client), kind: "blocked-domain", value: UntrustedText.neutralize($0.domain), source: "sentinel")
                })
                return SentinelClient.findings(hits: hits, report: report, labels: ctx.labels)
            })
        }
        fresh.formUnion(await record(tool: "ai-names", source: .bandalf) { AgentSafety.nameFindings(ctx.deviceNames, labels: ctx.labels) })
        if let agentLog {
            fresh.formUnion(await record(tool: "agent-log", source: .bandalf) { AgentSafety.logFindings(agentLog()) })
        }

        state = .running(step: "Testing devices for known vulnerabilities (nuclei)…")
        let targets = PortProbe.nucleiTargets(for: ports.filter { !$0.open.isEmpty })
        fresh.formUnion(await record(tool: "nuclei", source: .nuclei) {
            var opts = NucleiOptions()
            opts.includeDefaultLogins = self.defaultLoginConsent == true
            let f = targets.isEmpty ? [] : try await NucleiScan.run(targets: targets, options: opts, timeout: .seconds(600))
            return await self.enrich(f)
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
    /// Rogue DHCP check: one DHCPDISCOVER from a throwaway address, 5 seconds of listening (macOS lets apps bind
    /// port 68 without root). Part of every scan, and on request from the Security page.
    func checkRogueDHCP(router: String) async -> String? {
        guard case .idle = state else { return "A scan is already running." }
        state = .running(step: "Listening for DHCP servers…")
        defer { state = .idle }
        _ = await rogueDHCPStep(router: router)
        reload()
        return nil
    }

    private func rogueDHCPStep(router: String) async -> Set<String> {
        let result = await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async { cont.resume(returning: DHCPProbe.run(seconds: 5)) }
        }
        switch result {
        case .success(let offers):
            lastDHCP = (offers.count, .now)
            guard let findings = DHCPProbe.findings(offers, router: RouterHTTP.bareHost(router)) else {
                problems.append("Rogue DHCP check inconclusive: the router itself didn't answer within 5 seconds.")
                return []
            }
            return await record(tool: "dhcp", source: .router) { findings }
        case .failure(let error):
            problems.append("Rogue DHCP check couldn't listen: \(error.localizedDescription)")
            return []
        }
    }

    /// Set by the app when the relay is available: an outside-in port check of the home's public address.
    @ObservationIgnored var outsideScan: (() async -> (ip: String, open: [Int])?)?
    // MARK: Sentinel (AdGuard Home on an always-on box; sentinel/compose.yaml)

    struct SentinelConfig: Codable, Equatable {
        var url: String
        var user: String
    }
    private(set) var sentinelConfig: SentinelConfig? = UserDefaults.standard.data(forKey: "sentinel.config")
        .flatMap { try? JSONDecoder().decode(SentinelConfig.self, from: $0) }
    private(set) var sentinel: SentinelReport?
    private(set) var sentinelError: String?
    @ObservationIgnored private var sentinelTask: Task<Void, Never>?
    private static let sentinelPasswordAccount = "sentinel-password"

    private var sentinelClient: SentinelClient? {
        guard let c = sentinelConfig, let url = URL(string: c.url), let pw = Keychain.secret(Self.sentinelPasswordAccount) else { return nil }
        return SentinelClient(base: url, user: c.user, password: pw)
    }

    /// Tries the login first; saves only what works. Returns an error to show, or nil.
    func connectSentinel(url raw: String, user: String, password: String) async -> String? {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if !text.contains("://") { text = "http://" + text }
        guard let url = URL(string: text), let scheme = url.scheme?.lowercased(), ["http", "https"].contains(scheme), url.host() != nil else {
            return "Enter the Sentinel's address, like http://192.168.1.53"
        }
        do {
            let report = try await SentinelClient(base: url, user: user, password: password).report()
            guard Keychain.setSecret(password, for: Self.sentinelPasswordAccount) else { return "Couldn't save the password in the Keychain." }
            let config = SentinelConfig(url: url.absoluteString, user: user)
            UserDefaults.standard.set(try? JSONEncoder().encode(config), forKey: "sentinel.config")
            sentinelConfig = config
            sentinel = report
            sentinelError = nil
            sentinelFailingSince = nil
            sentinelDownAnnounced = false
            startSentinelPolling()
            return nil
        } catch {
            return "\(error)"
        }
    }

    func disconnectSentinel() {
        sentinelTask?.cancel()
        Keychain.deleteSecret(Self.sentinelPasswordAccount)
        UserDefaults.standard.removeObject(forKey: "sentinel.config")
        sentinelConfig = nil
        sentinel = nil
        sentinelError = nil
        sentinelFailingSince = nil
        sentinelDownAnnounced = false
    }

    /// When the Sentinel first failed to answer in the current run of failures, and whether that was announced.
    @ObservationIgnored private var sentinelFailingSince: Date?
    @ObservationIgnored private var sentinelDownAnnounced = false
    /// Devices pointed at the Sentinel can't look names up while it's down, so a stretch longer than this is worth a
    /// notification; a blip (a restart, an update) isn't.
    static let sentinelDownAfter: TimeInterval = 600

    func refreshSentinel() async {
        guard let client = sentinelClient else { return }
        do {
            sentinel = try await client.report()
            sentinelError = nil
            if sentinelDownAnnounced {
                let mins = Int(Date.now.timeIntervalSince(sentinelFailingSince ?? .now) / 60)
                alerts.raise(title: "Your Sentinel is back", body: "It's answering again after about \(mins) minutes.")
            }
            sentinelFailingSince = nil
            sentinelDownAnnounced = false
        } catch {
            sentinelError = "\(error)"
            // A wrong password isn't an outage: it's said on the Settings card, and polling stays at its normal pace
            // (faster retries would only risk a lockout).
            if (error as? SentinelClient.Failure) == .badLogin {
                sentinelFailingSince = nil
                return
            }
            let since = sentinelFailingSince ?? .now
            sentinelFailingSince = since
            if !sentinelDownAnnounced, Date.now.timeIntervalSince(since) >= Self.sentinelDownAfter {
                sentinelDownAnnounced = true
                alerts.raise(title: "Your Sentinel stopped answering",
                             body: "For \(Int(Date.now.timeIntervalSince(since) / 60)) minutes. Devices that use it for DNS can't open websites until it's back. Check the box it runs on (power, network), or set your router's DNS back for now.",
                             security: true)
            }
        }
    }

    /// Every five minutes while connected.
    func startSentinelPolling() {
        sentinelTask?.cancel()
        guard sentinelConfig != nil else { return }
        sentinelTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.refreshSentinel()
                // Every five minutes; every minute while it's failing, so an outage is noticed in ten.
                let failing = self.sentinelFailingSince != nil
                try? await Task.sleep(for: .seconds(failing ? 60 : 300))
            }
        }
    }

    /// The router's model and firmware, from its adapter (throws where the router doesn't say).
    @ObservationIgnored var routerFirmware: (() async throws -> FirmwareIdentity)?
    /// The agent log's hash-chain check.
    @ObservationIgnored var agentLog: (() -> AuditChain.Verification)?

    private static var cache: URL { URL.cachesDirectory.appending(path: "Bandalf") }

    /// CISA KEV and FIRST EPSS on findings with CVEs. EPSS is a ranking aid: if it can't be reached, findings go on
    /// without it.
    private func enrich(_ findings: [Finding]) async -> [Finding] {
        guard findings.contains(where: { !$0.cves.isEmpty }) else { return findings }
        var f = findings
        if let kev = await KEVCatalog.load(cacheDirectory: Self.cache) { f = kev.annotate(f) }
        do {
            f = EPSS.annotate(f, scores: try await EPSS.fetch(Set(f.flatMap(\.cves))))
        } catch {
            problems.append("Couldn't fetch exploit likelihoods (EPSS) from FIRST.org: \(error.localizedDescription)")
        }
        return f
    }

    /// TLS admin pages among the open ports, read a few at a time.
    static func certificateObservations(ports: [PortProbe.HostResult]) async -> [CertificateExpiry.Observation] {
        let targets = ports.flatMap { r in r.open.filter { CertificateExpiry.tlsPorts.contains($0) }.map { (r.host, $0) } }
        return await withTaskGroup(of: CertificateExpiry.Observation?.self) { group in
            var out: [CertificateExpiry.Observation] = []
            var next = 0
            for _ in 0..<min(6, targets.count) {
                let (h, p) = targets[next]; next += 1
                group.addTask { await CertificateExpiry.observe(host: h, port: p) }
            }
            while let r = await group.next() {
                if let r { out.append(r) }
                if next < targets.count {
                    let (h, p) = targets[next]; next += 1
                    group.addTask { await CertificateExpiry.observe(host: h, port: p) }
                }
            }
            return out
        }
    }

    static func outsideFindings(ip: String, open: [Int]) -> [Finding] {
        let risky: [Int: String] = [23: "Telnet", 445: "Windows file sharing", 3389: "Remote Desktop", 5900: "screen sharing (VNC)",
                                    7547: "the ISP management service (TR-069)", 21: "FTP", 22: "SSH", 1900: "UPnP", 554: "a camera stream (RTSP)"]
        return open.map { port in
            let what = risky[port] ?? (port == 80 || port == 8080 || port == 8000 || port == 8888 ? "a web page" : port == 443 || port == 8443 ? "a secure web page" : "a service")
            let severe = [23, 445, 3389, 5900, 7547, 554].contains(port)
            return Finding(source: .router, rule: "outside.open.\(port)", severity: severe ? .critical : .high,
                           title: "Port \(port) is open to the internet (\(what))",
                           detail: ip.contains(":")
                               ? "From outside your home, port \(port) on this Mac's own IPv6 address (\(ip)) answered. IPv6 has no NAT, so anyone on the internet can reach it unless the router's firewall blocks it."
                               : "From outside your home, \(ip):\(port) answered. Anyone on the internet can reach whatever is behind it: the router itself, or a device it forwards to. If your provider shares one public address among customers (carrier-grade NAT), this may be the provider's equipment rather than yours.",
                           fix: ip.contains(":")
                               ? "Turn on the router's IPv6 firewall (block incoming by default), or turn off the service on this Mac (System Settings › General › Sharing)."
                               : "In the router, remove port forwards you don't need (and turn off UPnP if apps keep opening them). If it's the router's own remote management, switch that off.",
                           target: "\(ip):\(port)")
        }
    }

    /// Servers heard in the last rogue-DHCP check.
    private(set) var lastDHCP: (servers: Int, at: Date)?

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

/// Location permission, which macOS requires before it tells any app the Wi-Fi network's name (needed for the
/// evil-twin check). Asked once, the first time a scan needs it.
@MainActor
final class LocationAccess: NSObject, CLLocationManagerDelegate {
    static let shared = LocationAccess()
    private let manager = CLLocationManager()
    private var asked = false

    override init() {
        super.init()
        manager.delegate = self
    }

    func requestIfNeeded() {
        guard !asked, manager.authorizationStatus == .notDetermined else { return }
        asked = true
        manager.requestWhenInUseAuthorization()
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {}
}
