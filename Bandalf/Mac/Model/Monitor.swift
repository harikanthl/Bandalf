// SPDX-License-Identifier: GPL-3.0-or-later
import AppKit
import BandalfCore
import BandalfStore
import Discovery
import Foundation
import Observation
import RouterKit
import SecurityKit

/// The hub's live state: polls the router every minute, records usage in SQLite, raises alerts, exposes what the UI shows.
@Observable
final class Monitor {
    enum Phase: Equatable {
        case needsSetup
        case connecting
        case live
        case failed(String)
    }

    nonisolated struct Row: Identifiable, Equatable, Sendable {
        let id: DeviceID
        let name: String
        let ipv4: String?
        let isWired: Bool
        let isMeasured: Bool
        let isOnline: Bool
        let today: ByteCounters
        let cycle: ByteCounters
        /// What LAN discovery learned (maker, model, kind); nil until the first scan.
        var profile: DeviceProfile? = nil
        /// The router-reported hostname, for classification (the name may be the person's own).
        var hostname: String? = nil
    }

    private(set) var phase: Phase
    private(set) var lastUpdate: Date?
    private(set) var config: RouterConfig
    /// Recomputed after each poll (the UI never queries SQLite while rendering).
    private(set) var rows: [Row] = []
    private(set) var todayTotal: ByteCounters = .zero
    private(set) var cycleTotal: ByteCounters = .zero
    private(set) var onlineIDs: Set<DeviceID> = []
    /// Live throughput per device (bytes/second) over the last poll interval: drives the Network Map pulses.
    private(set) var liveRates: [DeviceID: (down: Double, up: Double)] = [:]
    private var lastPollAt: Date?
    /// IPv6 addresses per device from the latest poll (for the exposure check).
    private(set) var ipv6ByDevice: [DeviceID: [String]] = [:]

    static let pollInterval: Duration = .seconds(60)

    let store: BandalfStore
    let alerts: AlertCenter
    private var adapter: (any RouterAdapter)?
    /// What the connected router can do (the UI hides the rest).
    private(set) var capabilities: RouterCapabilities = []
    /// Devices whose internet Bandalf paused (so the button can say "Resume").
    private(set) var paused: Set<DeviceID> = Set((UserDefaults.standard.stringArray(forKey: "router.paused") ?? []).compactMap(DeviceID.init(mac:)))
    private var pollTask: Task<Void, Never>?

    /// Devices the person has said are theirs. The first time Bandalf sees the network, everything already on it is
    /// trusted (it was there before Bandalf); devices that join later stay untrusted until the person taps Trust.
    private(set) var trusted: Set<DeviceID> = []
    private var trustBaselineDone = UserDefaults.standard.bool(forKey: "trust.baselineDone")
    var untrusted: [Row] { rows.filter { !trusted.contains($0.id) && $0.id != .wholeHome } }
    /// When Bandalf first learned the network. Devices seen before then aren't "new", whatever their first-seen date.
    var baselineAt: Date {
        if let saved = UserDefaults.standard.object(forKey: "trust.baselineAt") as? Date { return saved }
        let now = Date.now
        UserDefaults.standard.set(now, forKey: "trust.baselineAt")
        return now
    }

    func trust(_ id: DeviceID) {
        trusted.insert(id)
        saveTrusted()
    }

    func distrust(_ id: DeviceID) {
        trusted.remove(id)
        saveTrusted()
    }

    private func saveTrusted() {
        UserDefaults.standard.set(trusted.map(\.mac).sorted(), forKey: "trust.devices")
    }

    /// LAN discovery results by device (saved between launches).
    private(set) var profiles: [DeviceID: DeviceProfile] = [:]
    private(set) var isDiscovering = false
    private(set) var lastDiscovery: Date?
    @ObservationIgnored let ouiRegistry = OUIRegistry(cacheDirectory: Monitor.supportDirectory)
    static let discoveryInterval: TimeInterval = 30 * 60

    @ObservationIgnored private var quitObserver: NSObjectProtocol?

    init(store: BandalfStore, alerts: AlertCenter) {
        self.store = store
        self.alerts = alerts
        config = RouterConfig.load()
        phase = .needsSetup
        profiles = Self.loadProfiles()
        trusted = Set((UserDefaults.standard.stringArray(forKey: "trust.devices") ?? []).compactMap(DeviceID.init(mac:)))
        scheduleRefreshViews()
        if config.isConfigured { start() }
        quitObserver = NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil,
                                                              queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { Self.signOutOnQuit(self?.adapter) }
        }
    }

    // MARK: Lifecycle

    func completeSetup(_ newConfig: RouterConfig, password: String) {
        if !password.isEmpty { Keychain.setRouterPassword(password, host: newConfig.host, username: newConfig.username) }
        if newConfig.kind == .upnp { UserDefaults.standard.set(true, forKey: "routerConfig.upnpConfirmed") }
        newConfig.save()
        config = newConfig
        start()
    }

    func updatePlan(startDay: Int, capGB: Double) {
        config.cycleStartDay = startDay
        config.capGB = capGB
        config.save()
        scheduleRefreshViews()
    }

    func rename(_ id: DeviceID, to name: String) {
        try? store.rename(id, to: name)
        scheduleRefreshViews()
    }

    /// Poll now, or join the poll already running (two at once would log in twice and log each other out).
    func refreshNow() { Task { await poll() } }

    private func start() {
        pollTask?.cancel()
        adapter = Self.makeAdapter(config)
        capabilities = adapter?.capabilities ?? []
        phase = .connecting
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.poll()
                try? await Task.sleep(for: Monitor.pollInterval)
            }
        }
    }

    @ObservationIgnored private var pollInFlight: Task<Void, Never>?

    private func poll() async {
        if let pollInFlight { return await pollInFlight.value }
        let task = Task { await self.pollOnce() }
        pollInFlight = task
        await task.value
        pollInFlight = nil
    }

    private func pollOnce() async {
        guard let adapter else { return }
        do {
            let snap = try await adapter.snapshot()
            // The router allows one admin session: release it so the user's own browser login still works.
            await adapter.logout()
            let known = Set((try? store.devices())?.map(\.id) ?? [])
            let observations = snap.clients.map {
                DeviceObservation(id: $0.id, hostname: $0.hostname, ipv4: $0.ipv4, isWired: $0.medium == .wired, reading: $0.reading)
            }
            let deltas = try store.recordPoll(observations, at: snap.takenAt)
            // The ledger: which address and name each device had, and when (device-supplied names are capped there).
            try? store.recordObservations(snap.clients.filter { $0.id != .wholeHome }.flatMap { c -> [LedgerObservation] in
                let subject = LedgerObservation.device(c.id)
                return [c.ipv4.map { LedgerObservation(subject: subject, kind: "ipv4", value: $0, source: "poll") },
                        realName(c.hostname).map { LedgerObservation(subject: subject, kind: "hostname", value: $0, source: "poll") }].compactMap { $0 }
            }, at: snap.takenAt)
            // After a long gap (sleep, app closed) the usage is spread over the gap; it isn't a spike.
            let longGap = lastPollAt.map { snap.takenAt.timeIntervalSince($0) > 600 } ?? true
            if let last = lastPollAt {
                let secs = max(1, snap.takenAt.timeIntervalSince(last))
                liveRates = deltas.mapValues { (Double($0.download) / secs, Double($0.upload) / secs) }
            }
            // For the baseline check: when polling began, and every gap of over ten minutes since (a verdict on an
            // hour needs the whole hour measured).
            if pollingSince == nil { pollingSince = snap.takenAt }
            if let last = lastPollAt, snap.takenAt.timeIntervalSince(last) > 600 {
                pollGaps.append(DateInterval(start: last, end: snap.takenAt))
                pollGaps.removeAll { $0.end < snap.takenAt.addingTimeInterval(-2 * 86_400) }
            }
            lastPollAt = snap.takenAt
            onlineIDs = Set(snap.clients.map(\.id))
            // One device can appear twice (several IPs behind one MAC: extenders, multi-homed hosts, ARP tricks).
            ipv6ByDevice = Dictionary(snap.clients.map { ($0.id, $0.ipv6) }, uniquingKeysWith: { $0 + $1 })
            lastUpdate = snap.takenAt
            phase = .live
            await refreshViews()
            if !trustBaselineDone {
                trusted.formUnion(rows.map(\.id))
                saveTrusted()
                trustBaselineDone = true
                UserDefaults.standard.set(true, forKey: "trust.baselineDone")
                UserDefaults.standard.set(Date.now, forKey: "trust.baselineAt")
            }

            watchForImpostors()

            // Alerts: never announce "new devices" on the very first poll (everything is new then).
            let newDevices = known.isEmpty ? [] : snap.clients.map(\.id).filter { !known.contains($0) }
            // Find out what new devices are before announcing them ("Samsung · Phone" beats a bare MAC). Otherwise
            // rediscover now and then, in the background.
            if !newDevices.isEmpty {
                await discover()
            } else if lastDiscovery.map({ Date().timeIntervalSince($0) > Self.discoveryInterval }) ?? true {
                Task { await discover() }
            }
            var names = Dictionary(rows.map { ($0.id, $0.name) }, uniquingKeysWith: { a, _ in a })
            for id in newDevices {
                if let summary = profiles[id]?.summary { names[id] = "\(names[id] ?? id.mac) (\(summary))" }
            }
            alerts.evaluate(newDevices: newDevices, deltas: longGap ? [:] : deltas, names: names,
                            cycleStart: cyclePeriod.start, cycleUsed: cycleTotal.total, cap: config.cycle.capBytes)
            checkBaselines(names: names)
        } catch is CancellationError {
            await adapter.logout()   // reconfigured mid-poll: not a failure
        } catch {
            await adapter.logout()
            phase = .failed(Self.explain(error))
        }
    }

    /// One short sentence for the menu and the setup page; the router's own code stays in `String(describing:)`.
    static func explain(_ error: Error) -> String {
        switch error as? RouterError {
        case .sessionBusy?:
            "Someone else is signed in to the router (its web page, or another copy of Bandalf). Retrying every minute."
        case .badCredentials(let code, _)? where code == "NO_PASSWORD":
            "No router password is saved. Open settings to add it."
        case .badCredentials?:
            "The router didn't accept the username or password."
        case .unreachable?:
            "Can't reach the router. Is this Mac on the home network?"
        case .untrustedCertificate?:
            "The router's certificate changed. Check it in settings before trusting it."
        default:
            String(describing: error)
        }
    }

    // MARK: Usage baselines

    private static let baselineKey = "baseline.lastHour"
    @ObservationIgnored private var pollingSince: Date?
    @ObservationIgnored private var pollGaps: [DateInterval] = []

    /// Once an hour has ended, compare each device's use in it with its own usual for that time of day. Runs at
    /// most once per hour (remembered across launches), the queries off the main actor.
    private func checkBaselines(names: [DeviceID: String]) {
        let cal = Calendar.current
        guard let hourStart = cal.dateInterval(of: .hour, for: .now.addingTimeInterval(-3600))?.start else { return }
        let last = UserDefaults.standard.object(forKey: Self.baselineKey) as? Date
        guard last.map({ hourStart > $0 }) ?? true else { return }
        UserDefaults.standard.set(hourStart, forKey: Self.baselineKey)
        // An hour Bandalf didn't watch all of (it started later, or the Mac slept for part of it) is partly
        // spread-out guesswork: no verdict on it.
        let hour = DateInterval(start: hourStart, duration: 3600)
        guard let since = pollingSince, since <= hourStart, !pollGaps.contains(where: { $0.intersects(hour) }) else { return }
        let store = store
        let prefs = alerts.preferences()
        Task {
            let found = await Task.detached(priority: .utility) { () -> [(DeviceID, UsageBaseline.Unusual)] in
                guard let devices = try? store.devices() else { return [] }
                let interval = DateInterval(start: hourStart.addingTimeInterval(-15 * 86_400), end: hourStart.addingTimeInterval(3600))
                var out: [(DeviceID, UsageBaseline.Unusual)] = []
                for d in devices where d.isMeasured {
                    guard let series = try? store.series(in: interval, step: 3600, device: d.id) else { continue }
                    let hours = series.map { HourUsage(start: $0.start, bytes: $0.bytes) }
                    guard let current = hours.first(where: { $0.start == hourStart }) else { continue }
                    let floor = prefs.spikeThresholds[d.id]
                    for u in UsageBaseline.check(current, history: hours, knownSince: d.firstSeen, floorOverride: floor) {
                        out.append((d.id, u))
                    }
                }
                return out
            }.value
            for (id, u) in found {
                let name = names[id] ?? rows.first { $0.id == id }?.name ?? id.mac
                alerts.unusualUsage(u, device: id, name: name)
                try? store.recordObservations([LedgerObservation(
                    subject: LedgerObservation.device(id), kind: "unusual-usage",
                    value: "\(u.direction.rawValue) \(ByteCountFormatter.string(fromByteCount: Int64(clamping: u.bytes), countStyle: .decimal)) in the hour from \(u.hourStart.ISO8601Format()), usually \(ByteCountFormatter.string(fromByteCount: Int64(clamping: u.usual), countStyle: .decimal))",
                    source: "usage baseline")])
            }
        }
    }

    /// Sign out of the router when Bandalf quits: routers that allow one admin at a time would otherwise refuse the
    /// next copy (or the router's own page) until the session times out. Waits up to two seconds.
    nonisolated static func signOutOnQuit(_ adapter: (any RouterAdapter)?) {
        guard let adapter else { return }
        let done = DispatchSemaphore(value: 0)
        Task.detached {
            await adapter.logout()
            done.signal()
        }
        _ = done.wait(timeout: .now() + 2)
    }

    // MARK: Views

    var cyclePeriod: DateInterval { config.cycle.period(containing: .now) }
    var todayPeriod: DateInterval { Calendar.current.dateInterval(of: .day, for: .now)! }
    var forecast: Forecast { Forecast(cycle: config.cycle, used: cycleTotal.total, now: .now) }
    /// "Jio AirFiber", "OpenWrt", or the learned recipe's name.
    var routerName: String { config.kind == .recipe ? (config.recipeName ?? "Learned router") : (adapter?.displayName ?? config.kind.displayName) }

    var hasUnmeasuredDevices: Bool { rows.contains { !$0.isMeasured } }

    /// Chart data (household, or one device). Runs a small SQL aggregate; call from `.task`, not from `body`.
    func series(in interval: DateInterval, step: TimeInterval, device: DeviceID? = nil) -> [UsagePoint] {
        Self.series(store, in: interval, step: step, device: device)
    }

    /// Daily steps follow calendar days (so daylight-saving days stay whole); others are fixed-width buckets.
    nonisolated static func series(_ store: BandalfStore, in interval: DateInterval, step: TimeInterval, device: DeviceID? = nil) -> [UsagePoint] {
        let raw = step >= 86_400 ? (try? store.dailySeries(in: interval, device: device)) : (try? store.series(in: interval, step: step, device: device))
        return (raw ?? []).map { UsagePoint(start: $0.start, bytes: $0.bytes) }
    }

    /// What the security scan needs: hosts to probe, friendly labels, IPv6 per device.
    var scanContext: SecurityCenter.Context {
        var hosts = Set(rows.compactMap(\.ipv4))
        hosts.insert(config.host)
        // Labels end up in finding titles an AI reads: screened. The raw names go to the check that looks for names
        // aimed at AI assistants.
        let labels = Dictionary(rows.compactMap { r in r.ipv4.map { ($0, UntrustedText.screen(r.name).text) } }, uniquingKeysWith: { a, _ in a })
        let v6 = rows.map { (name: UntrustedText.screen($0.name).text, ipv6: ipv6ByDevice[$0.id] ?? []) }
        let names = Dictionary(rows.compactMap { r -> (String, [String])? in
            guard let ip = r.ipv4 else { return nil }
            return (ip, [r.hostname, r.profile?.announcedName, r.profile?.model].compactMap { $0 })
        }, uniquingKeysWith: { $0 + $1 })
        let byIP = Dictionary(rows.compactMap { r in r.ipv4.map { ($0, r.id) } }, uniquingKeysWith: { a, _ in a })
        return .init(hosts: hosts.sorted(), labels: labels, ipv6: v6, routerHost: config.host, routerUser: config.username,
                     deviceNames: names, deviceByIP: byIP)
    }

    /// The adapter for a config: built-in families, a learned recipe, or UPnP. For routers that don't list devices,
    /// the Mac's own ARP table supplies them.
    static func makeAdapter(_ config: RouterConfig, pinned: String? = nil) -> any RouterAdapter {
        let host = config.host, user = config.username, kind = config.kind
        let connection = RouterConnection(
            kind: kind, host: host, username: user, pinnedFingerprint: pinned ?? config.pinnedFingerprint,
            password: {
                guard kind.needsPassword else { return "" }
                guard let pw = Keychain.routerPassword(host: host, username: user) else {
                    throw RouterError.badCredentials(code: "NO_PASSWORD", message: "No saved password")
                }
                return pw
            },
            lanClients: {
                // One entry per MAC (a MAC with several IPs keeps the lowest), never the router itself.
                var byMAC: [DeviceID: String] = [:]
                for (ip, mac) in NetworkIntegrity.readARP(interface: NetInfo.primaryInterface()) {
                    guard ip != host, let id = DeviceID(mac: mac), !mac.hasPrefix("ff:ff"), !ip.hasPrefix("224."), !ip.hasPrefix("239.") else { continue }
                    if let other = byMAC[id], other < ip { continue }
                    byMAC[id] = ip
                }
                return byMAC.map { ClientSnapshot(id: $0.key, ipv4: $0.value) }
            },
            recipe: config.recipeName.flatMap(RecipeStore.load),
            apiKey: { Keychain.secret(Self.apiKeyAccount(host: host)) })
        return RouterFactory.make(connection)
    }

    nonisolated static func apiKeyAccount(host: String) -> String { "router-api-key.\(host)" }

    /// Pause or resume a device's internet through the router (approval is the caller's job).
    func setPaused(_ id: DeviceID, paused on: Bool) async throws {
        guard let adapter else { throw RouterError.unreachable("not connected") }
        do {
            try await adapter.setPaused(id, paused: on)
            await adapter.logout()
        } catch {
            await adapter.logout()   // never leave the admin session open
            throw error
        }
        if on { paused.insert(id) } else { paused.remove(id) }
        UserDefaults.standard.set(paused.map(\.mac), forKey: "router.paused")
    }

    // MARK: Whole-home DNS

    /// The DNS the router uses or hands out, as last read. nil until read (or on routers that can't say).
    private(set) var routerDNS: RouterDNS?
    private(set) var routerDNSError: String?
    var canReadRouterDNS: Bool { capabilities.contains(.dnsRead) }
    var canSetRouterDNS: Bool { capabilities.contains(.dnsSettings) }
    var needsAPIKey: Bool { config.kind == .unifi && (Keychain.secret(Self.apiKeyAccount(host: config.host)) ?? "").isEmpty }

    /// What the router had before Bandalf first changed it, per router, so "Restore" puts back exactly that.
    var routerDNSBefore: RouterDNS? {
        UserDefaults.standard.data(forKey: "router.dns.before.\(config.host)").flatMap { try? JSONDecoder().decode(RouterDNS.self, from: $0) }
    }

    func refreshRouterDNS() async {
        guard let adapter, canReadRouterDNS else { routerDNS = nil; return }
        do {
            routerDNS = try await adapter.readDNS()
            routerDNSError = nil
        } catch {
            routerDNSError = "\(error)"
        }
        await adapter.logout()
    }

    /// Point the whole home at a filtering resolver, or (nil) restore what the router had. Approval is the caller's.
    @discardableResult
    func setRouterDNS(_ preset: ProtectiveDNS?) async throws -> RouterDNS {
        guard let adapter else { throw RouterError.unreachable("not connected") }
        guard canSetRouterDNS else { throw RouterError.unsupported("Bandalf can't change this router's DNS.") }
        let key = "router.dns.before.\(config.host)"
        do {
            let current = try await adapter.readDNS()
            let target: RouterDNS
            if let preset {
                // Remember the original only once: switching between resolvers keeps the router's own settings.
                if UserDefaults.standard.data(forKey: key) == nil, ProtectiveDNS.matching(current) == nil {
                    UserDefaults.standard.set(try JSONEncoder().encode(current), forKey: key)
                }
                target = preset.dns
            } else {
                target = routerDNSBefore ?? RouterDNS(servers: [], automatic: true)
            }
            try await adapter.writeDNS(target)
            let now = try await adapter.readDNS()
            await adapter.logout()
            if preset == nil { UserDefaults.standard.removeObject(forKey: key) }
            routerDNS = now
            routerDNSError = nil
            return now
        } catch {
            await adapter.logout()
            throw error
        }
    }

    /// The router's model and firmware, for the firmware vulnerability check.
    func routerFirmware() async throws -> FirmwareIdentity {
        guard let adapter else { throw RouterError.unreachable("not connected") }
        defer { Task { await adapter.logout() } }
        let i = try await adapter.deviceInfo()
        return FirmwareIdentity(vendor: i.vendor, model: i.model, firmware: i.firmware, cpeBases: i.cpeBases, cpeVersion: i.cpeVersion)
    }

    func setRouterAPIKey(_ key: String) {
        let account = Self.apiKeyAccount(host: config.host)
        let trimmed = key.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { Keychain.deleteSecret(account) } else { _ = Keychain.setSecret(trimmed, for: account) }
    }

    func rebootRouter() async throws {
        guard let adapter else { throw RouterError.unreachable("not connected") }
        try await adapter.reboot()
    }

    /// Something on the LAN claiming the router's hardware address is the classic man-in-the-middle setup. Checked
    /// every poll (reading the ARP table is cheap) and announced once per set of impostors.
    @ObservationIgnored private var lastImpostors: [String] = []
    private func watchForImpostors() {
        let host = config.host
        Task.detached(priority: .utility) {
            let fakes = NetworkIntegrity.impostors(table: NetworkIntegrity.readARP(interface: NetInfo.primaryInterface()), gateway: host)
            await MainActor.run {
                if !fakes.isEmpty, fakes != self.lastImpostors {
                    self.alerts.raise(title: "A device is pretending to be your router",
                                      body: "\(fakes.joined(separator: ", ")) is using your router's hardware address. Open Bandalf's Security page.", security: true)
                }
                self.lastImpostors = fakes
            }
        }
    }

    /// Bonjour + SSDP + maker lookup for every known device. Safe to call often; overlapping calls are skipped.
    func discover() async {
        guard !isDiscovering else { return }
        isDiscovering = true
        defer { isDiscovering = false }
        let devices = rows.filter { $0.id != .wholeHome }.map { LANScan.Device(id: $0.id, hostname: $0.hostname, ipv4: $0.ipv4, isWired: $0.isWired) }
        let found = await LANScan.profiles(for: devices, registry: ouiRegistry)
        for (id, fresh) in found {
            // Keep what an earlier scan learned if this one heard nothing (a sleeping phone doesn't announce).
            let old = profiles[id]
            profiles[id] = DeviceProfile(vendor: fresh.vendor ?? old?.vendor, model: fresh.model ?? old?.model,
                                         announcedName: fresh.announcedName ?? old?.announcedName,
                                         services: fresh.services.isEmpty ? (old?.services ?? []) : fresh.services,
                                         kind: fresh.kind == .unknown ? (old?.kind ?? .unknown) : fresh.kind, updated: fresh.updated)
        }
        lastDiscovery = .now
        Self.saveProfiles(profiles)
        await refreshViews()
    }

    /// The person's name for it, else its own hostname, else what discovery learned ("Samsung phone",
    /// "Amazon device"), else a plain description. Placeholder hostnames from routers don't count.
    static func name(for d: DeviceRecordSummary, profile: DeviceProfile?) -> String {
        if let custom = d.customName, !custom.isEmpty { return custom }
        if let host = d.hostname, !host.isEmpty, !["not available", "unknown", "n/a"].contains(host.lowercased()) { return host }
        if let announced = profile?.announcedName, !announced.isEmpty { return announced }
        let kind = profile?.kind ?? .unknown
        let what = kind == .unknown ? "device" : kind.label.lowercased()
        if let vendor = profile?.vendor { return "\(DeviceClassifier.shortVendor(vendor)) \(what)" }
        return d.id.isPrivateAddress ? "Private-address \(what)" : "Unknown \(what) (\(d.id.mac.suffix(5)))"
    }

    static var supportDirectory: URL {
        URL.applicationSupportDirectory.appending(path: "Bandalf", directoryHint: .isDirectory)
    }
    private static var profilesURL: URL { supportDirectory.appending(path: "device-profiles.json") }

    private static func loadProfiles() -> [DeviceID: DeviceProfile] {
        guard let data = try? Data(contentsOf: profilesURL),
              let byMAC = try? JSONDecoder().decode([String: DeviceProfile].self, from: data) else { return [:] }
        return Dictionary(uniqueKeysWithValues: byMAC.compactMap { k, v in DeviceID(mac: k).map { ($0, v) } })
    }

    private static func saveProfiles(_ profiles: [DeviceID: DeviceProfile]) {
        let byMAC = Dictionary(uniqueKeysWithValues: profiles.map { ($0.key.mac, $0.value) })
        if let data = try? JSONEncoder().encode(byMAC) { try? data.write(to: profilesURL, options: .atomic) }
    }

    /// Rebuilds `rows` and the totals. The three queries run off the main actor on copies of their inputs; the
    /// newest request wins, so a slow load never overwrites a newer one. Awaiting it means `rows` is current.
    private func refreshViews() async {
        viewsGeneration += 1
        let generation = viewsGeneration
        let store = store, todayPeriod = todayPeriod, cyclePeriod = cyclePeriod
        let loaded = await Task.detached(priority: .userInitiated) { () -> ViewData? in
            guard let devices = try? store.devices(),
                  let today = try? store.usageByDevice(in: todayPeriod),
                  let cycle = try? store.usageByDevice(in: cyclePeriod) else { return nil }
            return ViewData(devices: devices, today: today, cycle: cycle)
        }.value
        guard let loaded, generation == viewsGeneration else { return }
        rows = loaded.devices.map { d in
            Row(id: d.id, name: Self.name(for: d, profile: profiles[d.id]), ipv4: d.ipv4, isWired: d.isWired, isMeasured: d.isMeasured,
                isOnline: onlineIDs.contains(d.id), today: loaded.today[d.id] ?? .zero, cycle: loaded.cycle[d.id] ?? .zero,
                profile: profiles[d.id], hostname: d.hostname)
        }
        .sorted { ($0.today.total, $0.cycle.total, $0.name) > ($1.today.total, $1.cycle.total, $1.name) }
        todayTotal = loaded.today.values.reduce(.zero, +)
        cycleTotal = loaded.cycle.values.reduce(.zero, +)
    }

    /// For callers that don't need to wait.
    private func scheduleRefreshViews() { Task { await refreshViews() } }

    @ObservationIgnored private var viewsGeneration = 0

    private nonisolated struct ViewData: Sendable {
        let devices: [DeviceRecordSummary]
        let today: [DeviceID: ByteCounters]
        let cycle: [DeviceID: ByteCounters]
    }
}

nonisolated struct UsagePoint: Identifiable, Equatable, Sendable {
    var id: Date { start }
    let start: Date
    let bytes: ByteCounters
}
