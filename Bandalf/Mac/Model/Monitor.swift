// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import BandalfStore
import Foundation
import Observation
import RouterKit

/// The hub's live state: polls the router every minute, records usage in SQLite, raises alerts, exposes what the UI shows.
@Observable
final class Monitor {
    enum Phase: Equatable {
        case needsSetup
        case connecting
        case live
        case failed(String)
    }

    struct Row: Identifiable, Equatable {
        let id: DeviceID
        let name: String
        let ipv4: String?
        let isWired: Bool
        let isMeasured: Bool
        let isOnline: Bool
        let today: ByteCounters
        let cycle: ByteCounters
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
    private var adapter: JioAirFiberAdapter?
    private var pollTask: Task<Void, Never>?

    init(store: BandalfStore, alerts: AlertCenter) {
        self.store = store
        self.alerts = alerts
        config = RouterConfig.load()
        phase = .needsSetup
        refreshViews()
        if config.isConfigured { start() }
    }

    // MARK: Lifecycle

    func completeSetup(_ newConfig: RouterConfig, password: String) {
        Keychain.setRouterPassword(password, host: newConfig.host, username: newConfig.username)
        newConfig.save()
        config = newConfig
        start()
    }

    func updatePlan(startDay: Int, capGB: Double) {
        config.cycleStartDay = startDay
        config.capGB = capGB
        config.save()
        refreshViews()
    }

    func rename(_ id: DeviceID, to name: String) {
        try? store.rename(id, to: name)
        refreshViews()
    }

    func refreshNow() { Task { await poll() } }

    private func start() {
        pollTask?.cancel()
        let host = config.host, user = config.username
        adapter = JioAirFiberAdapter(host: host, username: user, pinnedFingerprint: config.pinnedFingerprint) {
            guard let pw = Keychain.routerPassword(host: host, username: user) else {
                throw RouterError.badCredentials(code: "NO_PASSWORD", message: "No saved password")
            }
            return pw
        }
        phase = .connecting
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.poll()
                try? await Task.sleep(for: Monitor.pollInterval)
            }
        }
    }

    private func poll() async {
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
            if let last = lastPollAt {
                let secs = max(1, snap.takenAt.timeIntervalSince(last))
                liveRates = deltas.mapValues { (Double($0.download) / secs, Double($0.upload) / secs) }
            }
            lastPollAt = snap.takenAt
            onlineIDs = Set(snap.clients.map(\.id))
            ipv6ByDevice = Dictionary(uniqueKeysWithValues: snap.clients.map { ($0.id, $0.ipv6) })
            lastUpdate = snap.takenAt
            phase = .live
            refreshViews()

            // Alerts: never announce "new devices" on the very first poll (everything is new then).
            let newDevices = known.isEmpty ? [] : snap.clients.map(\.id).filter { !known.contains($0) }
            let names = Dictionary(uniqueKeysWithValues: rows.map { ($0.id, $0.name) })
            alerts.evaluate(newDevices: newDevices, deltas: deltas, names: names,
                            cycleStart: cyclePeriod.start, cycleUsed: cycleTotal.total, cap: config.cycle.capBytes)
        } catch {
            await adapter.logout()
            phase = .failed(String(describing: error))
        }
    }

    // MARK: Views

    var cyclePeriod: DateInterval { config.cycle.period(containing: .now) }
    var todayPeriod: DateInterval { Calendar.current.dateInterval(of: .day, for: .now)! }
    var forecast: Forecast { Forecast(cycle: config.cycle, used: cycleTotal.total, now: .now) }
    var hasUnmeasuredDevices: Bool { rows.contains { !$0.isMeasured } }

    /// Chart data (household, or one device). Runs a small SQL aggregate; call from `.task`, not from `body`.
    func series(in interval: DateInterval, step: TimeInterval, device: DeviceID? = nil) -> [UsagePoint] {
        ((try? store.series(in: interval, step: step, device: device)) ?? []).map { UsagePoint(start: $0.start, bytes: $0.bytes) }
    }

    /// What the security scan needs: hosts to probe, friendly labels, IPv6 per device.
    var scanContext: SecurityCenter.Context {
        var hosts = Set(rows.compactMap(\.ipv4))
        hosts.insert(config.host)
        let labels = Dictionary(rows.compactMap { r in r.ipv4.map { ($0, r.name) } }, uniquingKeysWith: { a, _ in a })
        let v6 = rows.map { (name: $0.name, ipv6: ipv6ByDevice[$0.id] ?? []) }
        return .init(hosts: hosts.sorted(), labels: labels, ipv6: v6)
    }

    private func refreshViews() {
        guard let devices = try? store.devices(),
              let today = try? store.usageByDevice(in: todayPeriod),
              let cycle = try? store.usageByDevice(in: cyclePeriod) else { return }
        rows = devices.map { d in
            Row(id: d.id, name: d.displayName, ipv4: d.ipv4, isWired: d.isWired, isMeasured: d.isMeasured,
                isOnline: onlineIDs.contains(d.id), today: today[d.id] ?? .zero, cycle: cycle[d.id] ?? .zero)
        }
        .sorted { ($0.today.total, $0.cycle.total, $0.name) > ($1.today.total, $1.cycle.total, $1.name) }
        todayTotal = today.values.reduce(.zero, +)
        cycleTotal = cycle.values.reduce(.zero, +)
    }
}

struct UsagePoint: Identifiable, Equatable {
    var id: Date { start }
    let start: Date
    let bytes: ByteCounters
}
