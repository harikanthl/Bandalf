// SPDX-License-Identifier: GPL-3.0-or-later
//
// The daily digest: every morning at the hour the person picks, a notification with yesterday's data, the plan,
// new devices and the security state (BandalfCore.Digest decides the words). Optionally rewritten in plain prose by
// the model Ask Bandalf uses (on this Mac or in the cloud). The last two weeks are kept for the Overview page and
// for assistants (`daily_digest`).

import BandalfCore
import Foundation
import Observation
import UserNotifications

@MainActor
@Observable
final class DigestCenter {
    private(set) var history: [Digest] = []
    private(set) var isBuilding = false

    var enabled: Bool { didSet { d.set(enabled, forKey: Keys.enabled) } }
    /// Hour of the day (0–23) to send it.
    var hour: Int { didSet { d.set(hour, forKey: Keys.hour) } }
    /// Ask the chat's model to write it as prose.
    var aiProse: Bool { didSet { d.set(aiProse, forKey: Keys.ai) } }

    @ObservationIgnored private let monitor: Monitor
    @ObservationIgnored private let security: SecurityCenter
    @ObservationIgnored private let alerts: AlertCenter
    @ObservationIgnored private let chat: ChatModel
    @ObservationIgnored private let d = UserDefaults.standard
    @ObservationIgnored private var loop: Task<Void, Never>?
    /// Set once health monitoring exists (it's built after the digest).
    @ObservationIgnored weak var health: HealthCenter?

    private enum Keys {
        static let enabled = "digest.enabled", hour = "digest.hour", ai = "digest.ai", history = "digest.history"
    }

    init(monitor: Monitor, security: SecurityCenter, alerts: AlertCenter, chat: ChatModel) {
        self.monitor = monitor
        self.security = security
        self.alerts = alerts
        self.chat = chat
        enabled = d.object(forKey: Keys.enabled) as? Bool ?? true
        hour = d.object(forKey: Keys.hour) as? Int ?? 9
        aiProse = d.bool(forKey: Keys.ai)
        if let data = d.data(forKey: Keys.history), let saved = try? JSONDecoder().decode([Digest].self, from: data) { history = saved }
        loop = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.sendIfDue()
                try? await Task.sleep(for: .seconds(600))
            }
        }
    }

    var latest: Digest? { history.first }

    /// Sends today's digest once the chosen hour has passed (and the router has been polled at least once).
    private func sendIfDue() async {
        guard enabled, monitor.lastUpdate != nil else { return }
        let cal = Calendar.current
        let now = Date.now
        guard cal.component(.hour, from: now) >= hour else { return }
        if let last = latest, cal.isDate(last.day, inSameDayAs: now) { return }
        await send()
    }

    /// Builds today's digest now and notifies (Settings › Send now, and the schedule).
    func send() async {
        guard !isBuilding else { return }
        isBuilding = true
        defer { isBuilding = false }
        var digest = build()
        if aiProse, chat.isReady { digest.prose = await chat.writeProse(points: digest.points) }
        history.removeAll { Calendar.current.isDate($0.day, inSameDayAs: digest.day) }
        history.insert(digest, at: 0)
        history = Array(history.prefix(14))
        if let data = try? JSONEncoder().encode(history) { d.set(data, forKey: Keys.history) }
        await notify(digest)
    }

    /// Today's digest from current data, without sending it.
    func build() -> Digest {
        let cal = Calendar.current
        let now = Date.now
        let today = cal.startOfDay(for: now)
        let yesterday = DateInterval(start: cal.date(byAdding: .day, value: -1, to: today)!, end: today)
        let byDevice = (try? monitor.store.usageByDevice(in: yesterday)) ?? [:]
        let names = Dictionary(uniqueKeysWithValues: monitor.rows.map { ($0.id, $0.name) })
        let top = byDevice.sorted { $0.value.total > $1.value.total }.prefix(3).map { (name: names[$0.key] ?? $0.key.mac, bytes: $0.value.total) }
        let baseline = monitor.baselineAt
        let joined = ((try? monitor.store.devices()) ?? []).filter { now.timeIntervalSince($0.firstSeen) < 86_400 && $0.firstSeen > baseline }
        let newNames = joined.compactMap { d in monitor.rows.first { $0.id == d.id }.map { r in r.profile?.summary.map { "\(r.name) (\($0))" } ?? r.name } }
        let f = monitor.forecast
        let daysLeft = max(0, Int(ceil(monitor.cyclePeriod.end.timeIntervalSince(now) / 86_400)))
        let posture = security.posture(untrustedDevices: monitor.untrusted.count)
        let alertCount = alerts.recent.filter { yesterday.contains($0.at) }.count
        let outages = health?.outages.filter { yesterday.contains($0.start) } ?? []
        return Digest.build(.init(
            day: now, yesterday: byDevice.values.reduce(.zero, +), topDevices: Array(top), cycleUsed: monitor.cycleTotal.total,
            cap: monitor.config.cycle.capBytes, projected: f.projectedTotal, capReachedAt: f.capReachedAt, daysLeft: daysLeft,
            newDevices: newNames, untrustedDevices: monitor.untrusted.count, securityHeadline: posture.headline,
            securityNeedsAction: posture.level == .act, alertsYesterday: alertCount, outagesYesterday: outages))
    }

    private func notify(_ digest: Digest) async {
        let center = UNUserNotificationCenter.current()
        _ = try? await center.requestAuthorization(options: [.alert, .sound])
        let content = UNMutableNotificationContent()
        content.title = digest.title
        content.body = digest.prose ?? digest.summary
        content.threadIdentifier = "digest"
        if digest.needsAttention { content.sound = .default }
        try? await center.add(UNNotificationRequest(identifier: "digest-\(Int(digest.day.timeIntervalSince1970))", content: content, trigger: nil))
    }
}
