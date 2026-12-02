// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation
import Observation
import UserNotifications

/// Turns alert rules' output into what the user sees: a system notification now, the notch pop-out next.
@Observable
final class AlertCenter {
    struct Shown: Identifiable, Equatable, Codable {
        var id = UUID()
        let title: String
        let body: String
        let at: Date
        /// The device it's about, for a new-device alert (the notch offers Trust / Not mine).
        var device: DeviceID? = nil
        /// Raised during quiet hours: listed, but no notification or pop-out.
        var quiet: Bool? = nil
    }

    /// Most recent first; the panel and the notch read this.
    private(set) var recent: [Shown] = []
    /// Called for each alert as it's raised (the notch island pops out).
    @ObservationIgnored var onPost: ((Shown) -> Void)?
    /// The person's approved preferences (quiet hours, muted or raised spike alerts), from memory.
    @ObservationIgnored var preferences: () -> AlertPreferences = { AlertPreferences() }

    private var rules: AlertRules
    private static let rulesKey = "alertRules.v1"

    private static var recentFile: URL { Monitor.supportDirectory.appending(path: "alerts.json") }

    init() {
        if let data = try? Data(contentsOf: Self.recentFile), let saved = try? JSONDecoder().decode([Shown].self, from: data) {
            recent = saved
        }
        if let data = UserDefaults.standard.data(forKey: Self.rulesKey),
           let saved = try? JSONDecoder().decode(AlertRules.self, from: data) {
            rules = saved
        } else {
            rules = AlertRules()
        }
    }

    func evaluate(newDevices: [DeviceID], deltas: [DeviceID: ByteCounters], names: [DeviceID: String],
                  cycleStart: Date, cycleUsed: UInt64, cap: UInt64?) {
        let prefs = preferences()
        let raised = rules.evaluate(newDevices: newDevices, deltas: deltas, names: names, cycleStart: cycleStart,
                                    cycleUsed: cycleUsed, cap: cap, now: .now, spikeThresholds: prefs.spikeThresholds)
        if let data = try? JSONEncoder().encode(rules) { UserDefaults.standard.set(data, forKey: Self.rulesKey) }
        for alert in raised where !prefs.isMuted(alert) {
            if case .newDevice(let id, _) = alert { post(Self.text(for: alert), device: id) } else { post(Self.text(for: alert)) }
        }
    }

    /// A one-off alert from a watcher. `security` alerts come through even in quiet hours: a device impersonating
    /// the router, new security findings, and the Sentinel going down (devices that use it can't open websites).
    /// Others (an internet outage, the connection coming back) are silenced during quiet hours: listed, not notified.
    func raise(title: String, body: String, security: Bool = false) { post((title, body), security: security) }

    /// A device used far more than it usually does at that time of day (UsageBaseline). Follows the person's rules:
    /// muted devices say nothing, quiet hours silence the notification (the alert is still listed).
    func unusualUsage(_ u: UsageBaseline.Unusual, device: DeviceID, name: String) {
        guard !preferences().isMuted(.usageSpike(id: device, name: name, bytes: u.bytes, window: 3600)) else { return }
        let f = DateFormatter()
        f.setLocalizedDateFormatFromTemplate("j")
        let from = f.string(from: u.hourStart), to = f.string(from: u.hourStart.addingTimeInterval(3600))
        let amount = ByteCountFormatter.string(fromByteCount: Int64(clamping: u.bytes), countStyle: .decimal)
        let usual = ByteCountFormatter.string(fromByteCount: Int64(clamping: u.usual), countStyle: .decimal)
        let verb = u.direction == .upload ? "sent" : "downloaded"
        post(("\(name) is \(u.direction == .upload ? "sending" : "using") far more than usual",
              "It \(verb) \(amount) between \(from) and \(to); at that time it usually \(verb) about \(usual). Ask Bandalf to investigate it."),
             device: device)
    }

    /// Security findings that are new since the last scan.
    func newFindings(count: Int, worst: String) {
        guard count > 0 else { return }
        post(("New security issue\(count == 1 ? "" : "s") found", count == 1 ? worst : "\(worst), and \(count - 1) more."), security: true)
    }

    private func post(_ text: (title: String, body: String), device: DeviceID? = nil, security: Bool = false) {
        // Quiet hours (an approved preference) silence notifications and pop-outs; the alert is still listed.
        let quiet = !security && preferences().isQuiet(at: .now)
        let shown = Shown(title: text.title, body: text.body, at: .now, device: device, quiet: quiet ? true : nil)
        recent.insert(shown, at: 0)
        recent = Array(recent.prefix(200))
        if let data = try? JSONEncoder().encode(recent) { try? data.write(to: Self.recentFile, options: .atomic) }
        if quiet { return }
        onPost?(shown)
        Task {
            let center = UNUserNotificationCenter.current()
            _ = try? await center.requestAuthorization(options: [.alert, .sound])
            let content = UNMutableNotificationContent()
            content.title = text.title
            content.body = text.body
            try? await center.add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
        }
    }

    static func text(for alert: NetworkAlert) -> (title: String, body: String) {
        switch alert {
        case .newDevice(_, let name):
            ("New device joined your Wi-Fi", "\(name) just connected. If you don't recognise it, block it from your router.")
        case .usageSpike(_, let name, let bytes, let window):
            ("\(name) is using a lot of data", "\(ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .decimal)) in the last \(Int(window / 60)) minutes.")
        case .capThreshold(let percent, let used, let cap):
            (percent >= 100 ? "You've used your whole data plan" : "\(percent)% of your data plan used",
             "\(ByteCountFormatter.string(fromByteCount: Int64(clamping: used), countStyle: .decimal)) of \(ByteCountFormatter.string(fromByteCount: Int64(clamping: cap), countStyle: .decimal)) this cycle.")
        }
    }
}
