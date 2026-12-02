// SPDX-License-Identifier: GPL-3.0-or-later
//
// Connection health: is the internet up (and if not, is it the router or the provider), how fast is it, which apps
// on this Mac use it, and is DNS protecting you.
//
// - Outages: once a minute, a TCP connect to the router and to three public resolvers (Cloudflare, Google, Quad9).
//   OutageTracker turns that into outages with a cause; alerts on start and end.
// - Speed: macOS's own `networkQuality` (Apple's servers), daily at the hour chosen or on request. Each test uses
//   roughly 50–300 MB, so automatic tests skip themselves when the plan is at risk.
// - Apps on this Mac: `nettop` every 5 minutes, summed per app per day.
// - DNS: which resolvers this Mac uses, which of them block malware, and a switch to a protective one for this Mac.

import AppKit
import BandalfCore
import Foundation
import Network
import Observation
import RouterKit
import SecurityKit
import SystemConfiguration

@MainActor
@Observable
final class HealthCenter {
    private(set) var speeds: [SpeedResult] = []
    private(set) var outages: [Outage] = []
    private(set) var current: Outage?
    private(set) var lastCheck: (router: Bool, internet: Bool, at: Date)?
    private(set) var isTesting = false
    private(set) var appsToday: [String: ByteCounters] = [:]
    private(set) var dnsServers: [String] = []

    var autoSpeedTest: Bool { didSet { d.set(autoSpeedTest, forKey: "health.autoSpeed") } }
    var speedHour: Int { didSet { d.set(speedHour, forKey: "health.speedHour") } }

    @ObservationIgnored private let monitor: Monitor
    @ObservationIgnored private let alerts: AlertCenter
    @ObservationIgnored private let d = UserDefaults.standard
    @ObservationIgnored private var tracker = OutageTracker()
    @ObservationIgnored private var lastApps: [Int32: AppUsage.Sample] = [:]
    @ObservationIgnored private var pathMonitor = NWPathMonitor()
    /// This Mac's own connection: when it has none (Wi-Fi off, cable out) nothing is the router's or the provider's fault.
    @ObservationIgnored private var macOnline = true
    /// Checks resume a little after wake, once Wi-Fi has rejoined.
    @ObservationIgnored private var quietUntil = Date.distantPast
    @ObservationIgnored private var wakeObserver: NSObjectProtocol?
    @ObservationIgnored private var lastCheckAt: Date?
    @ObservationIgnored private var appsDay = Calendar.current.startOfDay(for: .now)
    @ObservationIgnored private var loops: [Task<Void, Never>] = []

    private static var file: URL { Monitor.supportDirectory.appending(path: "health.json") }
    private struct Saved: Codable { var speeds: [SpeedResult]; var outages: [Outage]; var apps: [String: ByteCounters]?; var appsDay: Date? }

    init(monitor: Monitor, alerts: AlertCenter) {
        self.monitor = monitor
        self.alerts = alerts
        autoSpeedTest = d.object(forKey: "health.autoSpeed") as? Bool ?? true
        speedHour = d.object(forKey: "health.speedHour") as? Int ?? 4
        if let data = try? Data(contentsOf: Self.file), let s = try? JSONDecoder().decode(Saved.self, from: data) {
            speeds = s.speeds
            outages = s.outages
            if let day = s.appsDay, Calendar.current.isDateInToday(day) { appsToday = s.apps ?? [:]; appsDay = day }
        }
        refreshDNS()
        pathMonitor.pathUpdateHandler = { [weak self] path in
            let ok = path.status == .satisfied
            Task { @MainActor in self?.macOnline = ok }
        }
        pathMonitor.start(queue: .global(qos: .utility))
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.quietUntil = .now.addingTimeInterval(120) }
        }
        loops = [
            Task { [weak self] in while !Task.isCancelled { guard let self else { return }; await self.checkReachability(); try? await Task.sleep(for: .seconds(60)) } },
            Task { [weak self] in while !Task.isCancelled { guard let self else { return }; await self.sampleApps(); try? await Task.sleep(for: .seconds(300)) } },
            Task { [weak self] in while !Task.isCancelled { guard let self else { return }; await self.speedTestIfDue(); try? await Task.sleep(for: .seconds(900)) } },
        ]
    }

    private func save() {
        let s = Saved(speeds: Array(speeds.prefix(200)), outages: Array(outages.prefix(300)), apps: appsToday, appsDay: appsDay)
        if let data = try? JSONEncoder().encode(s) { try? data.write(to: Self.file, options: .atomic) }
    }

    // MARK: Outages

    private func checkReachability() async {
        // Asleep, just woken or this Mac itself offline: not an outage of the router or the internet. Whatever was in
        // progress ends at its last failing check (nobody saw the rest).
        let gap = lastCheckAt.map { Date.now.timeIntervalSince($0) > 150 } ?? false
        guard macOnline, Date.now >= quietUntil, !gap else {
            if case .ended(let o)? = tracker.paused(at: .now) { current = nil; outages.insert(o, at: 0); save() }
            if macOnline, Date.now >= quietUntil { lastCheckAt = .now }  // the gap is over; resume next minute
            return
        }
        lastCheckAt = .now
        let router = RouterHTTP.bareHost(monitor.config.host)
        async let r = Self.canConnect(router, 80)
        async let a = Self.canConnect("1.1.1.1", 443)
        async let b = Self.canConnect("8.8.8.8", 443)
        async let c = Self.canConnect("9.9.9.9", 443)
        // Routers answer on their web UI (80/443) or DNS (53); any one is enough.
        var routerOK = await r
        if !routerOK { routerOK = await Self.canConnect(router, 443) }
        if !routerOK { routerOK = await Self.canConnect(router, 53) }
        let (okA, okB, okC) = await (a, b, c)
        let internetOK = okA || okB || okC
        let now = Date.now
        lastCheck = (routerOK, internetOK, now)
        switch tracker.record(routerOK: routerOK, internetOK: internetOK, at: now) {
        case .started(let o)?:
            current = o
            alerts.raise(title: o.cause == .router ? "Your router isn't answering" : "Your internet is down",
                         body: o.cause == .router ? "The Wi-Fi or the router itself has a problem. Bandalf will say when it's back."
                                                  : "The router is fine; the provider's side isn't. Bandalf is timing the outage.")
        case .ended(let o)?:
            current = nil
            outages.insert(o, at: 0)
            if outages.count > 300 { outages.removeLast(outages.count - 300) }
            save()
            let mins = max(1, Int(((o.duration ?? 0) / 60).rounded()))
            alerts.raise(title: "Back online", body: "\(o.cause == .router ? "The router" : "The internet") was down for \(mins) minute\(mins == 1 ? "" : "s").")
        case nil:
            break
        }
    }

    nonisolated static func canConnect(_ host: String, _ port: UInt16, timeout: Double = 3) async -> Bool {
        await withCheckedContinuation { cont in
            let conn = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!, using: .tcp)
            let done = OnceFlag()
            let finish: @Sendable (Bool) -> Void = { ok in
                guard done.claim() else { return }
                conn.cancel()
                cont.resume(returning: ok)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(true)
                case .failed, .cancelled: finish(false)
                case .waiting: finish(false)
                default: break
                }
            }
            conn.start(queue: .global(qos: .utility))
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { finish(false) }
        }
    }

    /// Share of the last `days` with internet: each outage (and the one in progress) clipped to the window.
    func uptime(days: Double = 7, now: Date = .now) -> Double {
        let window = DateInterval(start: now.addingTimeInterval(-days * 86_400), end: now)
        let all = outages + (current.map { [$0] } ?? [])
        let down = all.reduce(0.0) { total, o in
            let span = DateInterval(start: o.start, end: max(o.start, o.end ?? now))
            return total + (window.intersection(with: span)?.duration ?? 0)
        }
        return max(0, 1 - down / window.duration)
    }

    // MARK: Speed

    private func speedTestIfDue() async {
        guard autoSpeedTest, Calendar.current.component(.hour, from: .now) >= speedHour else { return }
        if let last = speeds.first, Calendar.current.isDateInToday(last.at) { return }
        // Each test uses data: skip on a plan that's running out.
        guard monitor.forecast.status != .over, current == nil else { return }
        _ = await runSpeedTest()
    }

    /// Runs one test (about 20 seconds). Returns an error sentence or nil.
    func runSpeedTest() async -> String? {
        guard !isTesting else { return "A test is already running." }
        isTesting = true
        defer { isTesting = false }
        let data: Data?
        do {
            let r = try await ProcessRunner.run(URL(fileURLWithPath: "/usr/bin/networkQuality"), ["-c", "-M", "20"], timeout: .seconds(60))
            data = r.status == 0 ? r.stdout : nil
        } catch {
            data = nil
        }
        guard let data, let result = SpeedResult.parse(data) else { return "The speed test didn't finish (is the internet up?)." }
        speeds.insert(result, at: 0)
        if speeds.count > 200 { speeds.removeLast(speeds.count - 200) }
        save()
        return nil
    }

    // MARK: Apps on this Mac

    private func sampleApps() async {
        guard let r = try? await ProcessRunner.run(URL(fileURLWithPath: "/usr/bin/nettop"),
                                                   ["-P", "-L", "1", "-J", "bytes_in,bytes_out", "-x"], timeout: .seconds(20)),
              r.status == 0 else { return }
        let now = AppUsage.parse(String(decoding: r.stdout, as: UTF8.self))
        guard !now.isEmpty else { return }
        let today = Calendar.current.startOfDay(for: .now)
        if today != appsDay { appsToday = [:]; appsDay = today }
        if !lastApps.isEmpty {
            for (pid, d) in AppUsage.delta(lastApps, now) {
                let name = Self.appName(pid: pid, fallback: now[pid]?.name ?? "pid \(pid)")
                appsToday[name, default: .zero] = appsToday[name, default: .zero] + d
            }
            save()
        }
        lastApps = now
    }

    /// The app a process belongs to: the outermost .app bundle in its executable path (so "Google Chrome Helper"
    /// counts as Google Chrome), else its running-application name, else nettop's (possibly truncated) name.
    nonisolated static func appName(pid: Int32, fallback: String) -> String {
        var buf = [CChar](repeating: 0, count: 4096)
        if proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 {
            let path = String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if let app = path.split(separator: "/").first(where: { $0.hasSuffix(".app") }) { return String(app.dropLast(4)) }
            if let name = path.split(separator: "/").last { return String(name) }
        }
        return NSRunningApplication(processIdentifier: pid)?.localizedName ?? fallback
    }

    var topApps: [(name: String, bytes: ByteCounters)] {
        appsToday.map { ($0.key, $0.value) }.sorted { $0.1.total > $1.1.total }
    }

    // MARK: DNS

    struct Resolver: Hashable { let name: String; let protective: Bool }

    static let knownResolvers: [String: Resolver] = [
        "9.9.9.9": .init(name: "Quad9 (blocks malware)", protective: true), "149.112.112.112": .init(name: "Quad9 (blocks malware)", protective: true),
        "1.1.1.2": .init(name: "Cloudflare for Families (blocks malware)", protective: true), "1.0.0.2": .init(name: "Cloudflare for Families (blocks malware)", protective: true),
        "1.1.1.3": .init(name: "Cloudflare for Families (malware + adult)", protective: true), "1.0.0.3": .init(name: "Cloudflare for Families (malware + adult)", protective: true),
        "94.140.14.14": .init(name: "AdGuard DNS (ads + malware)", protective: true), "94.140.15.15": .init(name: "AdGuard DNS (ads + malware)", protective: true),
        "208.67.222.123": .init(name: "OpenDNS FamilyShield", protective: true), "185.228.168.9": .init(name: "CleanBrowsing Security", protective: true),
        "1.1.1.1": .init(name: "Cloudflare (no filtering)", protective: false), "1.0.0.1": .init(name: "Cloudflare (no filtering)", protective: false),
        "8.8.8.8": .init(name: "Google (no filtering)", protective: false), "8.8.4.4": .init(name: "Google (no filtering)", protective: false),
    ]

    func describe(_ ip: String) -> Resolver {
        if let k = Self.knownResolvers[ip] { return k }
        if ip == monitor.config.host || Self.onLocalIPv6Network(ip) {
            return .init(name: "Your router (passes requests to your provider's DNS)", protective: false)
        }
        return .init(name: "Your provider's or another DNS", protective: false)
    }

    /// True when an IPv6 address shares a /64 with one of this Mac's own global IPv6 addresses: it's on the home
    /// network (routers hand out their own LAN address as the IPv6 DNS server).
    nonisolated static func onLocalIPv6Network(_ ip: String) -> Bool {
        var target = in6_addr()
        guard ip.contains(":"), inet_pton(AF_INET6, ip, &target) == 1 else { return false }
        var ifaddrs: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrs) == 0, let first = ifaddrs else { return false }
        defer { freeifaddrs(ifaddrs) }
        let prefix = withUnsafeBytes(of: target) { Array($0.prefix(8)) }
        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = p {
            if let addr = cur.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET6) {
                let mine = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                let bytes = withUnsafeBytes(of: mine) { Array($0.prefix(8)) }
                if bytes[0] & 0xE0 == 0x20, bytes == prefix { return true }  // global unicast (2000::/3), same /64
            }
            p = cur.pointee.ifa_next
        }
        return false
    }

    var dnsProtected: Bool { !dnsServers.isEmpty && dnsServers.allSatisfy { describe($0).protective } }

    func refreshDNS() {
        guard let store = SCDynamicStoreCreate(nil, "Bandalf" as CFString, nil, nil),
              let dict = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString) as? [String: Any] else { dnsServers = []; return }
        dnsServers = (dict["ServerAddresses"] as? [String]) ?? []
    }

    /// Point this Mac's active network service at Quad9 (or back to automatic) through SystemConfiguration, with
    /// Authorization Services asking for the administrator password (the right macOS's own Network settings use).
    /// Returns an error sentence or nil.
    func setProtectiveDNS(_ on: Bool) async -> String? {
        let result = await Task.detached(priority: .userInitiated) { Self.applyDNS(on ? ["9.9.9.9", "149.112.112.112"] : nil) }.value
        try? await Task.sleep(for: .seconds(1))
        refreshDNS()
        return result
    }

    nonisolated static func applyDNS(_ servers: [String]?) -> String? {
        var auth: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &auth) == errAuthorizationSuccess, let auth else { return "Couldn't start authorization." }
        defer { AuthorizationFree(auth, []) }
        let status: OSStatus = "system.services.systemconfiguration.network".withCString { name in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { ptr in
                var rights = AuthorizationRights(count: 1, items: ptr)
                return AuthorizationCopyRights(auth, &rights, nil, [.interactionAllowed, .extendRights, .preAuthorize], nil)
            }
        }
        if status == errAuthorizationCanceled { return "Cancelled." }
        guard status == errAuthorizationSuccess else { return "macOS didn't allow the change (\(status))." }
        guard let prefs = SCPreferencesCreateWithAuthorization(nil, ("Bandalf" as NSString) as CFString, nil, auth),
              SCPreferencesLock(prefs, true) else { return "Network settings are busy; try again." }
        defer { SCPreferencesUnlock(prefs) }
        guard let service = activeService(prefs),
              let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) else {
            return "Couldn't find this Mac's active network connection."
        }
        var config = (SCNetworkProtocolGetConfiguration(proto) as? [String: Any]) ?? [:]
        if let servers { config[kSCPropNetDNSServerAddresses as String] = servers } else { config.removeValue(forKey: kSCPropNetDNSServerAddresses as String) }
        guard SCNetworkProtocolSetConfiguration(proto, config as CFDictionary),
              SCPreferencesCommitChanges(prefs), SCPreferencesApplyChanges(prefs) else {
            return "macOS refused the change (\(String(cString: SCErrorString(SCError()))))."
        }
        return nil
    }

    /// The enabled network service whose interface carries the default route.
    nonisolated static func activeService(_ prefs: SCPreferences) -> SCNetworkService? {
        guard let device = NetInfo.primaryInterface(), let set = SCNetworkSetCopyCurrent(prefs),
              let services = SCNetworkSetCopyServices(set) as? [SCNetworkService] else { return nil }
        return services.first { s in
            SCNetworkServiceGetEnabled(s) && SCNetworkServiceGetInterface(s).flatMap { SCNetworkInterfaceGetBSDName($0) as String? } == device
        }
    }

}

private nonisolated final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func claim() -> Bool { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
}
