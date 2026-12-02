// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import CryptoKit
import Foundation
import Security
import Synchronization

/// Every router family Bandalf can talk to.
public enum RouterKind: String, Codable, CaseIterable, Sendable, Identifiable {
    case jioAirFiber, openWrt, unifi, mikrotik, fritzbox, asus, upnp
    /// A router learned by an AI agent: read with a saved recipe.
    case recipe

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .jioAirFiber: "Jio AirFiber"
        case .openWrt: "OpenWrt (incl. GL.iNet, Turris)"
        case .unifi: "Ubiquiti UniFi (UniFi OS)"
        case .mikrotik: "MikroTik (RouterOS 7)"
        case .fritzbox: "AVM FRITZ!Box"
        case .asus: "ASUS (Asuswrt / Merlin)"
        case .upnp: "Any other router (UPnP)"
        case .recipe: "Learned router (recipe)"
        }
    }

    public var defaultUsername: String {
        switch self {
        case .openWrt, .jioAirFiber, .asus, .mikrotik: self == .openWrt ? "root" : "admin"
        case .unifi, .fritzbox, .upnp, .recipe: ""
        }
    }

    public var needsPassword: Bool { self != .upnp }
    /// Kinds offered in the setup picker (recipes are picked by name).
    public static var pickable: [RouterKind] { allCases.filter { $0 != .recipe } }

    /// Counts bytes per device (vs only the household total).
    public var perDevice: Bool { [.jioAirFiber, .openWrt, .unifi, .mikrotik].contains(self) }

    /// What to know before connecting, in one or two sentences.
    public var setupHint: String {
        switch self {
        case .jioAirFiber: "The router's admin login (often on a sticker under it), not the Wi-Fi password."
        case .openWrt: "Your LuCI login. For per-device data install luci-app-nlbwmon (System › Software)."
        case .unifi: "A local admin of the UniFi console (Settings › Admins › add a local-access-only admin)."
        case .mikrotik: "A RouterOS user with read (and reboot) rights; REST needs www-ssl enabled. Per-device data comes from Kid Control's device list."
        case .fritzbox: "Your FRITZ!Box password, and a user name if you set one (Home Network › Network › allow access for apps)."
        case .asus: "The router's admin login. Shows devices and the household total."
        case .upnp: "No login: Bandalf reads the household total over UPnP and finds devices on the network itself."
        case .recipe: "A router Bandalf learned with AI. Uses the router's admin login."
        }
    }
}

/// The synthetic "device" that carries a router's household total when it has no per-device counters.
public extension DeviceID {
    static let wholeHome = DeviceID(mac: "02:00:00:00:00:00")!
}

public extension ClientSnapshot {
    static func wholeHome(_ reading: CounterReading?) -> ClientSnapshot {
        ClientSnapshot(id: .wholeHome, hostname: "Whole home (router total)", medium: .wired, reading: reading)
    }
}

/// Optional abilities, with honest defaults for adapters that don't have them.
public extension RouterAdapter {
    var certificateFingerprint: String? { nil }
    func logout() async {}
    func setPaused(_ id: DeviceID, paused: Bool) async throws { throw RouterError.unsupported("\(displayName) can't pause devices from Bandalf yet.") }
    func reboot() async throws { throw RouterError.unsupported("\(displayName) can't be restarted from Bandalf yet.") }
}

/// Everything needed to build an adapter.
public struct RouterConnection: Sendable {
    public var kind: RouterKind
    public var host: String
    public var username: String
    public var pinnedFingerprint: String?
    public var password: @Sendable () async throws -> String
    /// Devices found on the LAN by other means (ARP, Bonjour), for routers that don't list clients.
    public var lanClients: @Sendable () async -> [ClientSnapshot]
    /// For `.recipe`.
    public var recipe: RouterRecipe?

    public init(kind: RouterKind, host: String, username: String, pinnedFingerprint: String?,
                password: @escaping @Sendable () async throws -> String,
                lanClients: @escaping @Sendable () async -> [ClientSnapshot] = { [] }, recipe: RouterRecipe? = nil) {
        self.kind = kind; self.host = host; self.username = username; self.pinnedFingerprint = pinnedFingerprint
        self.password = password; self.lanClients = lanClients; self.recipe = recipe
    }
}

public enum RouterFactory {
    public static func make(_ c: RouterConnection) -> any RouterAdapter {
        switch c.kind {
        case .jioAirFiber: JioAirFiberAdapter(host: c.host, username: c.username, pinnedFingerprint: c.pinnedFingerprint, password: c.password)
        case .openWrt: OpenWrtAdapter(c)
        case .unifi: UniFiAdapter(c)
        case .mikrotik: MikroTikAdapter(c)
        case .fritzbox: FritzBoxAdapter(c)
        case .asus: AsusAdapter(c)
        case .upnp: UPnPRouterAdapter(c)
        case .recipe: c.recipe.map { RecipeAdapter($0, c) } ?? UPnPRouterAdapter(c)
        }
    }
}

// MARK: - HTTP for adapters

/// One URLSession per adapter: no shared cookies or cache, certificate pinning for self-signed HTTPS (trust on first
/// use, then exactly that certificate), and HTTP Basic/Digest answered from the router login when asked.
public final class RouterHTTP: NSObject, URLSessionTaskDelegate, Sendable {
    public let pinnedFingerprint: String?
    private let observed = Mutex<String?>(nil)
    private let credential = Mutex<URLCredential?>(nil)
    private let cookies = HTTPCookieStorage()
    public nonisolated(unsafe) private(set) var session: URLSession!

    public init(pinnedFingerprint: String?, timeout: TimeInterval = 10) {
        self.pinnedFingerprint = pinnedFingerprint?.lowercased()
        super.init()
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.urlCache = nil
        config.httpCookieStorage = cookies
        session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }

    public var lastSeenFingerprint: String? { observed.withLock { $0 } }
    public func setCredential(user: String, password: String) {
        credential.withLock { $0 = URLCredential(user: user, password: password, persistence: .forSession) }
    }
    public func cookie(_ name: String) -> String? { cookies.cookies?.first { $0.name == name }?.value }
    public func clearCookies() { cookies.cookies?.forEach(cookies.deleteCookie) }

    public func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge)
        async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        let method = challenge.protectionSpace.authenticationMethod
        if method == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust,
           let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first {
            let fp = PinnedTrustDelegate.fingerprint(of: leaf)
            observed.withLock { $0 = fp }
            if let pinnedFingerprint, pinnedFingerprint != fp { return (.cancelAuthenticationChallenge, nil) }
            return (.useCredential, URLCredential(trust: trust))
        }
        if method == NSURLAuthenticationMethodHTTPDigest || method == NSURLAuthenticationMethodHTTPBasic {
            guard challenge.previousFailureCount == 0, let c = credential.withLock({ $0 }) else { return (.rejectProtectionSpace, nil) }
            return (.useCredential, c)
        }
        return (.performDefaultHandling, nil)
    }

    /// A request, its body and status; network failures become `RouterError.unreachable`.
    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else { throw RouterError.malformedResponse("not HTTP") }
            if http.statusCode == 401 || http.statusCode == 403 { throw RouterError.badCredentials(code: "\(http.statusCode)", message: "login refused") }
            return (data, http)
        } catch let e as RouterError {
            throw e
        } catch let e as URLError where e.code == .cancelled || e.code == .serverCertificateUntrusted {
            throw RouterError.untrustedCertificate(fingerprint: lastSeenFingerprint ?? "unknown")
        } catch {
            throw RouterError.unreachable(error.localizedDescription)
        }
    }

    public func json(_ request: URLRequest) async throws -> Any {
        let (data, _) = try await send(request)
        do { return try JSONSerialization.jsonObject(with: data) } catch { throw RouterError.malformedResponse("expected JSON") }
    }
}

/// Small helpers for loosely typed router JSON.
enum J {
    static func string(_ v: Any?) -> String? {
        if let s = v as? String { let t = s.trimmingCharacters(in: .whitespaces); return t.isEmpty ? nil : t }
        if let n = v as? NSNumber { return n.stringValue }
        return nil
    }
    static func uint(_ v: Any?) -> UInt64? {
        if let n = v as? NSNumber { return n.uint64Value }
        if let s = v as? String {
            let t = s.trimmingCharacters(in: .whitespaces)
            if t.lowercased().hasPrefix("0x") { return UInt64(t.dropFirst(2), radix: 16) }
            return UInt64(t)
        }
        return nil
    }
    static func bool(_ v: Any?) -> Bool? {
        if let b = v as? Bool { return b }
        if let n = v as? NSNumber { return n.intValue != 0 }
        if let s = v as? String { return ["1", "true", "yes"].contains(s.lowercased()) }
        return nil
    }
}

/// Router hostnames that are placeholders, not names.
func realName(_ raw: String?) -> String? {
    guard let h = raw?.trimmingCharacters(in: .whitespaces), !h.isEmpty else { return nil }
    return ["not available", "unknown", "n/a", "*", "-", "none", "localhost"].contains(h.lowercased()) ? nil : h
}
