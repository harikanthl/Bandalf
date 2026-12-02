// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import CryptoKit
import Foundation
import Security
import Synchronization

/// Every router family Bandalf can talk to.
public enum RouterKind: String, Codable, CaseIterable, Sendable, Identifiable {
    case jioAirFiber, openWrt, unifi, mikrotik, fritzbox, asus, netgear, upnp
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
        case .netgear: "NETGEAR (Nighthawk, Orbi)"
        case .upnp: "Any other router (UPnP)"
        case .recipe: "Learned router (recipe)"
        }
    }

    public var defaultUsername: String {
        switch self {
        case .openWrt, .jioAirFiber, .asus, .mikrotik, .netgear: self == .openWrt ? "root" : "admin"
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
        case .netgear: "The router's admin login (user \"admin\" and the password you set in the NETGEAR app or at routerlogin.net). Devices, and the household total if the Traffic Meter is on (Advanced › Traffic Meter)."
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
    func readDNS() async throws -> RouterDNS { throw RouterError.unsupported("Bandalf can't read \(displayName)'s DNS settings yet.") }
    func writeDNS(_ dns: RouterDNS) async throws { throw RouterError.unsupported("Bandalf can't change \(displayName)'s DNS settings.") }
    func deviceInfo() async throws -> RouterDeviceInfo { throw RouterError.unsupported("\(displayName) doesn't report its firmware version to Bandalf.") }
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
    /// An API key, for routers whose supported API for changes takes one (UniFi's Integration API). nil = none saved.
    public var apiKey: @Sendable () async -> String?

    public init(kind: RouterKind, host: String, username: String, pinnedFingerprint: String?,
                password: @escaping @Sendable () async throws -> String,
                lanClients: @escaping @Sendable () async -> [ClientSnapshot] = { [] }, recipe: RouterRecipe? = nil,
                apiKey: @escaping @Sendable () async -> String? = { nil }) {
        self.kind = kind; self.host = host; self.username = username; self.pinnedFingerprint = pinnedFingerprint
        self.password = password; self.lanClients = lanClients; self.recipe = recipe; self.apiKey = apiKey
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
        case .netgear: NetgearAdapter(c)
        case .upnp: UPnPRouterAdapter(c)
        case .recipe: c.recipe.map { RecipeAdapter($0, c) } ?? UPnPRouterAdapter(c)
        }
    }
}

// MARK: - HTTP for adapters

/// One URLSession per adapter: no shared cookies or cache, certificate pinning for self-signed HTTPS (trust on first
/// use, then exactly that certificate), HTTP Basic/Digest answered with the router login only for the router itself,
/// and redirects followed only within the router.
public final class RouterHTTP: NSObject, URLSessionTaskDelegate, Sendable {
    public let pinnedFingerprint: String?
    /// The router's host. When set, redirects elsewhere are refused and credentials are offered only to it.
    public let host: String?
    private let observed = Mutex<String?>(nil)
    private let credential = Mutex<URLCredential?>(nil)
    /// The router's cookies, kept here rather than in a URLSession cookie store, and sent only to the router.
    private let jar = Mutex<[String: HTTPCookie]>([:])
    public nonisolated(unsafe) private(set) var session: URLSession!

    public init(pinnedFingerprint: String?, timeout: TimeInterval = 10, host: String? = nil) {
        self.pinnedFingerprint = pinnedFingerprint?.lowercased()
        self.host = host.map { Self.bareHost($0) }
        super.init()
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        // A session retains its delegate until invalidated: give it a weak proxy so this object can go away, and
        // invalidate the session when it does.
        session = URLSession(configuration: config, delegate: WeakDelegate(self), delegateQueue: nil)
    }

    deinit { session.finishTasksAndInvalidate() }

    private final class WeakDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        weak var owner: RouterHTTP?
        init(_ owner: RouterHTTP) { self.owner = owner }
        func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge)
            async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
            guard let owner else { return (.cancelAuthenticationChallenge, nil) }
            return await owner.urlSession(session, task: task, didReceive: challenge)
        }
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? {
            guard let owner else { return nil }
            return await owner.urlSession(session, task: task, willPerformHTTPRedirection: response, newRequest: request)
        }
    }

    public var lastSeenFingerprint: String? { observed.withLock { $0 } }
    public func setCredential(user: String, password: String) {
        credential.withLock { $0 = URLCredential(user: user, password: password, persistence: .forSession) }
    }
    public func cookie(_ name: String) -> String? { jar.withLock { $0[name]?.value } }
    public func clearCookies() { jar.withLock { $0.removeAll() } }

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
            guard challenge.previousFailureCount == 0, let c = credential.withLock({ $0 }),
                  host == nil || challenge.protectionSpace.host.lowercased() == host else { return (.rejectProtectionSpace, nil) }
            return (.useCredential, c)
        }
        return (.performDefaultHandling, nil)
    }

    /// Redirects stay on the router: anything else is not followed (the 3xx is returned as is).
    public func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                           newRequest request: URLRequest) async -> URLRequest? {
        guard let host else { return request }
        return request.url?.host()?.lowercased() == host ? request : nil
    }

    /// "192.168.1.1:8080" → ("192.168.1.1", 8080); no port → nil.
    public static func hostAndPort(_ raw: String) -> (host: String, port: Int?) {
        let withScheme = raw.contains("://") ? raw : "http://\(raw)"
        let c = URLComponents(string: withScheme)
        return ((c?.host ?? raw).lowercased(), c?.port)
    }

    /// "192.168.1.1", "http://192.168.1.1:8080" or "router.lan:443" → the host name alone.
    public static func bareHost(_ raw: String) -> String {
        let withScheme = raw.contains("://") ? raw : "http://\(raw)"
        return (URLComponents(string: withScheme)?.host ?? raw).lowercased()
    }

    /// One request with the router's cookies attached, and any cookies it sets kept; the status is returned as is.
    /// Cookies go only to the router (`host`) and only over the scheme they allow (`Secure` ones need HTTPS).
    public func exchange(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        var r = request
        if let url = r.url, host == nil || url.host()?.lowercased() == host {
            let https = url.scheme?.lowercased() == "https"
            let header = jar.withLock { jar in
                jar.values.filter { !$0.isSecure || https }.map { "\($0.name)=\($0.value)" }.sorted().joined(separator: "; ")
            }
            if !header.isEmpty { r.setValue(header, forHTTPHeaderField: "Cookie") }
        }
        let (data, response) = try await session.data(for: r)
        guard let http = response as? HTTPURLResponse else { throw RouterError.malformedResponse("not HTTP") }
        if let url = http.url ?? r.url, host == nil || url.host()?.lowercased() == host {
            let fields = http.allHeaderFields.reduce(into: [String: String]()) { $0["\($1.key)"] = "\($1.value)" }
            let set = HTTPCookie.cookies(withResponseHeaderFields: fields, for: url)
            if !set.isEmpty {
                jar.withLock { jar in
                    for c in set {
                        // An expiry in the past is how a server deletes a cookie.
                        if let expires = c.expiresDate, expires < Date() { jar.removeValue(forKey: c.name) } else { jar[c.name] = c }
                    }
                }
            }
        }
        return (data, http)
    }

    /// A request, its body and status; network failures become `RouterError.unreachable`, 401/403 `badCredentials`.
    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            let (data, http) = try await exchange(request)
            if http.statusCode == 401 || http.statusCode == 403 { throw RouterError.badCredentials(code: "\(http.statusCode)", message: "login refused") }
            return (data, http)
        } catch let e as RouterError {
            throw e
        } catch let e as URLError where e.code == .serverCertificateUntrusted
                    || (e.code == .cancelled && pinnedFingerprint != nil && lastSeenFingerprint != pinnedFingerprint) {
            throw RouterError.untrustedCertificate(fingerprint: lastSeenFingerprint ?? "unknown")
        } catch let e as URLError where e.code == .cancelled {
            throw CancellationError()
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
public func realName(_ raw: String?) -> String? {
    guard let h = raw?.trimmingCharacters(in: .whitespaces), !h.isEmpty else { return nil }
    return ["not available", "unknown", "n/a", "*", "-", "none", "localhost"].contains(h.lowercased()) ? nil : h
}
