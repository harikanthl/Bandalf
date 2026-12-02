// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation

/// What a router adapter can do. The UI hides anything an adapter doesn't support (Home Assistant-style contract).
public struct RouterCapabilities: OptionSet, Sendable, Hashable {
    public let rawValue: Int
    public init(rawValue: Int) { self.rawValue = rawValue }

    public static let listClients     = RouterCapabilities(rawValue: 1 << 0)
    /// Cumulative bytes per device (the rare, valuable one).
    public static let perDeviceBytes  = RouterCapabilities(rawValue: 1 << 1)
    /// Total internet (WAN) bytes for the household.
    public static let wanBytes        = RouterCapabilities(rawValue: 1 << 2)
    public static let pauseDevice     = RouterCapabilities(rawValue: 1 << 3)
    public static let reboot          = RouterCapabilities(rawValue: 1 << 4)
    public static let wifiSettings    = RouterCapabilities(rawValue: 1 << 5)
    public static let guestNetwork    = RouterCapabilities(rawValue: 1 << 6)
    public static let portForwards    = RouterCapabilities(rawValue: 1 << 7)
    /// Reads which DNS servers the router uses (`readDNS`).
    public static let dnsRead         = RouterCapabilities(rawValue: 1 << 8)
    /// Changes them for the whole home (`writeDNS`).
    public static let dnsSettings     = RouterCapabilities(rawValue: 1 << 9)
}

public enum LinkMedium: Hashable, Sendable, Codable {
    case wifi(band: String?)
    case wired
    case unknown
}

/// One device as the router sees it right now.
public struct ClientSnapshot: Hashable, Sendable {
    public var id: DeviceID
    public var hostname: String?
    public var ipv4: String?
    public var ipv6: [String]
    public var medium: LinkMedium
    /// Present only when the router counts bytes for this device.
    public var reading: CounterReading?

    public init(id: DeviceID, hostname: String? = nil, ipv4: String? = nil, ipv6: [String] = [],
                medium: LinkMedium = .unknown, reading: CounterReading? = nil) {
        self.id = id
        self.hostname = hostname
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.medium = medium
        self.reading = reading
    }
}

public struct RouterSnapshot: Sendable {
    public var clients: [ClientSnapshot]
    /// The router's WAN-port counters (device-perspective: download = from the internet).
    /// Not trustworthy on every router — Jio AirFiber's misses most traffic (likely IPv6) — so don't use as the total.
    public var wan: CounterReading?
    /// The router's LAN-port counters (download = sent to LAN devices). On some routers this is the wired ports only.
    public var lan: CounterReading?
    public var takenAt: Date
}

public protocol RouterAdapter: Sendable {
    var displayName: String { get }
    var capabilities: RouterCapabilities { get }
    /// Everything the router knows right now. Logs in (or back in) as needed.
    func snapshot() async throws -> RouterSnapshot
    /// SHA-256 of the router's HTTPS certificate seen on the last connection (nil for plain HTTP).
    var certificateFingerprint: String? { get }
    /// End the admin session (some routers allow only one).
    func logout() async
    /// Block or allow a device's internet access (`.pauseDevice`).
    func setPaused(_ id: DeviceID, paused: Bool) async throws
    /// Restart the router (`.reboot`).
    func reboot() async throws
    /// The DNS servers the router uses or hands to devices (`.dnsRead`).
    func readDNS() async throws -> RouterDNS
    /// Set them (`.dnsSettings`). `automatic` goes back to the provider's.
    func writeDNS(_ dns: RouterDNS) async throws
    /// Maker, model and firmware version, as the router reports them.
    func deviceInfo() async throws -> RouterDeviceInfo
}

public enum RouterError: Error, Sendable, Equatable, CustomStringConvertible {
    case unreachable(String)
    case untrustedCertificate(fingerprint: String)
    case badCredentials(code: String, message: String)
    case sessionExpired(code: String)
    case rpc(code: String, message: String)
    case malformedResponse(String)
    case unsupported(String)
    /// The router allows one admin at a time and someone else has it: its own web page in a browser, or another
    /// copy of Bandalf. Not a wrong password; it clears when that session ends or times out.
    case sessionBusy(code: String)

    public var description: String {
        switch self {
        case .unreachable(let why): "Router unreachable: \(why)"
        case .untrustedCertificate(let fp): "Router certificate changed or not yet trusted (SHA-256 \(fp))"
        case .badCredentials(let code, let message): "The router rejected the login (\(code): \(message))."
        case .sessionExpired(let code): "The router session expired (\(code))."
        case .rpc(let code, let message): "Router error \(code): \(message)"
        case .malformedResponse(let why): "Unexpected router response: \(why)"
        case .unsupported(let why): why
        case .sessionBusy: "Someone else is signed in to the router (its web page, or another copy of Bandalf). It allows one admin at a time; Bandalf tries again every minute."
        }
    }
}
