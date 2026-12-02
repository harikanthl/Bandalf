// SPDX-License-Identifier: GPL-3.0-or-later
//
// Protective DNS for the whole home, set at the router: every device that asks the router for addresses (all of
// them, by default) then goes through a resolver that refuses known malware, phishing and, with some, adult or
// tracking domains. Nothing to install on any device, and it covers TVs and smart plugs no app reaches.

import Foundation
import Network

/// The DNS servers a router uses or hands out. `automatic` means the internet provider's, as the router came.
public struct RouterDNS: Sendable, Codable, Hashable {
    public var servers: [String]
    public var automatic: Bool

    public init(servers: [String], automatic: Bool) {
        self.servers = servers
        self.automatic = automatic
    }

    /// Only plain IP addresses: a router setting is no place for a host name or anything stranger.
    public var problems: [String] {
        if !automatic && servers.isEmpty { return ["no DNS servers given"] }
        if servers.count > 4 { return ["at most four DNS servers"] }
        return servers.filter { IPv4Address($0) == nil && IPv6Address($0) == nil }.map { "\"\($0)\" isn't an IP address" }
    }
}

/// Free filtering resolvers with published policies. The first is Bandalf's default.
public struct ProtectiveDNS: Sendable, Hashable, Identifiable, Codable {
    public let id: String
    public let name: String
    public let blocks: String
    public let servers: [String]

    public static let all: [ProtectiveDNS] = [
        ProtectiveDNS(id: "quad9", name: "Quad9", blocks: "malware and phishing", servers: ["9.9.9.9", "149.112.112.112"]),
        ProtectiveDNS(id: "cloudflare-family", name: "Cloudflare for Families", blocks: "malware and adult content",
                      servers: ["1.1.1.3", "1.0.0.3"]),
        ProtectiveDNS(id: "adguard", name: "AdGuard DNS", blocks: "ads, trackers, malware and phishing",
                      servers: ["94.140.14.14", "94.140.15.15"]),
    ]

    public static func named(_ id: String) -> ProtectiveDNS? { all.first { $0.id == id } }

    /// Which of these a router's settings already point at.
    public static func matching(_ dns: RouterDNS) -> ProtectiveDNS? {
        guard !dns.automatic, let first = dns.servers.first else { return nil }
        return all.first { $0.servers.contains(first) }
    }

    public var dns: RouterDNS { RouterDNS(servers: servers, automatic: false) }
}

/// What the router says it is, for looking its firmware up in vulnerability databases.
public struct RouterDeviceInfo: Sendable, Codable, Hashable {
    public var vendor: String
    public var model: String
    /// The firmware or OS version as the router reports it.
    public var firmware: String
    /// NVD CPE names (without a version) the software is filed under, when known: "cpe:2.3:o:openwrt:openwrt". NVD
    /// sometimes uses several for one product (AVM: fritz\!os, fritz\!_os, per-model firmware). Empty = search.
    public var cpeBases: [String]
    /// The version as NVD writes it, when it differs from `firmware` ("7.15.3 (stable)" → "7.15.3").
    public var cpeVersion: String?

    public init(vendor: String, model: String, firmware: String, cpeBases: [String] = [], cpeVersion: String? = nil) {
        self.vendor = vendor; self.model = model; self.firmware = firmware; self.cpeBases = cpeBases; self.cpeVersion = cpeVersion
    }
}
