// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// What kind of thing a device is, for its icon and for plain-language explanations.
public enum DeviceKind: String, Codable, Sendable, CaseIterable {
    case phone, tablet, laptop, desktop, tv, speaker, printer, camera, console, watch, router, smartHome, unknown

    public var label: String {
        switch self {
        case .phone: "Phone"
        case .tablet: "Tablet"
        case .laptop: "Laptop"
        case .desktop: "Computer"
        case .tv: "TV or streamer"
        case .speaker: "Speaker"
        case .printer: "Printer"
        case .camera: "Camera"
        case .console: "Game console"
        case .watch: "Watch"
        case .router: "Router or access point"
        case .smartHome: "Smart-home device"
        case .unknown: "Not identified yet"
        }
    }
}

/// What Bandalf learned about a device beyond the router's list: the maker (from the MAC's IEEE prefix), names and
/// models it announces itself (Bonjour, UPnP), and the kind that follows from all of it.
public struct DeviceProfile: Codable, Sendable, Hashable {
    /// Maker from the IEEE registry. nil for private (randomised) addresses, which carry no maker.
    public var vendor: String?
    /// Model the device announces ("iPhone15,2", "Chromecast", "HP LaserJet M110w").
    public var model: String?
    /// Name it announces on the network ("Living Room TV").
    public var announcedName: String?
    /// Bonjour service types seen, e.g. `_airplay._tcp`.
    public var services: [String]
    public var kind: DeviceKind
    public var updated: Date

    public init(vendor: String? = nil, model: String? = nil, announcedName: String? = nil, services: [String] = [],
                kind: DeviceKind = .unknown, updated: Date = .now) {
        self.vendor = vendor
        self.model = model
        self.announcedName = announcedName
        self.services = services
        self.kind = kind
        self.updated = updated
    }

    /// "Apple · iPhone" style subtitle; nil when nothing is known.
    public var summary: String? {
        let parts = [vendor.map(DeviceClassifier.shortVendor), model ?? (kind == .unknown ? nil : kind.label)].compactMap { $0 }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }
}

/// Rules, not magic: each clue points to a kind, strongest clues first. Pure and tested.
public enum DeviceClassifier {
    public static func classify(hostname: String?, vendor: String?, model: String?, announcedName: String?,
                                services: [String], isWired: Bool, isPrivateAddress: Bool) -> DeviceKind {
        let text = [hostname, model, announcedName].compactMap { $0?.lowercased() }.joined(separator: " ")
        let vendor = vendor?.lowercased() ?? ""
        let services = Set(services.map { $0.lowercased() })

        // 1. What the device says it is (model / name).
        let byName: [(DeviceKind, [String])] = [
            (.watch, ["watch"]),
            (.tablet, ["ipad", "tablet", "galaxy tab", "kindle", "fire hd"]),
            (.phone, ["iphone", "android", "galaxy", "pixel", "redmi", "oneplus", "vivo", "oppo", "realme", "phone", "poco", "moto "]),
            (.laptop, ["macbook", "laptop", "thinkpad", "notebook", "zenbook", "vivobook", "ideapad", "chromebook", "surface"]),
            (.desktop, ["imac", "mac mini", "macmini", "mac studio", "desktop", "-pc", " pc"]),
            (.tv, ["tv", "chromecast", "firestick", "fire stick", "fire tv", "roku", "appletv", "apple tv", "bravia", "settop", "set-top", "stb", "shield"]),
            (.console, ["playstation", "ps4", "ps5", "xbox", "nintendo", "switch"]),
            (.speaker, ["homepod", "audioaccessory", "echo", "sonos", "nest audio", "nest mini", "google home", "speaker", "soundbar"]),
            (.printer, ["printer", "laserjet", "deskjet", "officejet", "epson", "brother", "canon mx", "pixma"]),
            (.camera, ["camera", "cam", "doorbell", "ring ", "arlo", "wyze", "tapo c", "imou", "ezviz"]),
            (.router, ["router", "access point", "mesh", "deco", "eero", "repeater", "extender", "airport"]),
            (.smartHome, ["bulb", "plug", "switch-", "tuya", "smartlife", "esp_", "esp-", "shelly", "hue", "sensor", "thermostat", "vacuum", "roomba", "mi home"]),
        ]
        for (kind, words) in byName where words.contains(where: { text.contains($0) }) { return kind }

        // 2. Services it offers.
        if services.contains("_ipp._tcp") || services.contains("_printer._tcp") || services.contains("_pdl-datastream._tcp") { return .printer }
        if services.contains("_googlecast._tcp") || services.contains("_androidtvremote2._tcp") || services.contains("_amzn-wplay._tcp") { return .tv }
        if services.contains("_hap._tcp") || services.contains("_matter._tcp") || services.contains("_hue._tcp") { return .smartHome }
        if services.contains("_sonos._tcp") || services.contains("_spotify-connect._tcp") { return .speaker }
        if services.contains("_rfb._tcp") || services.contains("_smb._tcp") || services.contains("_ssh._tcp") { return isWired ? .desktop : .laptop }
        if services.contains("_airplay._tcp") { return .tv }

        // 3. The maker.
        let makers: [(DeviceKind, [String])] = [
            (.smartHome, ["espressif", "tuya", "shelly", "signify", "philips lighting", "lifx", "wiz ", "sonoff", "itead"]),
            (.camera, ["hikvision", "dahua", "wyze", "arlo", "reolink", "ezviz", "imou"]),
            (.printer, ["hewlett packard", "hp inc", "seiko epson", "brother industries", "canon"]),
            (.console, ["sony interactive", "nintendo"]),
            (.speaker, ["sonos", "bose"]),
            (.tv, ["roku", "tcl", "hisense", "vizio", "skyworth"]),
            (.router, ["tp-link", "netgear", "ubiquiti", "mikrotik", "arcadyan", "sagemcom", "huawei technologies", "zte", "nokia"]),
        ]
        for (kind, words) in makers where words.contains(where: { vendor.contains($0) }) { return kind }

        // 4. What's left: phones and laptops are the usual private-address devices.
        if isPrivateAddress { return .phone }
        return .unknown
    }

    /// "Apple, Inc." → "Apple"; "Samsung Electronics Co.,Ltd" → "Samsung". For display only.
    public static func shortVendor(_ vendor: String) -> String {
        var name = vendor
        for suffix in [",", " Inc", " Co.", " Corporation", " Corp", " Electronics", " Technologies", " Technology",
                       " Limited", " Ltd", " LLC", " GmbH", " International", " Industries", " Communication"] {
            if let r = name.range(of: suffix, options: .caseInsensitive), r.lowerBound > name.startIndex {
                name = String(name[..<r.lowerBound])
            }
        }
        return name.trimmingCharacters(in: .whitespacesAndNewlines.union(.punctuationCharacters))
    }
}
