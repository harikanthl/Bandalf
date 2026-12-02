// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

// Wire shapes for Jio AirFiber IDU (JIDU6801, firmware R3.2.x), learned from the router's own web UI.
// Field names are exact; types are decoded leniently because the firmware mixes numbers and strings.

struct JioLoginParams: Encodable {
    let username: String
    let password: String
}

struct JioLoginResult: Decodable {
    let token: String?
}

struct JioPreLogin: Decodable {
    let factoryDefault: Bool?
    let deviceMode: String?
    let productType: String?
    let isRetail: Bool?
}

/// `getWirelessClients` — one entry per Wi-Fi station. Counters are from the **access point's** perspective:
/// `bytesRx` = what the router received from the device (device upload), `bytesTx` = sent to it (device download).
struct JioWirelessClient: Decodable {
    let macAddress: String
    let radio: String?
    let ssid: String?
    let apName: String?
    let bytesRx: LenientUInt64?
    let bytesTx: LenientUInt64?
    let timeConnected: String?
}

/// `getLanClients` — DHCP leases (wired and wireless).
struct JioLanClient: Decodable {
    let macAddress: String
    let hostName: String?
    let ipv4Address: String?
    let ipv6Address: String?
}

/// `getDeviceStatistics` — per interface ("LAN", "WAN"). `rxBs`/`txBs` are bytes from the router's perspective.
struct JioPortStatistics: Decodable {
    let port: String?
    let rxBs: LenientUInt64?
    let txBs: LenientUInt64?
    let uptime: String?
}

enum JioParse {
    /// "0 days, 0 hours, 19 minutes, 58 seconds " → 1198
    static func seconds(fromDuration text: String?) -> Int? {
        guard let text, !text.isEmpty else { return nil }
        var total = 0
        var matched = false
        let units: [(String, Int)] = [("day", 86_400), ("hour", 3_600), ("minute", 60), ("second", 1)]
        for part in text.split(separator: ",") {
            let words = part.split(separator: " ")
            guard words.count >= 2, let n = Int(words[0]) else { continue }
            let unit = words[1].lowercased()
            if let (_, mult) = units.first(where: { unit.hasPrefix($0.0) }) {
                total += n * mult
                matched = true
            }
        }
        return matched ? total : nil
    }

    /// "192.168.31.29, 2409:…" style lists, or a single address.
    static func addresses(_ text: String?) -> [String] {
        guard let text else { return [] }
        return text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
}
