// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation

/// What a device says about itself in its UPnP description (smart TVs, speakers, printers, routers, cameras).
public struct UPnPDescription: Sendable, Hashable {
    public var friendlyName: String?
    public var manufacturer: String?
    public var modelName: String?
    public var deviceType: String?
}

/// SSDP discovery: one multicast `M-SEARCH ssdp:all`, every answer collected for a few seconds, then each device's
/// description XML fetched once. Read-only, LAN-only.
public enum SSDPScan {
    /// IPv4 address → what that device describes itself as.
    public static func run(listen: TimeInterval = 3) async -> [String: UPnPDescription] {
        var locations: [String: URL] = [:]
        for a in await SSDP.search("ssdp:all", listen: listen) where locations[a.from] == nil { locations[a.from] = a.location }
        var out: [String: UPnPDescription] = [:]
        await withTaskGroup(of: (String, UPnPDescription?).self) { group in
            for (ip, url) in locations {
                group.addTask {
                    var request = URLRequest(url: url, timeoutInterval: 3)
                    request.setValue("Bandalf", forHTTPHeaderField: "User-Agent")
                    guard let (data, _) = try? await URLSession.shared.data(for: request) else { return (ip, nil) }
                    return (ip, describe(data))
                }
            }
            for await (ip, description) in group { if let description { out[ip] = description } }
        }
        return out
    }

    /// The root device's fields from a UPnP description document.
    static func describe(_ xml: Data) -> UPnPDescription? {
        guard let doc = XMLTree.parse(xml), let device = doc.first("device") else { return nil }
        func short(_ v: String?) -> String? { v.map { String($0.prefix(80)) } }
        let d = UPnPDescription(friendlyName: short(device.value("friendlyName")), manufacturer: short(device.value("manufacturer")),
                                modelName: short(device.value("modelName")), deviceType: short(device.value("deviceType")))
        return d.friendlyName == nil && d.modelName == nil && d.manufacturer == nil ? nil : d
    }
}
