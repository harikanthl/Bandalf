// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation

/// One pass over the LAN: Bonjour and SSDP run together, then each known device gets a profile from its maker, what
/// it announced and the classifier. Devices come from the router (MAC + IPv4); clues are matched to them by IPv4.
public enum LANScan {
    public struct Device: Sendable {
        public let id: DeviceID
        public let hostname: String?
        public let ipv4: String?
        public let isWired: Bool
        public init(id: DeviceID, hostname: String?, ipv4: String?, isWired: Bool) {
            self.id = id; self.hostname = hostname; self.ipv4 = ipv4; self.isWired = isWired
        }
    }

    public static func profiles(for devices: [Device], registry: OUIRegistry) async -> [DeviceID: DeviceProfile] {
        async let bonjour = BonjourScan.run()
        async let upnp = SSDPScan.run()
        let (b, u) = await (bonjour, upnp)
        var out: [DeviceID: DeviceProfile] = [:]
        for d in devices {
            let vendor = await registry.vendor(for: d.id)
            out[d.id] = profile(for: d, vendor: vendor, bonjour: d.ipv4.flatMap { b[$0] }, upnp: d.ipv4.flatMap { u[$0] })
        }
        return out
    }

    /// Pure: the merge rules, tested without a network.
    public static func profile(for d: Device, vendor: String?, bonjour: BonjourClues?, upnp: UPnPDescription?,
                               now: Date = .now) -> DeviceProfile {
        let model = upnp?.modelName ?? bonjour?.model
        let announced = upnp?.friendlyName ?? bonjour?.names.first
        // A device's own UPnP "manufacturer" beats nothing, but the IEEE registry is the authority when present.
        let maker = vendor ?? upnp?.manufacturer
        let kind = DeviceClassifier.classify(hostname: d.hostname, vendor: maker, model: model, announcedName: announced,
                                             services: bonjour?.services ?? [], isWired: d.isWired,
                                             isPrivateAddress: d.id.isPrivateAddress)
        return DeviceProfile(vendor: maker, model: model, announcedName: announced,
                             services: (bonjour?.services ?? []).sorted(), kind: kind, updated: now)
    }
}
