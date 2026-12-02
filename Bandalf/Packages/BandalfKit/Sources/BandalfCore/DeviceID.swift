// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// A device's identity on the LAN: its MAC address, normalised to lowercase `aa:bb:cc:dd:ee:ff`.
public struct DeviceID: Hashable, Sendable, Codable, CustomStringConvertible, Comparable {
    public let mac: String

    /// Returns nil for anything that isn't six hex octets (separators `:` or `-`, any case).
    public init?(mac raw: String) {
        let parts = raw.trimmingCharacters(in: .whitespaces)
            .lowercased()
            .split(whereSeparator: { $0 == ":" || $0 == "-" })
        guard parts.count == 6, parts.allSatisfy({ $0.count <= 2 && UInt8($0, radix: 16) != nil }) else {
            return nil
        }
        mac = parts.map { $0.count == 1 ? "0\($0)" : String($0) }.joined(separator: ":")
    }

    /// Phones and laptops use "private" (randomised) addresses: the locally-administered bit is set.
    public var isPrivateAddress: Bool {
        guard let first = UInt8(mac.prefix(2), radix: 16) else { return false }
        return first & 0x02 != 0
    }

    /// First three octets, uppercase without separators (IEEE OUI lookup key). Meaningless for private addresses.
    public var oui: String {
        mac.split(separator: ":").prefix(3).joined().uppercased()
    }

    public var description: String { mac }
    public static func < (a: DeviceID, b: DeviceID) -> Bool { a.mac < b.mac }
}
