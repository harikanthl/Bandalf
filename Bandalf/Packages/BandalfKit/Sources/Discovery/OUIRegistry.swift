// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation

/// Who made a device, from the first three bytes of its MAC address (the IEEE "MA-L" registry).
///
/// The registry is IEEE's public CSV (about 4 MB). Bandalf downloads it on first use and refreshes it monthly rather
/// than shipping a copy, so it stays current and the app stays small. IEEE's server refuses some networks, so
/// Wireshark's published `manuf` file (the same registry, tab-separated) is the fallback.
public actor OUIRegistry {
    public static let sourceURL = URL(string: "https://standards-oui.ieee.org/oui/oui.csv")!
    public static let fallbackURL = URL(string: "https://www.wireshark.org/download/automated/data/manuf")!
    static let maxAge: TimeInterval = 30 * 86_400

    private let cacheURL: URL
    private var table: [String: String]?

    public init(cacheDirectory: URL) {
        cacheURL = cacheDirectory.appending(path: "oui.txt")
    }

    /// The maker for a device, or nil (private address, unknown prefix, or registry not available yet).
    public func vendor(for id: DeviceID) async -> String? {
        guard !id.isPrivateAddress else { return nil }
        if table == nil { await load() }
        return table?[id.oui]
    }

    private func load() async {
        let fm = FileManager.default
        let age = (try? fm.attributesOfItem(atPath: cacheURL.path)[.modificationDate] as? Date).map { Date().timeIntervalSince($0) }
        if age == nil || age! > Self.maxAge {
            for url in [Self.sourceURL, Self.fallbackURL] {
                var request = URLRequest(url: url, timeoutInterval: 30)
                request.setValue("Bandalf (open-source home network app)", forHTTPHeaderField: "User-Agent")
                guard let (data, response) = try? await URLSession.shared.data(for: request),
                      (response as? HTTPURLResponse)?.statusCode == 200, data.count > 100_000 else { continue }
                try? fm.createDirectory(at: cacheURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                try? data.write(to: cacheURL, options: .atomic)
                break
            }
        }
        guard let data = try? Data(contentsOf: cacheURL) else { return }
        let text = String(decoding: data, as: UTF8.self)
        table = text.hasPrefix("Registry,") ? Self.parse(text) : Self.parseManuf(text)
    }

    /// `Registry,Assignment,Organization Name,Organization Address` rows → assignment (e.g. "FCB0DE") → name.
    static func parse(_ csv: String) -> [String: String] {
        var out: [String: String] = [:]
        out.reserveCapacity(40_000)
        for line in csv.split(whereSeparator: \.isNewline) {
            let fields = Self.fields(line)
            guard fields.count >= 3, fields[0].hasPrefix("MA-L"), fields[1].count == 6 else { continue }
            out[fields[1].uppercased()] = fields[2].trimmingCharacters(in: .whitespaces)
        }
        return out
    }

    /// Wireshark `manuf`: `AA:BB:CC<TAB>Short<TAB>Long name`. Only whole 3-byte prefixes (no `/28`, `/36` blocks).
    static func parseManuf(_ text: String) -> [String: String] {
        var out: [String: String] = [:]
        out.reserveCapacity(40_000)
        for line in text.split(whereSeparator: \.isNewline) where !line.hasPrefix("#") {
            // Columns are padded with spaces before each tab.
            let f = line.split(separator: "\t", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
            guard f.count >= 2, f[0].count == 8 else { continue }
            let key = f[0].replacingOccurrences(of: ":", with: "").uppercased()
            let name = (f.count >= 3 && !f[2].isEmpty ? f[2] : f[1]).trimmingCharacters(in: .whitespaces)
            out[key] = name
        }
        return out
    }

    /// One CSV line's fields, honouring double quotes (organisation names contain commas).
    static func fields(_ line: Substring) -> [String] {
        let chars = Array(line)
        var fields: [String] = []
        var current = ""
        var quoted = false
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if quoted {
                if c == "\"" {
                    if i + 1 < chars.count, chars[i + 1] == "\"" { current.append("\""); i += 1 } else { quoted = false }
                } else {
                    current.append(c)
                }
            } else if c == "\"" {
                quoted = true
            } else if c == "," {
                fields.append(current)
                current = ""
            } else {
                current.append(c)
            }
            i += 1
        }
        fields.append(current)
        return fields
    }
}
