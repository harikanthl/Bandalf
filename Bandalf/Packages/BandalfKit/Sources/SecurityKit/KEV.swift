// SPDX-License-Identifier: GPL-3.0-or-later
//
// CISA Known Exploited Vulnerabilities catalog — CVEs attackers are actively using. US Government work.
// Feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

import Foundation

public struct KEVEntry: Codable, Sendable, Hashable {
    public let cveID: String
    public let vendorProject: String?
    public let product: String?
    public let vulnerabilityName: String?
    public let dateAdded: String?
    public let requiredAction: String?
    public let knownRansomwareCampaignUse: String?
}

public struct KEVCatalog: Sendable {
    public static let feedURL = URL(string: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")!

    public let entries: [String: KEVEntry]
    public let fetchedAt: Date

    struct Feed: Decodable { let vulnerabilities: [KEVEntry] }

    public init(data: Data, fetchedAt: Date = .now) throws {
        let feed = try JSONDecoder().decode(Feed.self, from: data)
        entries = Dictionary(feed.vulnerabilities.map { ($0.cveID.uppercased(), $0) }, uniquingKeysWith: { a, _ in a })
        self.fetchedAt = fetchedAt
    }

    /// Mark findings whose CVEs are being exploited in the wild, and add CISA's required action as the fix if none.
    public func annotate(_ findings: [Finding]) -> [Finding] {
        findings.map { f in
            var f = f
            if let hit = f.cves.lazy.compactMap({ entries[$0] }).first {
                f.exploitedInTheWild = true
                if f.fix == nil || f.fix!.isEmpty { f.fix = hit.requiredAction }
                if hit.knownRansomwareCampaignUse?.lowercased() == "known" {
                    f.evidence.append("Used in ransomware campaigns (CISA)")
                }
            }
            return f
        }
    }

    /// Cached download, refreshed at most once a day.
    public static func load(cacheDirectory: URL, maxAge: TimeInterval = 86_400) async -> KEVCatalog? {
        let cache = cacheDirectory.appending(path: "cisa-kev.json")
        let attrs = try? FileManager.default.attributesOfItem(atPath: cache.path)
        let age = (attrs?[.modificationDate] as? Date).map { Date.now.timeIntervalSince($0) } ?? .infinity
        if age < maxAge, let data = try? Data(contentsOf: cache), let cat = try? KEVCatalog(data: data) { return cat }
        if let (data, response) = try? await URLSession.shared.data(from: feedURL),
           (response as? HTTPURLResponse)?.statusCode == 200,
           let cat = try? KEVCatalog(data: data) {
            try? FileManager.default.createDirectory(at: cacheDirectory, withIntermediateDirectories: true)
            try? data.write(to: cache, options: .atomic)
            return cat
        }
        // Offline: fall back to a stale cache rather than nothing.
        if let data = try? Data(contentsOf: cache) { return try? KEVCatalog(data: data) }
        return nil
    }
}
