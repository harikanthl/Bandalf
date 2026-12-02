// SPDX-License-Identifier: GPL-3.0-or-later
//
// Known vulnerabilities in the router's firmware: its model and version, as a CPE name, looked up in NIST's
// National Vulnerability Database (CVE API 2.0). `virtualMatchString` with a version matches CVEs whose affected
// ranges include it. Only the CPE (maker, product, version) leaves the Mac. Results are cached for a day; without an
// API key NVD allows 5 requests in 30 seconds, and a scan makes one to three.
//
// KEV and EPSS are applied afterwards like any other CVE finding.

import Foundation

public struct FirmwareIdentity: Sendable, Hashable, Codable {
    public var vendor: String
    public var model: String
    public var firmware: String
    public var cpeBases: [String]
    public var cpeVersion: String?

    public init(vendor: String, model: String, firmware: String, cpeBases: [String], cpeVersion: String?) {
        self.vendor = vendor; self.model = model; self.firmware = firmware; self.cpeBases = cpeBases; self.cpeVersion = cpeVersion
    }

    /// The version as a CPE component: NVD escapes punctuation other than . - _ with a backslash.
    public var escapedVersion: String {
        Self.escape((cpeVersion ?? firmware).trimmingCharacters(in: .whitespaces).replacingOccurrences(of: " ", with: "_"))
    }

    static func escape(_ s: String) -> String {
        var out = ""
        for ch in s {
            if ch.isLetter || ch.isNumber || ch == "." || ch == "-" || ch == "_" { out.append(ch) } else { out += "\\\(ch)" }
        }
        return out
    }
}

public struct CVERecord: Sendable, Hashable, Codable {
    public let id: String
    public let summary: String
    /// CVSS base score (v4.0, else v3.1, v3.0, v2), 0–10.
    public let score: Double?
    public let published: String?

    public var severity: Severity {
        guard let score else { return .medium }
        switch score {
        case 9...: return .critical
        case 7..<9: return .high
        case 4..<7: return .medium
        case 0.1..<4: return .low
        default: return .info
        }
    }
}

public enum FirmwareCVEs {
    public static let cveAPI = URL(string: "https://services.nvd.nist.gov/rest/json/cves/2.0")!
    public static let cpeAPI = URL(string: "https://services.nvd.nist.gov/rest/json/cpes/2.0")!

    public enum LookupError: Error, CustomStringConvertible {
        case notListed(String)
        case nvd(Int)
        public var description: String {
            switch self {
            case .notListed(let what): "\(what) isn't listed in the National Vulnerability Database, so its firmware can't be checked for known vulnerabilities."
            case .nvd(let status): "The National Vulnerability Database didn't answer (HTTP \(status)); try again later."
            }
        }
    }

    // MARK: Parsing (pure)

    static func parseCVEs(_ data: Data) throws -> (records: [CVERecord], total: Int) {
        guard let o = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { return ([], 0) }
        let total = (o["totalResults"] as? NSNumber)?.intValue ?? 0
        let records: [CVERecord] = ((o["vulnerabilities"] as? [[String: Any]]) ?? []).compactMap { v in
            guard let cve = v["cve"] as? [String: Any], let id = cve["id"] as? String else { return nil }
            if (cve["vulnStatus"] as? String)?.lowercased() == "rejected" { return nil }
            let summary = ((cve["descriptions"] as? [[String: Any]]) ?? []).first { $0["lang"] as? String == "en" }?["value"] as? String ?? ""
            let metrics = cve["metrics"] as? [String: Any] ?? [:]
            var score: Double?
            for key in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
                if let m = (metrics[key] as? [[String: Any]])?.first, let data = m["cvssData"] as? [String: Any],
                   let s = (data["baseScore"] as? NSNumber)?.doubleValue {
                    score = s
                    break
                }
            }
            return CVERecord(id: id, summary: summary, score: score, published: (cve["published"] as? String).map { String($0.prefix(10)) })
        }
        return (records, total)
    }

    /// From a CPE dictionary search: firmware/OS products (`:o:`) whose product name contains the model's letters
    /// and digits, not deprecated. Returned without version.
    static func parseCPEBases(_ data: Data, model: String) -> [String] {
        guard let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [] }
        let key = normalised(model)
        guard key.count >= 3 else { return [] }
        var out: [String] = []
        for p in (o["products"] as? [[String: Any]]) ?? [] {
            guard let cpe = p["cpe"] as? [String: Any], cpe["deprecated"] as? Bool != true, let name = cpe["cpeName"] as? String else { continue }
            let parts = name.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count > 5, parts[2] == "o", normalised(String(parts[4])).contains(key) else { continue }
            let base = parts[0...4].joined(separator: ":")
            if !out.contains(base) { out.append(base) }
        }
        return out
    }

    static func normalised(_ s: String) -> String { s.lowercased().filter { $0.isLetter || $0.isNumber } }

    // MARK: Judging (pure)

    /// High and critical CVEs one by one (so KEV and EPSS mark each), the rest in one summary.
    public static func findings(_ records: [CVERecord], identity: FirmwareIdentity, router: String, at now: Date = .now) -> [Finding] {
        guard !records.isEmpty else { return [] }
        let who = "\(identity.vendor) \(identity.model) (firmware \(identity.firmware))"
        let fix = "Update the router's firmware: check its admin page for an update, or the maker's support site for \(identity.model). If no update exists, ask your provider or consider replacing it."
        let sorted = records.sorted { ($0.score ?? 0, $0.id) > ($1.score ?? 0, $1.id) }
        let serious = sorted.filter { $0.severity >= .high }
        let rest = sorted.filter { $0.severity < .high }
        var out = serious.prefix(15).map { r in
            Finding(source: .nvd, rule: "firmware.\(r.id)", severity: r.severity,
                    title: "Your router's firmware has \(r.id)" + (r.score.map { String(format: " (CVSS %.1f)", $0) } ?? ""),
                    detail: "\(who) is in the range NVD lists as affected. \(String(r.summary.prefix(400)))",
                    fix: fix, target: router, evidence: ["NVD: \(r.id)" + (r.published.map { ", published \($0)" } ?? "")],
                    cves: [r.id], references: ["https://nvd.nist.gov/vuln/detail/\(r.id)"], foundAt: now)
        }
        let leftover = rest + serious.dropFirst(15)
        if !leftover.isEmpty {
            let ids = leftover.map(\.id)
            out.append(Finding(source: .nvd, rule: "firmware.other", severity: leftover.map(\.severity).max() ?? .low,
                               title: "\(ids.count) more known vulnerabilit\(ids.count == 1 ? "y" : "ies") in your router's firmware",
                               detail: "\(who) is in the affected range of these lower-rated CVEs: \(ids.prefix(20).joined(separator: ", "))\(ids.count > 20 ? "…" : "").",
                               fix: fix, target: router, evidence: ids.prefix(20).map { "NVD: \($0)" }, cves: ids,
                               references: ["https://nvd.nist.gov/vuln/search"], foundAt: now))
        }
        return out
    }

    // MARK: Lookup (network)

    /// The CVEs affecting this firmware. Throws `notListed` when NVD has no CPE for it.
    public static func lookup(_ id: FirmwareIdentity, cacheDirectory: URL, session: URLSession = .shared) async throws -> [CVERecord] {
        var bases = id.cpeBases
        if bases.isEmpty {
            var c = URLComponents(url: cpeAPI, resolvingAgainstBaseURL: false)!
            c.queryItems = [URLQueryItem(name: "keywordSearch", value: "\(id.vendor) \(id.model)"), URLQueryItem(name: "resultsPerPage", value: "100")]
            let data = try await get(c.url!, session: session, cache: cacheDirectory)
            bases = Array(parseCPEBases(data, model: id.model).prefix(3))
        }
        guard !bases.isEmpty else { throw LookupError.notListed("\(id.vendor) \(id.model)") }
        var seen = Set<String>(), out: [CVERecord] = []
        for base in bases {
            var start = 0
            repeat {
                var c = URLComponents(url: cveAPI, resolvingAgainstBaseURL: false)!
                c.queryItems = [URLQueryItem(name: "virtualMatchString", value: "\(base):\(id.escapedVersion)"),
                                URLQueryItem(name: "resultsPerPage", value: "500"), URLQueryItem(name: "startIndex", value: String(start))]
                let (records, total) = try parseCVEs(try await get(c.url!, session: session, cache: cacheDirectory))
                for r in records where seen.insert(r.id).inserted { out.append(r) }
                start += 500
                if start >= total || records.isEmpty { break }
            } while start < 2000
        }
        return out
    }

    /// GET with a one-day file cache keyed by URL (NVD asks clients not to repeat identical requests).
    private static func get(_ url: URL, session: URLSession, cache dir: URL) async throws -> Data {
        let name = url.absoluteString.utf8.reduce(into: UInt64(14_695_981_039_346_656_037)) { $0 = ($0 ^ UInt64($1)) &* 1_099_511_628_211 }
        let file = dir.appending(path: "nvd-\(String(name, radix: 16)).json")
        let age = ((try? FileManager.default.attributesOfItem(atPath: file.path))?[.modificationDate] as? Date).map { Date.now.timeIntervalSince($0) } ?? .infinity
        if age < 86_400, let data = try? Data(contentsOf: file) { return data }
        var r = URLRequest(url: url, timeoutInterval: 30)
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response) = try await session.data(for: r)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else {
            if let stale = try? Data(contentsOf: file) { return stale }
            throw LookupError.nvd(status)
        }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? data.write(to: file, options: .atomic)
        return data
    }
}
