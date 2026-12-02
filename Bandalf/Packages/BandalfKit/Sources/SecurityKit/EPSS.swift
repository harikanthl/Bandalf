// SPDX-License-Identifier: GPL-3.0-or-later
//
// EPSS, the Exploit Prediction Scoring System from FIRST: for each CVE, the probability it's exploited in the wild
// in the next 30 days, updated daily. KEV says "being exploited now"; EPSS ranks everything else. Free API, no key:
// https://api.first.org/data/v1/epss (attribution requested: "EPSS by FIRST.org").

import Foundation

public struct EPSSScore: Codable, Sendable, Hashable {
    public let cve: String
    public let probability: Double
    public let percentile: Double
}

public enum EPSS {
    public static let endpoint = URL(string: "https://api.first.org/data/v1/epss")!
    /// The API takes up to 100 CVEs per request.
    static let batch = 100

    struct Response: Decodable {
        struct Row: Decodable { let cve: String; let epss: String; let percentile: String }
        let data: [Row]
    }

    static func parse(_ data: Data) throws -> [String: EPSSScore] {
        let rows = try JSONDecoder().decode(Response.self, from: data).data
        var out: [String: EPSSScore] = [:]
        for r in rows {
            guard let p = Double(r.epss), let pct = Double(r.percentile), (0...1).contains(p), (0...1).contains(pct) else { continue }
            out[r.cve.uppercased()] = EPSSScore(cve: r.cve.uppercased(), probability: p, percentile: pct)
        }
        return out
    }

    /// Scores for these CVEs (unknown ones are simply absent). Only CVE ids leave the Mac.
    public static func fetch(_ cves: Set<String>, session: URLSession = .shared) async throws -> [String: EPSSScore] {
        let ids = cves.map { $0.uppercased() }.filter { $0.range(of: #"^CVE-\d{4}-\d{4,}$"#, options: .regularExpression) != nil }.sorted()
        var out: [String: EPSSScore] = [:]
        for start in stride(from: 0, to: ids.count, by: batch) {
            var c = URLComponents(url: endpoint, resolvingAgainstBaseURL: false)!
            c.queryItems = [URLQueryItem(name: "cve", value: ids[start..<min(start + batch, ids.count)].joined(separator: ","))]
            let (data, response) = try await session.data(from: c.url!)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
            out.merge(try parse(data)) { a, _ in a }
        }
        return out
    }

    /// Each finding with CVEs gets the score of its most likely one.
    public static func annotate(_ findings: [Finding], scores: [String: EPSSScore]) -> [Finding] {
        findings.map { f in
            var f = f
            if let top = f.cves.compactMap({ scores[$0.uppercased()] }).max(by: { $0.probability < $1.probability }) {
                f.epss = top.probability
                f.epssPercentile = top.percentile
            }
            return f
        }
    }

    /// "12.4% chance of exploitation in 30 days (higher than 97% of CVEs)".
    public static func describe(probability: Double, percentile: Double) -> String {
        let p = probability >= 0.1 ? String(format: "%.0f%%", probability * 100) : String(format: "%.1f%%", probability * 100)
        return "\(p) chance of exploitation in the next 30 days (higher than \(Int((percentile * 100).rounded(.down)))% of CVEs; EPSS by FIRST.org)"
    }
}
