// SPDX-License-Identifier: GPL-3.0-or-later
//
// The Sentinel (sentinel/compose.yaml): an always-on box on the LAN running AdGuard Home as the home's DNS
// server. Bandalf reads it through AdGuard Home's HTTP API (v1.0, basic auth under /control): how much it
// blocked in the last day, and which devices tried to reach malware or phishing sites (the query log's
// `FilteredSafeBrowsing` entries), which become findings. Read-only: Bandalf changes nothing on the Sentinel.

import BandalfCore
import Foundation

public struct SentinelReport: Sendable, Equatable, Codable {
    public struct Count: Sendable, Equatable, Codable { public var name: String; public var count: Int }

    public var version: String
    public var protectionEnabled: Bool
    /// Over the last 24 hours (or the Sentinel's statistics window, if shorter).
    public var queries: Int
    public var blocked: Int
    /// Of those, by the malware and phishing (safe browsing) service.
    public var blockedMalware: Int
    public var topBlocked: [Count]
    public var at: Date

    public var blockedShare: Double { queries > 0 ? Double(blocked) / Double(queries) : 0 }
}

/// One lookup the Sentinel refused because the domain is known malware or phishing.
public struct SentinelHit: Sendable, Equatable, Codable {
    public var client: String
    public var domain: String
    public var at: Date
}

public struct SentinelClient: Sendable {
    public let base: URL
    let user: String
    let password: String
    let session: URLSession

    public enum Failure: Error, CustomStringConvertible, Equatable {
        case badLogin, notAdGuardHome, unreachable(String), http(Int)
        public var description: String {
            switch self {
            case .badLogin: "The Sentinel refused the login (check the AdGuard Home admin user and password)."
            case .notAdGuardHome: "That address doesn't answer like AdGuard Home."
            case .unreachable(let why): "Couldn't reach the Sentinel: \(why)"
            case .http(let s): "The Sentinel answered HTTP \(s)."
            }
        }
    }

    /// - base: the admin address, e.g. http://192.0.2.53 or http://192.0.2.53:3000 ("/control" is added).
    public init(base: URL, user: String, password: String, timeout: TimeInterval = 10) {
        self.base = base
        self.user = user
        self.password = password
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.urlCache = nil
        config.httpCookieStorage = nil
        session = URLSession(configuration: config)
    }

    func get(_ path: String, _ query: [URLQueryItem] = []) async throws -> Any {
        var c = URLComponents(url: base.appending(path: "control").appending(path: path), resolvingAgainstBaseURL: false)!
        if !query.isEmpty { c.queryItems = query }
        var r = URLRequest(url: c.url!)
        r.setValue("Basic " + Data("\(user):\(password)".utf8).base64EncodedString(), forHTTPHeaderField: "Authorization")
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        let data: Data, response: URLResponse
        do { (data, response) = try await session.data(for: r) } catch { throw Failure.unreachable(error.localizedDescription) }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if status == 401 || status == 403 { throw Failure.badLogin }
        guard status == 200 else { throw status == 404 ? Failure.notAdGuardHome : Failure.http(status) }
        guard let json = try? JSONSerialization.jsonObject(with: data) else { throw Failure.notAdGuardHome }
        return json
    }

    /// Status and the last day's statistics.
    public func report(now: Date = .now) async throws -> SentinelReport {
        let status = try await get("status")
        // The window must be whole hours and within the Sentinel's own statistics interval; fall back to its default.
        let stats: Any
        do { stats = try await get("stats", [URLQueryItem(name: "recent", value: "86400000")]) } catch Failure.http(400) { stats = try await get("stats") }
        guard let r = Self.report(status: status, stats: stats, at: now) else { throw Failure.notAdGuardHome }
        return r
    }

    /// Malware and phishing lookups the Sentinel refused, newest first.
    public func malwareHits(limit: Int = 500) async throws -> [SentinelHit] {
        Self.hits(try await get("querylog", [URLQueryItem(name: "reason", value: "FilteredSafeBrowsing"),
                                            URLQueryItem(name: "limit", value: String(limit))]))
    }

    // MARK: Parsing (pure)

    static func report(status: Any, stats: Any, at now: Date) -> SentinelReport? {
        guard let s = status as? [String: Any], let version = s["version"] as? String, let st = stats as? [String: Any] else { return nil }
        func int(_ k: String) -> Int { (st[k] as? NSNumber)?.intValue ?? 0 }
        // `top_blocked_domains`: [{"domain": count}, …].
        let top = ((st["top_blocked_domains"] as? [[String: Any]]) ?? []).compactMap { e -> SentinelReport.Count? in
            guard let (k, v) = e.first, let n = (v as? NSNumber)?.intValue else { return nil }
            return SentinelReport.Count(name: UntrustedText.neutralize(String(k.prefix(253))), count: n)
        }
        let blocked = int("num_blocked_filtering") + int("num_replaced_safebrowsing") + int("num_replaced_parental")
        return SentinelReport(version: version, protectionEnabled: (s["protection_enabled"] as? Bool) ?? false,
                              queries: int("num_dns_queries"), blocked: blocked, blockedMalware: int("num_replaced_safebrowsing"),
                              topBlocked: Array(top.prefix(10)), at: now)
    }

    static func hits(_ json: Any) -> [SentinelHit] {
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let plain = ISO8601DateFormatter()
        return (((json as? [String: Any])?["data"] as? [[String: Any]]) ?? []).compactMap { item in
            guard item["reason"] as? String == "FilteredSafeBrowsing", let client = item["client"] as? String,
                  let name = (item["question"] as? [String: Any])?["name"] as? String else { return nil }
            let t = (item["time"] as? String).flatMap { iso.date(from: $0) ?? plain.date(from: $0) } ?? .distantPast
            return SentinelHit(client: client, domain: String(name.prefix(253)).trimmingCharacters(in: CharacterSet(charactersIn: ".")), at: t)
        }
    }

    // MARK: Judging (pure)

    /// Per device, the malware and phishing domains it tried to reach. Two or more different domains is high: it's a
    /// pattern (an infected device), not one bad link.
    public static func findings(hits: [SentinelHit], report: SentinelReport?, labels: [String: String] = [:], at now: Date = .now) -> [Finding] {
        var out: [Finding] = []
        for (client, list) in Dictionary(grouping: hits, by: \.client).sorted(by: { $0.key < $1.key }) {
            let domains = Array(Set(list.map(\.domain))).sorted()
            let who = labels[client].map { "\($0) (\(client))" } ?? client
            let latest = list.map(\.at).max() ?? now
            out.append(Finding(source: .sentinel, rule: "dns.malware", severity: domains.count >= 2 ? .high : .medium,
                               title: "\(who) tried to reach \(domains.count == 1 ? "a malware or phishing site" : "\(domains.count) malware or phishing sites")",
                               detail: "Your Sentinel refused \(list.count) lookup\(list.count == 1 ? "" : "s") for sites known to spread malware or steal passwords, most recently \(latest.formatted(date: .abbreviated, time: .shortened)). Blocking stopped the connection; the question is why the device asked. A link someone opened is the usual reason; repeated attempts to several sites suggest something on the device is doing it.",
                               fix: "If it's a computer or phone, run its security scan and check recently installed apps or browser extensions. If it's a smart-home device, update or reset it.",
                               target: client, evidence: domains.prefix(8).map { "Blocked: \(UntrustedText.neutralize($0))" }, foundAt: now))
        }
        if let report, !report.protectionEnabled {
            out.append(Finding(source: .sentinel, rule: "sentinel.protection-off", severity: .low,
                               title: "Your Sentinel's protection is switched off",
                               detail: "AdGuard Home is answering lookups but not blocking anything, so malware and phishing sites resolve normally for every device.",
                               fix: "Open the Sentinel's admin page and turn protection back on (the toggle at the top of the dashboard).",
                               target: "Sentinel", evidence: ["AdGuard Home \(report.version)"], foundAt: now))
        }
        return out
    }
}
