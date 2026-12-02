// SPDX-License-Identifier: GPL-3.0-or-later
//
// nuclei (github.com/projectdiscovery/nuclei, MIT) + nuclei-templates (MIT): community-maintained checks for
// default logins, exposed admin panels, misconfigurations and known CVEs. Bandalf runs it only against devices
// on the user's own LAN, with intrusive / DoS / fuzzing templates excluded.

import Foundation

public struct NucleiOptions: Sendable, Hashable {
    /// Try each device's published factory passwords (one attempt per known pair). Needs the user's consent.
    public var includeDefaultLogins = true
    public var minimumSeverity: Severity = .low
    /// Requests per second across the whole scan — gentle on home devices.
    public var rateLimit = 40
    public var concurrency = 10
    public var timeoutSeconds = 5
    /// Home-network template set: what matters for routers, cameras, NAS, TVs and printers.
    /// (The full library is thousands of web-app checks that would take an hour and find nothing on a LAN.)
    public var tags = ["default-login", "panel", "exposure", "misconfig", "cve", "iot", "router", "camera",
                       "network", "unauth", "exposed", "upnp", "tr069", "ssl"]
    public init() {}
}

public enum NucleiScan {
    /// Template tags that never run from Bandalf: they can change device state, crash fragile IoT, or hammer it.
    public static let excludedTags = ["intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force"]

    /// Command-line arguments (exposed for tests). `targetsFile` holds one target per line.
    public static func arguments(targetsFile: String, outputFile: String, options: NucleiOptions) -> [String] {
        let severities = Severity.allCases.filter { $0 >= options.minimumSeverity && $0 != .info }
            .map { "\($0)" }.joined(separator: ",")
        var excluded = excludedTags
        if !options.includeDefaultLogins { excluded.append("default-login") }
        return [
            "-l", targetsFile,
            "-jsonl", "-o", outputFile,
            "-severity", severities,
            "-tags", options.tags.joined(separator: ","),
            "-max-host-error", "5",
            "-etags", excluded.joined(separator: ","),
            "-rl", String(options.rateLimit),
            "-c", String(options.concurrency),
            "-timeout", String(options.timeoutSeconds),
            "-retries", "1",
            "-silent", "-no-color",
            "-disable-update-check",
        ]
    }

    /// Parse nuclei's JSONL output into findings. Unknown fields are ignored; malformed lines are skipped.
    public static func parse(jsonl: Data, at time: Date = .now) -> [Finding] {
        guard let text = String(data: jsonl, encoding: .utf8) else { return [] }
        let decoder = JSONDecoder()
        var seen = Set<String>()
        return text.split(whereSeparator: \.isNewline).compactMap { line -> Finding? in
            guard let r = try? decoder.decode(NucleiResult.self, from: Data(line.utf8)) else { return nil }
            let target = r.matchedAt ?? r.host ?? r.ip ?? "unknown"
            let info = r.info
            var finding = Finding(
                source: .nuclei,
                rule: r.templateID,
                severity: Severity(nucleiName: info.severity ?? "info"),
                title: info.name ?? r.templateID,
                detail: (info.description ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
                fix: info.remediation?.trimmingCharacters(in: .whitespacesAndNewlines),
                target: target,
                evidence: (r.extractedResults ?? []) + [r.matcherName].compactMap { $0 },
                cves: info.classification?.cveID?.map { $0.uppercased() } ?? [],
                references: info.reference?.values ?? [],
                foundAt: time
            )
            if finding.detail.isEmpty { finding.detail = "Detected by the nuclei check “\(r.templateID)”." }
            guard seen.insert(finding.id).inserted else { return nil }
            return finding
        }
    }

    #if os(macOS)
    /// Run a scan. `targets` are hosts ("192.168.31.29") or host:port / URLs.
    public static func run(targets: [String], options: NucleiOptions = .init(),
                           timeout: Duration = .seconds(900)) async throws -> [Finding] {
        guard let bin = ToolLocator.find("nuclei") else {
            throw ToolError.notInstalled(tool: "nuclei", install: "Install it with: brew install nuclei")
        }
        let dir = FileManager.default.temporaryDirectory.appending(path: "bandalf-nuclei-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let list = dir.appending(path: "targets.txt"), out = dir.appending(path: "results.jsonl")
        try targets.joined(separator: "\n").write(to: list, atomically: true, encoding: .utf8)

        // nuclei streams results to the file as it goes, so a timeout still yields everything found so far.
        do {
            let result = try await ProcessRunner.run(bin, arguments(targetsFile: list.path, outputFile: out.path, options: options),
                                                     timeout: timeout)
            let data = (try? Data(contentsOf: out)) ?? Data()
            if result.status != 0 && data.isEmpty {
                throw ToolError.failed(tool: "nuclei", status: result.status, stderr: result.stderr)
            }
            return parse(jsonl: data)
        } catch ToolError.timedOut {
            return parse(jsonl: (try? Data(contentsOf: out)) ?? Data())
        }
    }

    /// Fetch / refresh the community templates (nuclei keeps them in ~/nuclei-templates).
    public static func updateTemplates() async throws {
        guard let bin = ToolLocator.find("nuclei") else {
            throw ToolError.notInstalled(tool: "nuclei", install: "Install it with: brew install nuclei")
        }
        let r = try await ProcessRunner.run(bin, ["-update-templates", "-silent"], timeout: .seconds(600))
        if r.status != 0 { throw ToolError.failed(tool: "nuclei", status: r.status, stderr: r.stderr) }
    }
    #endif
}

// MARK: - Wire format (nuclei v3 JSONL)

struct NucleiResult: Decodable {
    let templateID: String
    let info: Info
    let host: String?
    let matchedAt: String?
    let ip: String?
    let matcherName: String?
    let extractedResults: [String]?

    enum CodingKeys: String, CodingKey {
        case templateID = "template-id", info, host, ip
        case matchedAt = "matched-at", matcherName = "matcher-name", extractedResults = "extracted-results"
    }

    struct Info: Decodable {
        let name: String?
        let severity: String?
        let description: String?
        let remediation: String?
        let reference: StringOrArray?
        let classification: Classification?
    }

    struct Classification: Decodable {
        let cveID: [String]?
        enum CodingKeys: String, CodingKey { case cveID = "cve-id" }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            cveID = (try? c.decode(StringOrArray.self, forKey: .cveID))?.values
        }
    }
}

/// nuclei emits some fields as either a string or an array of strings.
struct StringOrArray: Decodable {
    let values: [String]
    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let a = try? c.decode([String].self) { values = a }
        else if let s = try? c.decode(String.self) { values = [s] }
        else { values = [] }
    }
}
