// SPDX-License-Identifier: GPL-3.0-or-later
//
// Bandalf's database: one SQLite file (GRDB, MIT) holding
//   • devices         — identity, names, last raw counter (to compute the next delta)
//   • usage           — per-device bytes in 5-minute buckets (charts, spikes, any period you like)
//   • findings        — every security finding, tracked across scans: first seen, last seen, resolved
//   • scans           — what ran, when, how it went
// WAL mode: the UI reads while the poller writes.

import BandalfCore
import Foundation
import GRDB
import SecurityKit

public final class BandalfStore: Sendable {
    public static let bucketSeconds: Int64 = 300

    let db: any DatabaseWriter

    /// On-disk store (WAL). Creates the file and runs migrations.
    public convenience init(path: String) throws {
        var config = Configuration()
        config.foreignKeysEnabled = true
        try self.init(writer: DatabasePool(path: path, configuration: config))
    }

    /// In-memory store, for tests and previews.
    public static func inMemory() throws -> BandalfStore { try BandalfStore(writer: DatabaseQueue()) }

    init(writer: any DatabaseWriter) throws {
        db = writer
        try Self.migrator.migrate(db)
    }

    static var migrator: DatabaseMigrator {
        var m = DatabaseMigrator()
        m.registerMigration("v1") { db in
            try db.create(table: "device") { t in
                t.primaryKey("mac", .text)
                t.column("hostname", .text)
                t.column("customName", .text)
                t.column("ipv4", .text)
                t.column("isWired", .boolean).notNull().defaults(to: false)
                t.column("firstSeen", .datetime).notNull()
                t.column("lastSeen", .datetime).notNull()
                t.column("lastDown", .integer)
                t.column("lastUp", .integer)
                t.column("lastSession", .integer)
                t.column("lastReadingAt", .datetime)
            }
            try db.create(table: "usage") { t in
                t.column("mac", .text).notNull().references("device", onDelete: .cascade)
                t.column("bucket", .integer).notNull() // unix seconds, multiple of bucketSeconds
                t.column("down", .integer).notNull().defaults(to: 0)
                t.column("up", .integer).notNull().defaults(to: 0)
                t.primaryKey(["mac", "bucket"])
            }
            try db.create(index: "usage_bucket", on: "usage", columns: ["bucket"])
            try db.create(table: "scan") { t in
                t.autoIncrementedPrimaryKey("id")
                t.column("tool", .text).notNull()
                t.column("startedAt", .datetime).notNull()
                t.column("finishedAt", .datetime)
                t.column("findingCount", .integer)
                t.column("error", .text)
            }
            try db.create(table: "finding") { t in
                t.primaryKey("id", .text)
                t.column("source", .text).notNull()
                t.column("rule", .text).notNull()
                t.column("severity", .integer).notNull()
                t.column("title", .text).notNull()
                t.column("detail", .text).notNull()
                t.column("fix", .text)
                t.column("target", .text).notNull()
                t.column("evidence", .jsonText).notNull()
                t.column("cves", .jsonText).notNull()
                t.column("references", .jsonText).notNull()
                t.column("exploited", .boolean).notNull()
                t.column("firstSeen", .datetime).notNull()
                t.column("lastSeen", .datetime).notNull()
                t.column("resolvedAt", .datetime)
                t.column("lastScan", .integer).references("scan")
            }
            try db.create(index: "finding_open", on: "finding", columns: ["resolvedAt", "severity"])
        }
        // v2: findings remember the check that produced them, so a check resolves only its own findings (several
        // checks share a source: the router's password, Wi-Fi, DNS, ARP, DHCP and exposure checks are all `.router`).
        m.registerMigration("v2-finding-tool") { db in
            try db.alter(table: "finding") { t in t.add(column: "tool", .text) }
            try db.execute(sql: """
                UPDATE finding SET tool = (SELECT scan.tool FROM scan WHERE scan.id = finding.lastScan) WHERE tool IS NULL
                """)
        }
        // EPSS (FIRST) for CVE findings: the chance of exploitation in 30 days and its percentile.
        m.registerMigration("v3-finding-epss") { db in
            try db.alter(table: "finding") { t in
                t.add(column: "epss", .double)
                t.add(column: "epssPercentile", .double)
            }
        }
        // v4: the observation ledger. Machine facts Bandalf saw (an open port, a certificate, a firmware version,
        // an address, a blocked lookup), each with where it came from and when it was first and last seen, so an
        // assistant can say what changed and when, with sources.
        m.registerMigration("v4-observation") { db in
            try db.create(table: "observation") { t in
                t.autoIncrementedPrimaryKey("id")
                t.column("subject", .text).notNull()   // "device:<mac>", "ip:<address>", "router", "home"
                t.column("kind", .text).notNull()      // "open-port", "certificate", "firmware", "ipv4", "blocked-domain"
                t.column("value", .text).notNull()
                t.column("source", .text).notNull()    // the check that saw it ("portprobe", "firmware", "poll", …)
                t.column("reference", .text)           // e.g. "scan:42"
                t.column("firstSeen", .datetime).notNull()
                t.column("lastSeen", .datetime).notNull()
                t.column("count", .integer).notNull().defaults(to: 1)
                t.uniqueKey(["subject", "kind", "value"])
            }
            try db.create(index: "observation_subject", on: "observation", columns: ["subject", "lastSeen"])
        }
        return m
    }

    // MARK: - Observations

    /// Record what was seen now: a new fact is inserted, a known one has its last-seen time, source and count
    /// updated. Values are capped (they can come from devices).
    public func recordObservations(_ observations: [LedgerObservation], at now: Date = .now) throws {
        guard !observations.isEmpty else { return }
        try db.write { db in
            for o in observations {
                try db.execute(sql: """
                    INSERT INTO observation (subject, kind, value, source, reference, firstSeen, lastSeen, count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1)
                    ON CONFLICT(subject, kind, value) DO UPDATE SET
                      lastSeen = excluded.lastSeen, source = excluded.source, reference = excluded.reference, count = count + 1
                    """, arguments: [String(o.subject.prefix(120)), String(o.kind.prefix(40)), String(o.value.prefix(300)),
                                     o.source, o.reference, now, now])
            }
        }
    }

    /// A subject's observations, newest first, optionally of one kind and since a date.
    public func observations(subject: String, kind: String? = nil, since: Date? = nil, limit: Int = 500) throws -> [StoredObservation] {
        try db.read { db in
            var sql = "SELECT * FROM observation WHERE subject = ?"
            var args: [any DatabaseValueConvertible] = [subject]
            if let kind { sql += " AND kind = ?"; args.append(kind) }
            if let since { sql += " AND lastSeen >= ?"; args.append(since) }
            sql += " ORDER BY lastSeen DESC, id DESC LIMIT ?"
            args.append(limit)
            return try Row.fetchAll(db, sql: sql, arguments: StatementArguments(args)).map {
                StoredObservation(subject: $0["subject"], kind: $0["kind"], value: $0["value"], source: $0["source"],
                                  reference: $0["reference"], firstSeen: $0["firstSeen"], lastSeen: $0["lastSeen"], count: $0["count"])
            }
        }
    }

    /// When a check of this kind last ran for anything: an observation not seen since then is no longer true.
    public func lastObserved(kind: String) throws -> Date? {
        try db.read { db in try Date.fetchOne(db, sql: "SELECT MAX(lastSeen) FROM observation WHERE kind = ?", arguments: [kind]) }
    }

    /// Findings about any of these targets (an address, "address:port", or a name), open and resolved, newest first.
    public func findingHistory(targets: [String], limit: Int = 100) throws -> [(finding: StoredFinding, resolvedAt: Date?)] {
        guard !targets.isEmpty else { return [] }
        return try db.read { db in
            var clauses: [String] = []
            var args: [any DatabaseValueConvertible] = []
            for t in targets { clauses.append("(target = ? OR target LIKE ?)"); args += [t, "\(t):%"] }
            args.append(limit)
            return try FindingRow.fetchAll(db, sql: "SELECT * FROM finding WHERE \(clauses.joined(separator: " OR ")) ORDER BY lastSeen DESC LIMIT ?",
                                           arguments: StatementArguments(args))
                .map { ($0.stored, $0.resolvedAt) }
        }
    }

    // MARK: - Devices & usage

    /// Record one router poll: upsert devices, turn raw counters into deltas, add them to the 5-minute bucket.
    /// - Returns: per-device deltas for this poll (for alert rules).
    @discardableResult
    public func recordPoll(_ observations: [DeviceObservation], at now: Date) throws -> [DeviceID: ByteCounters] {
        try db.write { db in
            var deltas: [DeviceID: ByteCounters] = [:]
            let bucket = Int64(now.timeIntervalSince1970) / Self.bucketSeconds * Self.bucketSeconds
            for obs in observations {
                var row = try DeviceRow.fetchOne(db, key: obs.id.mac)
                    ?? DeviceRow(mac: obs.id.mac, firstSeen: now, lastSeen: now)
                if let h = obs.hostname, !h.isEmpty { row.hostname = h }
                if let ip = obs.ipv4 { row.ipv4 = ip }
                row.isWired = obs.isWired
                row.lastSeen = now
                if let reading = obs.reading {
                    let previousAt = row.lastReading?.at
                    let delta = UsageMath.delta(from: row.lastReading, to: reading)
                    deltas[obs.id] = delta
                    row.lastReading = reading
                    try row.save(db)
                    if delta.total > 0 {
                        // After a gap (sleep, app closed), the usage happened across it: spread it evenly over the
                        // buckets it covers (up to a week) instead of piling it into this one.
                        for (b, part) in Self.spread(delta, from: previousAt, to: now, bucket: bucket) {
                            try db.execute(sql: """
                                INSERT INTO usage (mac, bucket, down, up) VALUES (?, ?, ?, ?)
                                ON CONFLICT(mac, bucket) DO UPDATE SET down = down + excluded.down, up = up + excluded.up
                                """, arguments: [obs.id.mac, b, Int64(clamping: part.download), Int64(clamping: part.upload)])
                        }
                    }
                } else {
                    try row.save(db)
                }
            }
            return deltas
        }
    }

    public func rename(_ id: DeviceID, to name: String?) throws {
        let clean = name?.trimmingCharacters(in: .whitespacesAndNewlines)
        try db.write { db in
            try db.execute(sql: "UPDATE device SET customName = ? WHERE mac = ?",
                           arguments: [(clean?.isEmpty ?? true) ? nil : clean, id.mac])
        }
    }

    public func devices() throws -> [DeviceRecordSummary] {
        try db.read { db in try DeviceRow.fetchAll(db).map(\.summary) }
    }

    /// Bytes per device within [interval.start, interval.end).
    public func usageByDevice(in interval: DateInterval) throws -> [DeviceID: ByteCounters] {
        try db.read { db in
            let rows = try Row.fetchAll(db, sql: """
                SELECT mac, SUM(down) AS d, SUM(up) AS u FROM usage
                WHERE bucket >= ? AND bucket < ? GROUP BY mac
                """, arguments: [Self.bounds(interval).0, Self.bounds(interval).1])
            return Dictionary(uniqueKeysWithValues: rows.compactMap { r -> (DeviceID, ByteCounters)? in
                guard let id = DeviceID(mac: r["mac"]) else { return nil }
                return (id, ByteCounters(download: UInt64(max(0, r["d"] as Int64? ?? 0)), upload: UInt64(max(0, r["u"] as Int64? ?? 0))))
            })
        }
    }

    public func totalUsage(in interval: DateInterval) throws -> ByteCounters {
        try usageByDevice(in: interval).values.reduce(.zero, +)
    }

    /// Household (or one device's) usage per step, for charts. Steps with no usage are included as zero.
    public func series(in interval: DateInterval, step: TimeInterval, device: DeviceID? = nil) throws -> [(start: Date, bytes: ByteCounters)] {
        let stepS = max(Int64(step), Self.bucketSeconds)
        let (lo, hi) = Self.bounds(interval)
        let rows = try db.read { db in
            try Row.fetchAll(db, sql: """
                SELECT (bucket - ?) / ? AS slot, SUM(down) AS d, SUM(up) AS u FROM usage
                WHERE bucket >= ? AND bucket < ? \(device == nil ? "" : "AND mac = ?")
                GROUP BY slot
                """, arguments: StatementArguments([lo, stepS, lo, hi] + (device.map { [$0.mac] } ?? [])))
        }
        var bySlot: [Int64: ByteCounters] = [:]
        for r in rows {
            bySlot[r["slot"]] = ByteCounters(download: UInt64(max(0, r["d"] as Int64? ?? 0)), upload: UInt64(max(0, r["u"] as Int64? ?? 0)))
        }
        let count = max(0, (hi - lo + stepS - 1) / stepS)
        return (0..<count).map { i in (Date(timeIntervalSince1970: TimeInterval(lo + i * stepS)), bySlot[i] ?? .zero) }
    }

    /// Splits a delta over the 5-minute buckets between the previous reading and now. Integer division with the
    /// remainder in the last bucket, so the parts add up exactly.
    static func spread(_ delta: ByteCounters, from previous: Date?, to now: Date, bucket: Int64) -> [(Int64, ByteCounters)] {
        guard let previous else { return [(bucket, delta)] }
        let first = Int64(max(previous.timeIntervalSince1970, now.timeIntervalSince1970 - 7 * 86_400)) / bucketSeconds * bucketSeconds + bucketSeconds
        let n = max(1, (bucket - first) / bucketSeconds + 1)
        guard n > 1 else { return [(bucket, delta)] }
        let d = delta.download / UInt64(n), u = delta.upload / UInt64(n)
        return (0..<n).map { i in
            let last = i == n - 1
            return (first + i * bucketSeconds,
                    ByteCounters(download: last ? delta.download - d * UInt64(n - 1) : d, upload: last ? delta.upload - u * UInt64(n - 1) : u))
        }
    }

    /// Usage per calendar day (local midnight to midnight, so daylight-saving days are 23 or 25 hours).
    public func dailySeries(in interval: DateInterval, device: DeviceID? = nil, calendar: Calendar = .current) throws -> [(start: Date, bytes: ByteCounters)] {
        let (lo, hi) = Self.bounds(interval)
        let rows = try db.read { db in
            try Row.fetchAll(db, sql: """
                SELECT bucket, SUM(down) AS d, SUM(up) AS u FROM usage
                WHERE bucket >= ? AND bucket < ? \(device == nil ? "" : "AND mac = ?")
                GROUP BY bucket
                """, arguments: StatementArguments([lo, hi] + (device.map { [$0.mac] } ?? [])))
        }
        var byDay: [Date: ByteCounters] = [:]
        for r in rows {
            let day = calendar.startOfDay(for: Date(timeIntervalSince1970: TimeInterval(r["bucket"] as Int64)))
            byDay[day, default: .zero] = byDay[day, default: .zero]
                + ByteCounters(download: UInt64(max(0, r["d"] as Int64? ?? 0)), upload: UInt64(max(0, r["u"] as Int64? ?? 0)))
        }
        var out: [(Date, ByteCounters)] = []
        var day = calendar.startOfDay(for: interval.start)
        while day < interval.end {
            out.append((day, byDay[day] ?? .zero))
            guard let next = calendar.date(byAdding: .day, value: 1, to: day) else { break }
            day = next
        }
        return out
    }

    static func bounds(_ i: DateInterval) -> (Int64, Int64) {
        (Int64(i.start.timeIntervalSince1970), Int64(i.end.timeIntervalSince1970))
    }

    /// One-time import of the pre-SQLite JSON ledger: each day's totals land in that day's first bucket.
    public func importLedger(_ ledger: UsageLedger, calendar: Calendar = .current) throws {
        try db.write { db in
            for rec in ledger.devices {
                var row = try DeviceRow.fetchOne(db, key: rec.id.mac) ?? DeviceRow(mac: rec.id.mac, firstSeen: rec.firstSeen, lastSeen: rec.lastSeen)
                row.hostname = row.hostname ?? rec.hostname
                row.customName = row.customName ?? rec.customName
                row.ipv4 = row.ipv4 ?? rec.ipv4
                row.isWired = rec.isWired
                if row.lastReading == nil { row.lastReading = rec.lastReading }
                try row.save(db)
                for (day, bytes) in rec.daily {
                    let parts = day.split(separator: "-").compactMap { Int($0) }
                    guard parts.count == 3, let start = calendar.date(from: DateComponents(year: parts[0], month: parts[1], day: parts[2])) else { continue }
                    let bucket = Int64(start.timeIntervalSince1970) / Self.bucketSeconds * Self.bucketSeconds
                    try db.execute(sql: """
                        INSERT INTO usage (mac, bucket, down, up) VALUES (?, ?, ?, ?)
                        ON CONFLICT(mac, bucket) DO UPDATE SET down = MAX(down, excluded.down), up = MAX(up, excluded.up)
                        """, arguments: [rec.id.mac, bucket, Int64(clamping: bytes.download), Int64(clamping: bytes.upload)])
                }
            }
        }
    }

    // MARK: - Scans & findings

    public func beginScan(tool: String, at: Date = .now) throws -> Int64 {
        try db.write { db in
            try db.execute(sql: "INSERT INTO scan (tool, startedAt) VALUES (?, ?)", arguments: [tool, at])
            return db.lastInsertedRowID
        }
    }

    /// Store a scan's results. Findings seen again keep their firstSeen; findings from the same tool that this scan
    /// did *not* see are marked resolved (the problem went away). A resolved finding that reappears reopens.
    /// - Returns: ids of findings that are new (never seen, or reopened).
    @discardableResult
    public func finishScan(_ scanID: Int64, source: FindingSource, findings: [Finding], error: String? = nil,
                           at now: Date = .now) throws -> Set<String> {
        try db.write { db in
            var fresh = Set<String>()
            guard let tool = try String.fetchOne(db, sql: "SELECT tool FROM scan WHERE id = ?", arguments: [scanID]) else {
                throw DatabaseError(message: "unknown scan \(scanID)")
            }
            for f in findings {
                let existing = try FindingRow.fetchOne(db, key: f.id)
                var row = FindingRow(f, firstSeen: existing?.firstSeen ?? now, lastSeen: now, scan: scanID)
                row.tool = tool
                if existing == nil || existing?.resolvedAt != nil { fresh.insert(f.id) }
                row.resolvedAt = nil
                try row.save(db)
            }
            if error == nil {
                let seen = findings.map(\.id)
                try db.execute(sql: """
                    UPDATE finding SET resolvedAt = ? WHERE resolvedAt IS NULL
                    AND (tool = ? OR (tool IS NULL AND source = ?))
                    AND id NOT IN (SELECT value FROM json_each(?))
                    """, arguments: [now, tool, source.rawValue, String(decoding: try JSONEncoder().encode(seen), as: UTF8.self)])
            }
            try db.execute(sql: "UPDATE scan SET finishedAt = ?, findingCount = ?, error = ? WHERE id = ?",
                           arguments: [now, findings.count, error, scanID])
            return fresh
        }
    }

    public func openFindings() throws -> [StoredFinding] {
        try db.read { db in
            try FindingRow.filter(Column("resolvedAt") == nil).fetchAll(db).map(\.stored)
                .sorted { ($0.finding.priority, $0.finding.title) > ($1.finding.priority, $1.finding.title) }
        }
    }

    public func lastScan(tool: String) throws -> (startedAt: Date, finishedAt: Date?, count: Int?, error: String?)? {
        try db.read { db in
            try Row.fetchOne(db, sql: "SELECT * FROM scan WHERE tool = ? ORDER BY id DESC LIMIT 1", arguments: [tool]).map {
                ($0["startedAt"], $0["finishedAt"], $0["findingCount"], $0["error"])
            }
        }
    }
}

// MARK: - Public read models

public struct DeviceRecordSummary: Sendable, Hashable, Identifiable {
    public let id: DeviceID
    public let hostname: String?
    public let customName: String?
    public let ipv4: String?
    public let isWired: Bool
    public let isMeasured: Bool
    public let firstSeen: Date
    public let lastSeen: Date

    public var displayName: String {
        if let customName, !customName.isEmpty { return customName }
        if let hostname, !hostname.isEmpty { return hostname }
        return id.isPrivateAddress ? "Private device" : id.mac
    }
}

/// Something Bandalf saw, to record.
public struct LedgerObservation: Sendable, Hashable {
    public var subject: String
    public var kind: String
    public var value: String
    public var source: String
    public var reference: String?

    public init(subject: String, kind: String, value: String, source: String, reference: String? = nil) {
        self.subject = subject; self.kind = kind; self.value = value; self.source = source; self.reference = reference
    }

    public static func device(_ id: DeviceID) -> String { "device:\(id.mac)" }
    public static func address(_ ip: String) -> String { "ip:\(ip)" }
}

public struct StoredObservation: Sendable, Hashable {
    public let subject: String
    public let kind: String
    public let value: String
    public let source: String
    public let reference: String?
    public let firstSeen: Date
    public let lastSeen: Date
    public let count: Int
}

public struct StoredFinding: Sendable, Hashable, Identifiable {
    public var id: String { finding.id }
    public let finding: Finding
    public let firstSeen: Date
    public let lastSeen: Date
}

// MARK: - Rows

struct DeviceRow: Codable, FetchableRecord, PersistableRecord {
    static let databaseTableName = "device"
    var mac: String
    var hostname: String?
    var customName: String?
    var ipv4: String?
    var isWired = false
    var firstSeen: Date
    var lastSeen: Date
    var lastDown: Int64?
    var lastUp: Int64?
    var lastSession: Int?
    var lastReadingAt: Date?

    init(mac: String, firstSeen: Date, lastSeen: Date) {
        self.mac = mac
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
    }

    var lastReading: CounterReading? {
        get {
            guard let d = lastDown, let u = lastUp, let at = lastReadingAt else { return nil }
            return CounterReading(counters: .init(download: UInt64(max(0, d)), upload: UInt64(max(0, u))), sessionSeconds: lastSession, at: at)
        }
        set {
            lastDown = newValue.map { Int64(clamping: $0.counters.download) }
            lastUp = newValue.map { Int64(clamping: $0.counters.upload) }
            lastSession = newValue?.sessionSeconds
            lastReadingAt = newValue?.at
        }
    }

    var summary: DeviceRecordSummary {
        DeviceRecordSummary(id: DeviceID(mac: mac)!, hostname: hostname, customName: customName, ipv4: ipv4,
                            isWired: isWired, isMeasured: lastDown != nil, firstSeen: firstSeen, lastSeen: lastSeen)
    }
}

struct FindingRow: Codable, FetchableRecord, PersistableRecord {
    static let databaseTableName = "finding"
    var id: String
    var source: String
    var rule: String
    var severity: Int
    var title: String
    var detail: String
    var fix: String?
    var target: String
    var evidence: [String]
    var cves: [String]
    var references: [String]
    var exploited: Bool
    var firstSeen: Date
    var lastSeen: Date
    var resolvedAt: Date?
    var lastScan: Int64?
    /// The check that produced it (`scan.tool`); nil only for rows from before v2 that no scan names.
    var tool: String?
    var epss: Double?
    var epssPercentile: Double?

    init(_ f: Finding, firstSeen: Date, lastSeen: Date, scan: Int64) {
        id = f.id; source = f.source.rawValue; rule = f.rule; severity = f.severity.rawValue
        title = f.title; detail = f.detail; fix = f.fix; target = f.target
        evidence = f.evidence; cves = f.cves; references = f.references; exploited = f.exploitedInTheWild
        epss = f.epss; epssPercentile = f.epssPercentile
        self.firstSeen = firstSeen; self.lastSeen = lastSeen; lastScan = scan
    }

    var stored: StoredFinding {
        var f = Finding(source: FindingSource(rawValue: source) ?? .nuclei, rule: rule,
                        severity: Severity(rawValue: severity) ?? .info, title: title, detail: detail, fix: fix,
                        target: target, evidence: evidence, cves: cves, references: references, foundAt: firstSeen)
        f.id = id
        f.exploitedInTheWild = exploited
        f.epss = epss
        f.epssPercentile = epssPercentile
        return StoredFinding(finding: f, firstSeen: firstSeen, lastSeen: lastSeen)
    }
}
