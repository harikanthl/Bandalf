// SPDX-License-Identifier: GPL-3.0-or-later
//
// A tamper-evident record of what AI assistants did through Bandalf: every tool call, who made it, whether the
// person was asked and what they answered. Each entry carries the SHA-256 of the one before it, so editing,
// removing or reordering any entry breaks every hash after it, and `verify` says where.
//
// It can't stop someone with this Mac's account from rewriting the whole file (nothing local can); it makes a
// quiet edit visible. The file is JSON Lines, one entry per line, readable with any tool.

import CryptoKit
import Foundation
import Synchronization

public struct AuditEntry: Codable, Sendable, Hashable {
    public enum Approval: String, Codable, Sendable { case notNeeded = "not needed", allowed, refused }

    public var seq: Int
    public var at: Date
    /// The name the caller gave itself (a claim, not an identity).
    public var client: String
    public var tool: String
    /// Came through the MCP server or relay, not the app's own chat.
    public var outside: Bool
    public var approval: Approval
    public var ok: Bool
    /// The arguments with secrets hidden, capped.
    public var arguments: String
    public var prev: String
    public var hash: String

    /// The hash of everything but `hash`, in a fixed form.
    public var computedHash: String {
        let fields: [String] = [String(seq), AuditChain.timestamp(at), client, tool, outside ? "1" : "0", approval.rawValue,
                                ok ? "1" : "0", arguments, prev]
        // Length-prefixed, so no field can borrow characters from the next.
        let canonical = fields.map { "\($0.utf8.count):\($0)" }.joined(separator: "|")
        return SHA256.hash(data: Data(canonical.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

public final class AuditChain: Sendable {
    public static let genesis = String(repeating: "0", count: 64)

    public struct Verification: Sendable, Equatable {
        public var entries: Int
        /// The first entry whose hash or link doesn't hold (its `seq`), nil when the chain is whole.
        public var brokenAt: Int?
        public var ok: Bool { brokenAt == nil }
        public init(entries: Int, brokenAt: Int?) { self.entries = entries; self.brokenAt = brokenAt }
    }

    private let url: URL
    private let maxBytes: Int
    private struct Tail: Sendable { var seq: Int; var hash: String }
    private let tail: Mutex<Tail?> = Mutex(nil)

    /// - maxBytes: when the file passes this, it's moved aside (`.1`) and a new one continues the chain from it.
    public init(url: URL, maxBytes: Int = 4 << 20) {
        self.url = url
        self.maxBytes = maxBytes
    }

    @discardableResult
    public func append(client: String, tool: String, outside: Bool, approval: AuditEntry.Approval, ok: Bool,
                       arguments: [String: Any], at: Date = .now) -> AuditEntry? {
        let args = Self.redact(arguments)
        return tail.withLock { tail -> AuditEntry? in
            if tail == nil { tail = Self.readTail(url) }
            // Kept to the millisecond, as written, so the entry returned is the entry stored.
            let at = Date(timeIntervalSince1970: (at.timeIntervalSince1970 * 1000).rounded() / 1000)
            var entry = AuditEntry(seq: (tail?.seq ?? 0) + 1, at: at, client: String(client.prefix(80)), tool: String(tool.prefix(80)),
                                   outside: outside, approval: approval, ok: ok, arguments: args,
                                   prev: tail?.hash ?? Self.genesis, hash: "")
            entry.hash = entry.computedHash
            guard var line = try? Self.encoder.encode(entry) else { return nil }
            line.append(0x0A)
            rotateIfNeeded()
            if !FileManager.default.fileExists(atPath: url.path) {
                try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
            }
            guard let handle = try? FileHandle(forWritingTo: url) else { return nil }
            defer { try? handle.close() }
            do {
                try handle.seekToEnd()
                try handle.write(contentsOf: line)
            } catch { return nil }
            tail = Tail(seq: entry.seq, hash: entry.hash)
            return entry
        }
    }

    public func entries() -> [AuditEntry] { Self.read(url) }

    public func recent(_ n: Int) -> [AuditEntry] { Array(entries().suffix(n)) }

    public func verify() -> Verification { Self.verify(entries()) }

    /// The chain from its first entry: each hash recomputes, each `prev` is the hash before it, `seq` counts up by
    /// one. The first entry may link to a moved-aside file rather than genesis.
    public static func verify(_ entries: [AuditEntry]) -> Verification {
        var prev: AuditEntry?
        for e in entries {
            if e.hash != e.computedHash { return Verification(entries: entries.count, brokenAt: e.seq) }
            if let p = prev, e.prev != p.hash || e.seq != p.seq + 1 { return Verification(entries: entries.count, brokenAt: e.seq) }
            prev = e
        }
        return Verification(entries: entries.count, brokenAt: nil)
    }

    // MARK: File

    private func rotateIfNeeded() {
        guard let size = (try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? Int, size > maxBytes else { return }
        let old = url.appendingPathExtension("1")
        try? FileManager.default.removeItem(at: old)
        try? FileManager.default.moveItem(at: url, to: old)
    }

    private static func read(_ url: URL) -> [AuditEntry] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        return data.split(separator: 0x0A).map { line in
            // A line that doesn't parse still takes a place, so verification fails there instead of skipping it.
            (try? decoder.decode(AuditEntry.self, from: Data(line)))
                ?? AuditEntry(seq: -1, at: .distantPast, client: "", tool: "<unreadable line>", outside: false, approval: .notNeeded,
                              ok: false, arguments: "", prev: "", hash: "")
        }
    }

    private static func readTail(_ url: URL) -> Tail? {
        if let last = read(url).last { return Tail(seq: last.seq, hash: last.hash) }
        // A fresh file after a move continues from the moved one.
        if let last = read(url.appendingPathExtension("1")).last { return Tail(seq: last.seq, hash: last.hash) }
        return nil
    }

    // MARK: Encoding

    static func timestamp(_ d: Date) -> String {
        String(format: "%.3f", d.timeIntervalSince1970)
    }

    private static var encoder: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        e.dateEncodingStrategy = .custom { d, enc in var c = enc.singleValueContainer(); try c.encode(timestamp(d)) }
        return e
    }

    private static var decoder: JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { dec in
            let s = try dec.singleValueContainer().decode(String.self)
            guard let t = Double(s) else { throw DecodingError.dataCorrupted(.init(codingPath: dec.codingPath, debugDescription: "time")) }
            return Date(timeIntervalSince1970: t)
        }
        return d
    }

    /// Arguments as one line: secret-looking keys hidden, recipes reduced to their name, the whole capped.
    public static func redact(_ args: [String: Any]) -> String {
        func clean(_ v: Any, key: String) -> Any {
            let k = key.lowercased()
            if ["password", "passwd", "secret", "token", "key", "apikey", "api_key", "authorization", "cookie"].contains(where: { k.contains($0) }) {
                return "<hidden>"
            }
            if k == "recipe", let r = v as? [String: Any] { return "recipe “\(r["name"] as? String ?? "?")”" }
            if let o = v as? [String: Any] { return o.reduce(into: [String: Any]()) { $0[$1.key] = clean($1.value, key: $1.key) } }
            if let a = v as? [Any] { return a.map { clean($0, key: key) } }
            if let s = v as? String { return String(s.prefix(200)) }
            return v
        }
        let cleaned = args.reduce(into: [String: Any]()) { $0[$1.key] = clean($1.value, key: $1.key) }
        guard JSONSerialization.isValidJSONObject(cleaned),
              let data = try? JSONSerialization.data(withJSONObject: cleaned, options: [.sortedKeys, .withoutEscapingSlashes]) else { return "{}" }
        return String(String(decoding: data, as: UTF8.self).prefix(600))
    }
}
