// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lifted from ezLaw (LawKnowledge/KnowledgeScope.swift and KnowledgeStore.swift), the owner's own code, which
// lifted it from Operator (OKF/OKFStore.swift, adapted from MuseDrop's `WikiPersistence`): atomic page writes,
// frontmatter extras carried forward, a `.history/` of every earlier version, and an optimistic compare-and-set.
// Changed for Bandalf: the scopes are the home and each device; ezLaw's ethical-wall screening (one person's
// app has no walls) and its source-document manifest (Bandalf has no documents) are dropped.

import BandalfCore
import CryptoKit
import Foundation

/// Where a memory lives. One directory per scope under the memory root:
///
///     home/                       the household as a whole ("we're on a 1000 GB plan", "no alerts at night")
///     device/<aa-bb-cc-dd-ee-ff>/ one device, by its hardware address
public enum KnowledgeScope: Hashable, Sendable, Codable {
    case home
    case device(DeviceID)

    public var relativeDirectory: String {
        switch self {
        case .home: "home"
        case .device(let id): "device/\(id.mac.replacingOccurrences(of: ":", with: "-"))"
        }
    }

    public var deviceID: DeviceID? {
        if case .device(let id) = self { id } else { nil }
    }

    init?(relativeDirectory: String) {
        let parts = relativeDirectory.split(separator: "/").map(String.init)
        switch (parts.first, parts.count) {
        case ("home", 1): self = .home
        case ("device", 2):
            guard let id = DeviceID(mac: parts[1].replacingOccurrences(of: "-", with: ":")) else { return nil }
            self = .device(id)
        default: return nil
        }
    }
}

public typealias MemoryScope = KnowledgeScope

public enum KnowledgeStoreError: Error, Equatable, Sendable {
    /// The slug is empty, has an empty segment, or a segment starting with `.`.
    case invalidSlug(String)
    /// `write(_:precondition:)` found the page changed since it was read.
    case revisionMismatch(KnowledgePageRef)
}

public enum KnowledgeWritePrecondition: Hashable, Sendable {
    case none
    /// Write only if no page exists yet.
    case absent
    /// Write only if the page on disk still has this revision (from `revision(of:)`).
    case revision(String)
}

/// One earlier version of a page, kept before every overwrite and delete.
public struct KnowledgeVersion: Hashable, Sendable {
    public var ref: KnowledgePageRef
    /// When the version was superseded (not when it was written).
    public var savedAt: Date
    public var url: URL
}

/// OKF pages on disk under `root`, one directory per scope:
///
///     <root>/home/ device/<mac>/
///         <slug>.md                       the current page
///         .history/<slug>/<stamp>.md      every earlier version (ISO 8601 basic UTC stamp)
///
/// A synchronous `Sendable` struct: it holds only a URL, every write is an atomic rename (readers never see a
/// torn page), and `write(_:precondition:)` is the compare-and-set for two writers of one page.
public struct KnowledgeStore: Sendable {
    public let root: URL

    static let historyDirectory = ".history"

    public init(root: URL) throws {
        self.root = root
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }

    // MARK: - Pages

    /// Write `page`, first copying any existing version into `.history/`. Extras already on disk that `page`
    /// doesn't set are carried forward. A byte-identical rewrite is a no-op (no spurious history).
    @discardableResult
    public func write(_ page: KnowledgePage, precondition: KnowledgeWritePrecondition = .none) throws -> URL {
        let ref = page.ref
        guard ref.isValid else { throw KnowledgeStoreError.invalidSlug(ref.slug) }
        let url = fileURL(ref)
        let existing = try? String(contentsOf: url, encoding: .utf8)
        let holds = switch precondition {
        case .none: true
        case .absent: existing == nil
        case .revision(let expected): existing.map(Self.revision) == expected
        }
        guard holds else { throw KnowledgeStoreError.revisionMismatch(ref) }

        var merged = page
        if let existing {
            merged.extras = OKFFormat.extras(from: existing).merging(page.extras) { _, new in new }
        }
        let text = merged.markdown
        if text == existing { return url }

        if let existing { try snapshot(existing, of: ref) }
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: url, options: .atomic)
        return url
    }

    public func read(_ ref: KnowledgePageRef) -> KnowledgePage? {
        readRaw(ref).flatMap { KnowledgePage(ref: ref, markdown: $0) }
    }

    public func readRaw(_ ref: KnowledgePageRef) -> String? {
        guard ref.isValid else { return nil }
        return try? String(contentsOf: fileURL(ref), encoding: .utf8)
    }

    /// The page's revision token (SHA-256 of its bytes), or nil when absent.
    public func revision(of ref: KnowledgePageRef) -> String? { readRaw(ref).map(Self.revision) }

    /// Every OKF page in `scope`, sorted by slug, optionally only those of OKF `type`.
    public func list(_ scope: KnowledgeScope, type: String? = nil) -> [KnowledgePage] {
        slugs(in: scope).compactMap { slug in
            guard let page = read(KnowledgePageRef(scope: scope, slug: slug)) else { return nil }
            if let type, page.type != type { return nil }
            return page
        }
    }

    public func listAll(type: String? = nil) -> [KnowledgePage] { scopes().flatMap { list($0, type: type) } }

    /// The scopes that have a directory on disk, home first.
    public func scopes() -> [KnowledgeScope] {
        let fm = FileManager.default
        var out: [KnowledgeScope] = []
        if fm.fileExists(atPath: root.appending(path: "home").path) { out.append(.home) }
        let names = (try? fm.contentsOfDirectory(atPath: root.appending(path: "device").path)) ?? []
        for name in names.sorted() where !name.hasPrefix(".") {
            if let scope = KnowledgeScope(relativeDirectory: "device/\(name)") { out.append(scope) }
        }
        return out
    }

    /// Delete the page (its last version goes to `.history/` first). Returns whether a page was there.
    @discardableResult
    public func delete(_ ref: KnowledgePageRef) throws -> Bool {
        guard ref.isValid else { throw KnowledgeStoreError.invalidSlug(ref.slug) }
        let url = fileURL(ref)
        guard let existing = try? String(contentsOf: url, encoding: .utf8) else { return false }
        try snapshot(existing, of: ref)
        try FileManager.default.removeItem(at: url)
        return true
    }

    /// OKF page-shape problems for every page under the root (empty = all valid).
    public func validateAll() -> [(ref: KnowledgePageRef, problems: [String])] {
        scopes().flatMap { scope in
            slugs(in: scope).compactMap { slug -> (KnowledgePageRef, [String])? in
                let ref = KnowledgePageRef(scope: scope, slug: slug)
                let problems = OKFFormat.validate(readRaw(ref) ?? "")
                return problems.isEmpty ? nil : (ref, problems)
            }
        }
    }

    // MARK: - History

    /// Earlier versions of the page, oldest first.
    public func history(of ref: KnowledgePageRef) -> [KnowledgeVersion] {
        guard ref.isValid else { return [] }
        let dir = historyDirectory(ref)
        let names = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        return names.compactMap { name -> (stamp: String, n: Int, version: KnowledgeVersion)? in
            guard name.hasSuffix(".md") else { return nil }
            let parts = name.dropLast(3).split(separator: "~")
            let stamp = String(parts[0])
            guard let date = Self.stampFormatter().date(from: stamp) else { return nil }
            return (stamp, parts.count > 1 ? Int(parts[1]) ?? 0 : 0,
                    KnowledgeVersion(ref: ref, savedAt: date, url: dir.appending(path: name)))
        }
        .sorted { ($0.stamp, $0.n) < ($1.stamp, $1.n) }
        .map(\.version)
    }

    public func contents(of version: KnowledgeVersion) throws -> String {
        try String(contentsOf: version.url, encoding: .utf8)
    }

    /// SHA-256 (hex) of a page's bytes: its revision token.
    public static func revision(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Layout

    func scopeURL(_ scope: KnowledgeScope) -> URL {
        root.appending(path: scope.relativeDirectory, directoryHint: .isDirectory)
    }

    func fileURL(_ ref: KnowledgePageRef) -> URL { root.appending(path: ref.relativePath) }

    private func historyDirectory(_ ref: KnowledgePageRef) -> URL {
        scopeURL(ref.scope).appending(path: Self.historyDirectory).appending(path: ref.slug, directoryHint: .isDirectory)
    }

    /// Scope-relative slugs of every `.md` page in `scope` (hidden `.history/` excluded), sorted.
    private func slugs(in scope: KnowledgeScope) -> [String] {
        let dir = scopeURL(scope).resolvingSymlinksInPath()
        guard let enumerator = FileManager.default.enumerator(at: dir, includingPropertiesForKeys: nil,
                                                              options: [.skipsHiddenFiles]) else { return [] }
        let prefix = dir.path + "/"
        var out: [String] = []
        for case let url as URL in enumerator where url.pathExtension == "md" {
            let full = url.resolvingSymlinksInPath().path
            guard full.hasPrefix(prefix) else { continue }
            out.append(String(full.dropFirst(prefix.count).dropLast(3)))
        }
        return out.sorted()
    }

    private func snapshot(_ text: String, of ref: KnowledgePageRef) throws {
        let dir = historyDirectory(ref)
        let fm = FileManager.default
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        let stamp = Self.stampFormatter().string(from: .now)
        var url = dir.appending(path: "\(stamp).md")
        var n = 1
        while fm.fileExists(atPath: url.path) {
            n += 1
            url = dir.appending(path: "\(stamp)~\(n).md")
        }
        try Data(text.utf8).write(to: url, options: .atomic)
    }

    /// ISO 8601 basic format, UTC, millisecond precision: sortable and free of `:`.
    private static func stampFormatter() -> DateFormatter {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyyMMdd'T'HHmmss.SSS'Z'"
        return f
    }
}
