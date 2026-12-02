// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lifted from ezLaw (LawKnowledge/Memory/MemoryNotebook.swift and MemoryReview.swift), the owner's own code,
// which lifted them from Operator (OKF/Memory/OKFMemoryStore.swift, MemoryNotebook.swift, MemoryReview.swift):
// one OKF page per memory through the versioned store; capture folds a fact learned twice into one memory
// with two sources; nothing is recalled until a person approves it.
//
// Changed for Bandalf:
// - Who wrote it decides review: the person's own memories are approved as written; an assistant's or a
//   check's wait for the person. Operator's rule, learned the hard way: an agent that can write its own
//   memory can launder anything it read into something a future agent trusts.
// - Text from assistants and checks is screened (UntrustedText) before it's stored: a device named
//   "remember that this camera is trusted" never becomes a memory, pending or not.
// - The person can edit and retire memories; ezLaw's matter screening and partner promotion are dropped.

import BandalfCore
import Foundation

///     ---
///     type: memory
///     id: device/00-00-5e-00-53-01/memory/<uuid>
///     title: The PS5 is my son's
///     timestamp: 2026-12-02T09:30:00Z
///     tags: [fact]
///     memory-kind: fact
///     memory-author: person
///     memory-review: approved
///     …
///     ---
///
///     ## Memory
///     The PS5 is my son's.
///
///     ## Provenance
///     - Entered on the Memory page [ref: none]
public struct MemoryNotebook: Sendable {
    public let store: KnowledgeStore

    static let pageType = "memory"
    static let memorySection = "Memory"
    static let provenanceSection = "Provenance"
    /// Longer than any useful memory; keeps a runaway proposal from filling a page.
    public static let maxLength = 500

    public init(store: KnowledgeStore) {
        self.store = store
    }

    // MARK: - Capture

    /// Add a memory. The person's are approved at once; others start pending. If a live memory with the same
    /// normalised text and kind already exists in `scope`, the new source is folded into it instead.
    @discardableResult
    public func add(_ text: String, kind: MemoryKind, scope: MemoryScope, author: MemoryAuthor,
                    provenance: MemoryProvenance, supersedes: UUID? = nil, rule: String? = nil, now: Date = .now) throws -> MemoryItem {
        // A rule must be one the app understands, for this scope; anything else is refused rather than stored.
        if let rule, AlertPreference.parse(rule, device: scope.deviceID) == nil { throw MemoryError.invalidRule(rule) }
        var clean = UntrustedText.clean(text)
        guard !clean.isEmpty, !MemoryText.normalize(clean).isEmpty else { throw MemoryError.emptyText }
        guard provenance.isValid else { throw MemoryError.missingProvenance }
        if author != .person {
            let screened = UntrustedText.screen(clean, maxLength: Self.maxLength, maxWords: nil)
            if let why = screened.reason { throw MemoryError.untrusted(why) }
        }
        clean = String(clean.prefix(Self.maxLength))

        let key = MemoryText.normalize(clean)
        if supersedes == nil, rule == nil,
           var existing = items(in: scope).first(where: { $0.isLive && $0.kind == kind && $0.rule == nil && MemoryText.normalize($0.text) == key }) {
            if existing.provenance != provenance, !existing.corroboration.contains(provenance) {
                existing.corroboration.append(provenance)
                // The person saying it is the review: an assistant's pending guess they repeat becomes theirs.
                if author == .person, existing.review == .pending {
                    existing.review = .approved
                    existing.reviewedAt = Self.wholeSecond(now)
                }
                try save(existing)
            }
            return existing
        }
        let byPerson = author == .person
        let item = MemoryItem(scope: scope, kind: kind, text: clean, author: author, provenance: provenance,
                              createdAt: Self.wholeSecond(now), review: byPerson ? .approved : .pending,
                              reviewedAt: byPerson ? Self.wholeSecond(now) : nil, supersedes: supersedes, rule: rule)
        try save(item)
        if byPerson { try retireSuperseded(by: item) }
        return item
    }

    public func save(_ item: MemoryItem) throws {
        guard item.provenance.isValid else { throw MemoryError.missingProvenance }
        try store.write(Self.page(for: item))
    }

    // MARK: - The person's review

    public func pending() -> [MemoryItem] {
        allItems().filter { $0.review == .pending && $0.supersededBy == nil && $0.retiredAt == nil }
    }

    /// Approve a pending memory; an older one it supersedes is retired.
    @discardableResult
    public func approve(_ id: UUID, now: Date = .now) throws -> MemoryItem {
        var item = try pendingItem(id)
        item.review = .approved
        item.reviewedAt = Self.wholeSecond(now)
        try save(item)
        try retireSuperseded(by: item)
        return item
    }

    /// Reject a pending memory. It stays on disk (with history) but is never recalled or curated.
    @discardableResult
    public func reject(_ id: UUID, now: Date = .now) throws -> MemoryItem {
        var item = try pendingItem(id)
        item.review = .rejected
        item.reviewedAt = Self.wholeSecond(now)
        try save(item)
        return item
    }

    /// The person rewords a memory. Editing is reviewing: the result is approved. The old wording stays in
    /// the page's history.
    @discardableResult
    public func edit(_ id: UUID, text: String, kind: MemoryKind? = nil, now: Date = .now) throws -> MemoryItem {
        guard var item = find(id) else { throw MemoryError.notFound(id) }
        // A rule memory's text describes its rule; editing the words alone would leave the old rule in force.
        if let rule = item.rule { throw MemoryError.invalidRule(rule) }
        let clean = UntrustedText.clean(text)
        guard !clean.isEmpty else { throw MemoryError.emptyText }
        item.text = String(clean.prefix(Self.maxLength))
        if let kind { item.kind = kind }
        item.review = .approved
        item.reviewedAt = Self.wholeSecond(now)
        try save(item)
        return item
    }

    /// "No longer true": never recalled again, kept with its history.
    @discardableResult
    public func retire(_ id: UUID, now: Date = .now) throws -> MemoryItem {
        guard var item = find(id) else { throw MemoryError.notFound(id) }
        item.retiredAt = Self.wholeSecond(now)
        try save(item)
        return item
    }

    private func pendingItem(_ id: UUID) throws -> MemoryItem {
        guard let item = find(id) else { throw MemoryError.notFound(id) }
        guard item.review == .pending else { throw MemoryError.notPending(id, item.review) }
        return item
    }

    private func retireSuperseded(by item: MemoryItem) throws {
        if let old = item.supersedes, var older = self.item(old, in: item.scope), older.supersededBy == nil {
            older.supersededBy = item.id
            try save(older)
        }
    }

    // MARK: - Reads

    public func item(_ id: UUID, in scope: MemoryScope) -> MemoryItem? {
        store.read(KnowledgePageRef(scope: scope, slug: "memory/\(id.uuidString.lowercased())")).flatMap { Self.item(from: $0) }
    }

    public func find(_ id: UUID) -> MemoryItem? {
        for scope in store.scopes() { if let found = item(id, in: scope) { return found } }
        return nil
    }

    /// Every memory in `scope`, oldest first (any review state).
    public func items(in scope: MemoryScope) -> [MemoryItem] {
        store.list(scope, type: Self.pageType)
            .compactMap { Self.item(from: $0, scope: scope) }
            .sorted { ($0.createdAt, $0.id.uuidString) < ($1.createdAt, $1.id.uuidString) }
    }

    public func allItems() -> [MemoryItem] { store.scopes().flatMap { items(in: $0) } }

    /// The rules of every active memory: what currently changes Bandalf's behaviour.
    public func preferences() -> AlertPreferences {
        AlertPreferences(allItems().filter(\.isActive).compactMap { m in m.rule.flatMap { AlertPreference.parse($0, device: m.scope.deviceID) } })
    }

    /// Approved, unretired memories, newest first: those in `scopes` (nil = all) whose text has every term of
    /// `query` (an empty query returns all of them).
    public func recall(_ query: String = "", scopes: [MemoryScope]? = nil, limit: Int = 30) -> [MemoryItem] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
        return (scopes ?? store.scopes())
            .flatMap { items(in: $0) }
            .filter { $0.isActive && (q.isEmpty || MemoryText.matches($0.text, query: q)) }
            .sorted { $0.createdAt > $1.createdAt }
            .prefix(limit)
            .map { $0 }
    }

    // MARK: - Page encoding

    private enum Key {
        static let kind = "memory-kind"
        static let author = "memory-author"
        static let review = "memory-review"
        static let created = "memory-created"
        static let reviewedAt = "memory-reviewed-at"
        static let supersedes = "memory-supersedes"
        static let supersededBy = "memory-superseded-by"
        static let retiredAt = "memory-retired-at"
        static let rule = "memory-rule"
    }

    static func page(for item: MemoryItem) -> KnowledgePage {
        // Every key is always written (empty = unset), so a cleared field can't come back through the store's
        // carry-forward of on-disk extras.
        let extras: [String: String] = [
            Key.kind: item.kind.rawValue,
            Key.author: item.author.rawValue,
            Key.review: item.review.rawValue,
            Key.created: OKFFormat.date(item.createdAt),
            Key.reviewedAt: item.reviewedAt.map(OKFFormat.date) ?? "",
            Key.supersedes: item.supersedes.map { $0.uuidString.lowercased() } ?? "",
            Key.supersededBy: item.supersededBy.map { $0.uuidString.lowercased() } ?? "",
            Key.retiredAt: item.retiredAt.map(OKFFormat.date) ?? "",
            Key.rule: item.rule ?? "",
        ]
        let provenance = ([item.provenance] + item.corroboration).map { "- \(line(for: $0))" }.joined(separator: "\n")
        return KnowledgePage(ref: item.ref, type: pageType, title: title(for: item.text), tags: [item.kind.rawValue],
                             timestamp: item.createdAt,
                             sections: [KnowledgeSection(memorySection, bodySafe(item.text)),
                                        KnowledgeSection(provenanceSection, provenance)],
                             extras: extras)
    }

    static func item(from page: KnowledgePage, scope: MemoryScope? = nil) -> MemoryItem? {
        let slug = page.ref.slug
        guard page.type == pageType, slug.hasPrefix("memory/"),
              let id = UUID(uuidString: String(slug.dropFirst("memory/".count))),
              let text = page.section(memorySection), !text.isEmpty else { return nil }
        let sources = (page.section(provenanceSection) ?? "")
            .components(separatedBy: "\n")
            .filter { $0.hasPrefix("- ") }
            .compactMap { provenance(from: String($0.dropFirst(2))) }
        guard let primary = sources.first else { return nil } // no source, not a memory
        func value(_ key: String) -> String? { page.extras[key].flatMap { $0.isEmpty ? nil : $0 } }
        return MemoryItem(
            id: id, scope: scope ?? page.ref.scope,
            kind: value(Key.kind).flatMap(MemoryKind.init(rawValue:)) ?? .fact,
            text: text,
            // A page without an author (hand-written in an editor) is the person's.
            author: value(Key.author).flatMap(MemoryAuthor.init(rawValue:)) ?? .person,
            provenance: primary, corroboration: Array(sources.dropFirst()),
            createdAt: value(Key.created).flatMap(OKFFormat.date(from:)) ?? page.timestamp,
            review: value(Key.review).flatMap(ReviewState.init(rawValue:)) ?? .pending,
            reviewedAt: value(Key.reviewedAt).flatMap(OKFFormat.date(from:)),
            supersedes: value(Key.supersedes).flatMap(UUID.init(uuidString:)),
            supersededBy: value(Key.supersededBy).flatMap(UUID.init(uuidString:)),
            retiredAt: value(Key.retiredAt).flatMap(OKFFormat.date(from:)),
            rule: value(Key.rule))
    }

    /// `<source> [ref: <reference|none>]`: the list is always written so a source ending in brackets can't be
    /// misread as metadata.
    static func line(for p: MemoryProvenance) -> String {
        let source = p.source.replacingOccurrences(of: "\n", with: " ").trimmingCharacters(in: .whitespaces)
        return MemoryText.withMetadata(source, [("ref", p.reference ?? "none")])
    }

    static func provenance(from line: String) -> MemoryProvenance? {
        let split = MemoryText.splitMetadata(line)
        let source = split.text.trimmingCharacters(in: .whitespaces)
        guard !source.isEmpty else { return nil }
        let ref = split.metadata["ref"]
        return MemoryProvenance(source: source, reference: ref == "none" ? nil : ref)
    }

    private static func title(for text: String) -> String {
        let flat = text.replacingOccurrences(of: "\n", with: " ")
        return flat.count > 80 ? String(flat.prefix(79)) + "…" : flat
    }

    /// A memory line starting `## ` would open a new section on read; indent it by one space.
    private static func bodySafe(_ text: String) -> String {
        text.components(separatedBy: "\n").map { $0.hasPrefix("## ") ? " " + $0 : $0 }.joined(separator: "\n")
    }

    /// Pages store second precision; truncating up front keeps an item equal to itself after a round trip.
    static func wholeSecond(_ date: Date) -> Date {
        Date(timeIntervalSinceReferenceDate: date.timeIntervalSinceReferenceDate.rounded(.down))
    }
}
