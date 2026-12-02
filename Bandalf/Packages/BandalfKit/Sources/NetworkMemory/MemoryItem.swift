// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lifted from ezLaw (LawKnowledge/Memory/MemoryItem.swift), the owner's own code. Changed for Bandalf: the
// kinds suit a home network, provenance points at Bandalf's own records (a finding, a scan, a chat) instead
// of a document page, and each memory records who wrote it, because that decides whether it needs review.

import Foundation

public enum MemoryKind: String, Hashable, Sendable, Codable, CaseIterable {
    /// Something true about the home or a device ("The PS5 is my son's", "This is the doorbell camera").
    case fact
    /// How the person wants Bandalf to behave ("No alerts about the PS5's downloads at night").
    case preference
    /// What fixed what ("Changing the Wi-Fi password removed the unknown device").
    case lesson
}

/// Only `approved` memories are ever recalled.
public enum ReviewState: String, Hashable, Sendable, Codable, CaseIterable {
    case pending, approved, rejected
}

/// Who wrote a memory. The person's own are approved as they're written; everything else waits for them.
public enum MemoryAuthor: String, Hashable, Sendable, Codable {
    /// Typed in Bandalf by the person.
    case person
    /// Proposed by an AI assistant (the in-app chat, or one connected over MCP or the relay).
    case assistant
    /// Proposed by one of Bandalf's own checks.
    case bandalf
}

/// Where a memory came from. Every memory has one (a memory without a source is refused).
public struct MemoryProvenance: Hashable, Sendable, Codable {
    /// Human-readable: "Told in Ask Bandalf, 2 Dec", "Security scan, 2 Dec", "Entered on the Memory page".
    public var source: String
    /// A Bandalf record it points at, when there is one: "finding:<id>", "scan:<id>", "chat:<date>".
    public var reference: String?

    public init(source: String, reference: String? = nil) {
        self.source = source
        self.reference = reference
    }

    public var isValid: Bool { !source.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
}

/// One memory, stored as an OKF page (`type: memory`) at `<scope>/memory/<id>.md`.
public struct MemoryItem: Identifiable, Hashable, Sendable {
    public var id: UUID
    public var scope: MemoryScope
    public var kind: MemoryKind
    public var text: String
    public var author: MemoryAuthor
    public var provenance: MemoryProvenance
    /// Further sources folded in when the same thing was learned again.
    public var corroboration: [MemoryProvenance]
    public var createdAt: Date
    public var review: ReviewState
    public var reviewedAt: Date?
    /// The older memory this one replaces; retired once this one is approved.
    public var supersedes: UUID?
    /// Set when retired, by a newer memory or as a duplicate of a kept one.
    public var supersededBy: UUID?
    /// Set when the person retires it ("no longer true").
    public var retiredAt: Date?
    /// For a preference that changes what Bandalf does: its machine form (BandalfCore.AlertPreference), e.g.
    /// "quiet-hours 23:00-07:00". Applied only while the memory is active.
    public var rule: String?

    public init(id: UUID = UUID(), scope: MemoryScope, kind: MemoryKind, text: String, author: MemoryAuthor,
                provenance: MemoryProvenance, corroboration: [MemoryProvenance] = [], createdAt: Date = .now,
                review: ReviewState = .pending, reviewedAt: Date? = nil, supersedes: UUID? = nil, supersededBy: UUID? = nil,
                retiredAt: Date? = nil, rule: String? = nil) {
        self.id = id
        self.scope = scope
        self.kind = kind
        self.text = text
        self.author = author
        self.provenance = provenance
        self.corroboration = corroboration
        self.createdAt = createdAt
        self.review = review
        self.reviewedAt = reviewedAt
        self.supersedes = supersedes
        self.supersededBy = supersededBy
        self.retiredAt = retiredAt
        self.rule = rule
    }

    /// Approved and not retired: the only memories recall returns.
    public var isActive: Bool { review == .approved && supersededBy == nil && retiredAt == nil }
    /// Not rejected and not retired: the memories the curator considers.
    public var isLive: Bool { review != .rejected && supersededBy == nil && retiredAt == nil }

    public var ref: KnowledgePageRef { KnowledgePageRef(scope: scope, slug: "memory/\(id.uuidString.lowercased())") }
}

public enum MemoryError: Error, Equatable, Sendable {
    case missingProvenance
    case emptyText
    case notFound(UUID)
    /// Review only moves a memory out of `pending`.
    case notPending(UUID, ReviewState)
    /// Text that reads as instructions to an AI, from a device or an assistant, isn't stored.
    case untrusted(String)
    /// A rule the app doesn't understand, or a device rule without a device.
    case invalidRule(String)
}
