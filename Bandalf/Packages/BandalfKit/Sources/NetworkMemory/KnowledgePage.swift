// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lifted from ezLaw (Packages/EzLawKit/Sources/LawKnowledge), the owner's own code, unchanged apart from this
// header and the LawKit import. ezLaw's own lineage notes follow.

import Foundation

/// The address of one OKF page: its scope plus a scope-relative slug (no `.md`). A slug may contain `/`
/// to nest pages (`memory/<uuid>`, `precedents/notice-periods`); no segment may be empty or start with
/// `.`, which keeps pages out of the store's own hidden `.history/` and `.manifest.json`.
public struct KnowledgePageRef: Hashable, Sendable, Codable {
    public var scope: KnowledgeScope
    public var slug: String

    public init(scope: KnowledgeScope, slug: String) {
        self.scope = scope
        self.slug = slug
    }

    /// The page's path relative to the knowledge root, `.md` included.
    public var relativePath: String { "\(scope.relativeDirectory)/\(slug).md" }

    /// The OKF identity (`id` frontmatter): the root-relative path minus `.md`.
    public var okfID: String { "\(scope.relativeDirectory)/\(slug)" }

    var isValid: Bool {
        let segments = slug.split(separator: "/", omittingEmptySubsequences: false)
        return !segments.isEmpty && segments.allSatisfy { !$0.isEmpty && !$0.hasPrefix(".") && $0 != ".." }
    }
}

/// One `## heading` section of a page.
public struct KnowledgeSection: Hashable, Sendable, Codable {
    public var heading: String
    public var body: String

    public init(_ heading: String, _ body: String) {
        self.heading = heading
        self.body = body
    }
}

/// An OKF v0.1 concept page as a value: the owned frontmatter keys, the ordered sections, and any
/// frontmatter `extras` another tool (or a person) wrote, which are carried through every rewrite.
public struct KnowledgePage: Hashable, Sendable {
    public var ref: KnowledgePageRef
    /// OKF's one required key — what kind of concept this is (`memory`, `precedent`, `summary`, …).
    public var type: String
    public var title: String
    public var description: String?
    public var tags: [String]
    /// Second precision on disk (ISO 8601 internet date-time).
    public var timestamp: Date
    public var sections: [KnowledgeSection]
    /// Frontmatter keys `OKFFormat` doesn't own, preserved verbatim.
    public var extras: [String: String]

    public init(ref: KnowledgePageRef, type: String, title: String, description: String? = nil,
                tags: [String] = [], timestamp: Date = .now, sections: [KnowledgeSection],
                extras: [String: String] = [:]) {
        self.ref = ref
        self.type = type
        self.title = title
        self.description = description
        self.tags = tags
        self.timestamp = timestamp
        self.sections = sections
        self.extras = extras
    }

    /// The body of the first section titled `heading`.
    public func section(_ heading: String) -> String? {
        sections.first { $0.heading == heading }?.body
    }

    /// The page rendered as OKF Markdown. `[[wikilinks]]` in section bodies are normalised to standard
    /// links, so a hand-edited page converges to OKF on its next write.
    public var markdown: String {
        OKFFormat.conceptPage(type: type, id: ref.okfID, title: title, description: description, tags: tags,
                              timestamp: timestamp,
                              sections: sections.map { ($0.heading, OKFFormat.normalizeLinks($0.body)) },
                              extraFrontmatter: extras)
    }

    /// Parse an OKF page. Nil when the text has no frontmatter or no `type` (not an OKF page).
    public init?(ref: KnowledgePageRef, markdown text: String) {
        guard OKFFormat.validate(text).isEmpty, let (front, body) = OKFFormat.splitFrontmatter(text) else {
            return nil
        }
        self.ref = ref
        type = front["type"] ?? ""
        title = front["title"] ?? ref.slug
        description = front["description"].flatMap { $0.isEmpty ? nil : $0 }
        tags = OKFFormat.tags(from: front["tags"])
        timestamp = front["timestamp"].flatMap(OKFFormat.date(from:)) ?? .distantPast
        sections = OKFFormat.sections(in: body).map { KnowledgeSection($0.heading, $0.body) }
        extras = OKFFormat.extras(from: text)
    }
}
