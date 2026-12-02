// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lifted from ezLaw (Packages/EzLawKit/Sources/LawKnowledge), the owner's own code, unchanged apart from this
// header. ezLaw's own lineage notes follow.

import Foundation

// Lifted from Operator (OKF/Memory/MemoryNotebook.swift, itself ported from the MIT-licensed
// yc-software/qm memory design): the dedup `normalize` key, the trailing `[key: value; …]` metadata form
// (from the MIT-licensed Agent Memory Repo spec), the all-terms query match and the tail cap. Operator's
// dated-bullet notebook (one Markdown body per scope, a 300-fact cap, the consolidation marker) is
// dropped: ezLaw stores one OKF page per memory, so review state and provenance live on the item.

/// Pure text helpers for memory. No I/O, no clock.
enum MemoryText {

    /// The dedup key for a memory's text: bullet marker, leading `(YYYY-MM-DD)` capture date and trailing
    /// metadata stripped, whitespace collapsed, trailing punctuation dropped, lowercased. Metadata is
    /// bookkeeping ABOUT a fact, so the same fact learned in two places is one fact, not two.
    static func normalize(_ line: String) -> String {
        var s = replacingRegex("^\\s*[-*]\\s*", in: line, with: "")
        s = replacingRegex("^\\(\\d{4}-\\d\\d-\\d\\d\\)\\s*", in: s, with: "")
        s = splitMetadata(s).text
        s = replacingRegex("\\s+", in: s, with: " ")
        s = replacingRegex("[.!;:,\\s]+$", in: s, with: "")
        return s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    /// The word tokens of `text` (letters and digits), lowercased — the input to near-duplicate matching.
    static func tokens(_ text: String) -> Set<String> {
        Set(normalize(text).split { !$0.isLetter && !$0.isNumber }.map(String.init))
    }

    /// True when `text` contains every whitespace-split term of `query`, case-insensitively. An empty
    /// query matches nothing (Operator's `queryBullets` rule).
    static func matches(_ text: String, query: String) -> Bool {
        let terms = query.lowercased().split(whereSeparator: \.isWhitespace)
        guard !terms.isEmpty else { return false }
        let lowered = text.lowercased()
        return terms.allSatisfy { lowered.contains($0) }
    }

    /// Keep at most `maxChars` characters, favouring the tail.
    static func capTail(_ text: String, _ maxChars: Int) -> String {
        text.count > maxChars ? String(text.suffix(maxChars)) : text
    }

    // MARK: - Trailing metadata (`text [key: value; key: value]`)

    /// Text and trailing `[key: value; …]` metadata. Only a bracket list whose every item is a lowercase
    /// `key: value` (or bare `key`) counts — `uses arrays like [1, 2]` keeps its brackets.
    static func splitMetadata(_ text: String) -> (text: String, metadata: [String: String]) {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasSuffix("]"), let open = trimmed.range(of: " [", options: .backwards) else {
            return (text, [:])
        }
        let inner = trimmed[open.upperBound..<trimmed.index(before: trimmed.endIndex)]
        var metadata: [String: String] = [:]
        for item in inner.split(separator: ";") {
            let parts = item.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard let key = parts.first, !key.isEmpty,
                  key.allSatisfy({ $0.isLowercase || $0 == "_" || $0 == "-" }) else { return (text, [:]) }
            metadata[key] = parts.count > 1 ? parts[1] : "yes"
        }
        guard !metadata.isEmpty else { return (text, [:]) }
        return (String(trimmed[..<open.lowerBound]), metadata)
    }

    /// `text [k1: v1; k2: v2]` with keys in the given order — stable bytes, so an unchanged item rewrites
    /// to the same page (no spurious history).
    static func withMetadata(_ text: String, _ pairs: [(String, String)]) -> String {
        guard !pairs.isEmpty else { return text }
        return "\(text) [\(pairs.map { "\($0.0): \($0.1)" }.joined(separator: "; "))]"
    }

    /// ICU regex replace with `$n` template support.
    static func replacingRegex(_ pattern: String, in text: String, with template: String,
                               caseInsensitive: Bool = false) -> String {
        var options: NSRegularExpression.Options = []
        if caseInsensitive { options.insert(.caseInsensitive) }
        guard let re = try? NSRegularExpression(pattern: pattern, options: options) else { return text }
        let ns = text as NSString
        return re.stringByReplacingMatches(in: text, range: NSRange(location: 0, length: ns.length),
                                           withTemplate: template)
    }
}
