// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lifted from ezLaw (Packages/EzLawKit/Sources/LawKnowledge), the owner's own code, unchanged apart from this
// header. ezLaw's own lineage notes follow.

import Foundation

// Lifted from Operator (Packages/OperatorCore/Sources/OperatorCore/OKF/OKFFormat.swift), itself adapted
// from MuseDrop's `MemoryWikiFormat`. Ported as-is; ezLaw additions are `sections(in:)` and `tags(from:)`,
// the parse-side inverses `KnowledgeStore` needs to turn a page back into a value.
//
// Adapted from the shipped MuseDrop `MemoryWikiFormat` (the founder's OKF implementation):
// its generic, non-`Memory` primitives (conceptPage / splitFrontmatter / section / validate /
// slugify / date / standardLink / linkTargets / normalizeLinks / yamlScalar) are ported here;
// the `Memory`/`MemoryScope`/`MemoryKind`/confidence coupling is dropped.

/// The OKF page ⇄ Markdown contract — pure, dependency-free (no YAML lib) serialise/parse of a
/// Google **Open Knowledge Format v0.1** concept page: `---`-fenced YAML frontmatter (required
/// key `type`; recommended `id`/`title`/`description`/`tags`/`timestamp`) + `## heading` body
/// sections. Cross-refs are standard markdown links (`[text](/path.md)`); `[[wikilinks]]` are
/// accepted on read and normalised to standard on write.
///
/// Ported from the shipped MuseDrop `MemoryWikiFormat` (its generic, non-`Memory` primitives);
/// the `Memory`-specific serialisation is dropped.
public enum OKFFormat {

    /// Frontmatter keys `conceptPage` owns and emits itself. Any other key found on parse is an
    /// *extra* (hand-authored / from another OKF tool) preserved verbatim on round-trip.
    static let ownedKeys: Set<String> = ["type", "id", "title", "description", "timestamp", "tags"]

    /// Build an OKF-conformant concept page. `id` is the page's identity (path minus `.md`).
    public static func conceptPage(type: String, id: String, title: String,
                                   description: String? = nil, tags: [String] = [],
                                   timestamp: Date = Date(),
                                   sections: [(heading: String, body: String)]) -> String {
        conceptPage(type: type, id: id, title: title, description: description, tags: tags,
                    timestamp: timestamp, sections: sections, extraFrontmatter: [:])
    }

    /// Byte-deterministic page builder with OKF extras preservation. `extraFrontmatter` carries
    /// any frontmatter keys `conceptPage` doesn't own (unknown / hand-authored / other-OKF-tool),
    /// re-emitted in stable (sorted) key order after the owned keys so a read→write cycle is
    /// lossless. Internal seam used by `KnowledgeStore.write`; not part of the frozen public API.
    static func conceptPage(type: String, id: String, title: String,
                            description: String?, tags: [String],
                            timestamp: Date,
                            sections: [(heading: String, body: String)],
                            extraFrontmatter: [String: String]) -> String {
        var front: [String] = []
        front.append("type: \(type)")
        front.append("id: \(id)")
        front.append("title: \(yamlScalar(title))")
        if let description, !description.isEmpty {
            front.append("description: \(yamlScalar(description))")
        }
        front.append("timestamp: \(date(timestamp))")
        front.append("tags: [\(tags.map(yamlScalar).joined(separator: ", "))]")
        // Preserve unknown / hand-authored keys verbatim, stable order (OKF tolerates extras).
        for key in extraFrontmatter.keys.sorted() where !ownedKeys.contains(key) {
            front.append("\(key): \(yamlScalar(extraFrontmatter[key] ?? ""))")
        }
        let body = sections
            .map { "## \($0.heading)\n\($0.body.trimmingCharacters(in: .whitespacesAndNewlines))\n" }
            .joined(separator: "\n")
        return "---\n\(front.joined(separator: "\n"))\n---\n\n\(body)"
    }

    /// The frontmatter keys a page carries that `conceptPage` doesn't own — the OKF "extras" a
    /// rewrite must preserve. Empty if the page has no frontmatter.
    static func extras(from text: String) -> [String: String] {
        guard let (front, _) = splitFrontmatter(text) else { return [:] }
        return front.filter { !ownedKeys.contains($0.key) }
    }

    /// Split `---\n<front>\n---\n<body>` → (frontmatter dict, body), or nil if no frontmatter.
    public static func splitFrontmatter(_ text: String) -> (front: [String: String], body: String)? {
        let lines = text.components(separatedBy: "\n")
        guard lines.first?.trimmingCharacters(in: .whitespaces) == "---" else { return nil }
        guard let close = lines.dropFirst().firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "---" }) else {
            return nil
        }
        var front: [String: String] = [:]
        for line in lines[1..<close] {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            var value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            value = unquote(value)
            if !key.isEmpty { front[key] = value }
        }
        let body = lines[(close + 1)...].joined(separator: "\n")
        return (front, body)
    }

    /// Text under a `## <name>` heading up to the next `## ` or EOF.
    public static func section(_ name: String, in body: String) -> String? {
        let lines = body.components(separatedBy: "\n")
        guard let start = lines.firstIndex(where: {
            $0.trimmingCharacters(in: .whitespaces) == "## \(name)"
        }) else { return nil }
        var out: [String] = []
        for line in lines[(start + 1)...] {
            if line.hasPrefix("## ") { break }
            out.append(line)
        }
        return out.joined(separator: "\n")
    }

    /// OKF page-shape problems (empty = valid): frontmatter present, required `type`.
    public static func validate(_ text: String) -> [String] {
        var problems: [String] = []
        guard let (front, _) = splitFrontmatter(text) else {
            return ["missing YAML frontmatter (--- … ---)"]
        }
        // OKF v0.1 requires exactly one frontmatter key — `type`.
        if (front["type"] ?? "").isEmpty {
            problems.append("missing required OKF frontmatter key: type")
        }
        return problems
    }

    /// A filesystem/URL-safe slug of `text` (lowercased, non-alphanumerics → single dash).
    public static func slugify(_ text: String) -> String {
        let lowered = text.lowercased()
        var out = ""
        var lastDash = false
        for scalar in lowered.unicodeScalars {
            if CharacterSet.alphanumerics.contains(scalar) {
                out.unicodeScalars.append(scalar)
                lastDash = false
            } else if !lastDash {
                out.append("-")
                lastDash = true
            }
        }
        return out.trimmingCharacters(in: CharacterSet(charactersIn: "-"))
    }

    // MARK: - Dates (ISO8601, lossless)

    // A fresh formatter per call keeps the API concurrency-safe under Swift 6 strict checking
    // (`ISO8601DateFormatter` isn't `Sendable`, so no shared static instance).
    private static func isoFormatter() -> ISO8601DateFormatter {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }

    /// ISO8601 (internet date-time) string of `d`, and its inverse.
    public static func date(_ d: Date) -> String { isoFormatter().string(from: d) }
    public static func date(from s: String) -> Date? { isoFormatter().date(from: s) }

    // MARK: - Cross-reference links (OKF standard links; wikilinks accepted on read)

    /// A standard, bundle-absolute markdown link (`[text](/path.md)`) — OKF's on-disk link form.
    public static func standardLink(_ text: String, path: String) -> String {
        "[\(text)](\(absolutePath(path)))"
    }

    /// Normalise a bundle path to a leading-slash, `.md`-suffixed absolute reference.
    public static func absolutePath(_ path: String) -> String {
        var p = path.trimmingCharacters(in: .whitespaces)
        if !p.hasPrefix("/") { p = "/" + p }
        if !p.hasSuffix(".md") && !p.contains("#") { p += ".md" }
        return p
    }

    /// Every link target in a block, accepting both `[text](/path.md)` and `[[wikilink]]`,
    /// normalised to bundle-absolute standard form.
    public static func linkTargets(in text: String) -> [String] {
        var targets: [String] = []
        // [[wikilink]] — accept on read.
        for match in matches(of: "\\[\\[([^\\]]+)\\]\\]", in: text) {
            targets.append(absolutePath(match))
        }
        // [text](target) standard markdown links.
        for match in matches(of: "\\[[^\\]]*\\]\\(([^)]+)\\)", in: text) {
            let t = match.trimmingCharacters(in: .whitespaces)
            targets.append(t.hasPrefix("http") ? t : absolutePath(t))
        }
        return targets
    }

    /// Rewrite any `[[wikilink]]` in a block to its standard markdown form, so a hand-edited
    /// (or wikilink-authored) page converges to OKF on the next write. Standard links untouched.
    public static func normalizeLinks(_ text: String) -> String {
        var out = text
        for target in matches(of: "\\[\\[([^\\]]+)\\]\\]", in: text) {
            let display = (target as NSString).lastPathComponent
                .replacingOccurrences(of: ".md", with: "")
            out = out.replacingOccurrences(
                of: "[[\(target)]]",
                with: standardLink(display, path: target))
        }
        return out
    }

    // MARK: - Parse-side inverses (ezLaw)

    /// Every `## heading` section of a page body, in document order, each body trimmed. Text before the
    /// first heading is ignored (OKF puts nothing there).
    public static func sections(in body: String) -> [(heading: String, body: String)] {
        var out: [(heading: String, body: String)] = []
        var heading: String?
        var lines: [String] = []
        func flush() {
            if let heading {
                out.append((heading, lines.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)))
            }
        }
        for line in body.components(separatedBy: "\n") {
            if line.hasPrefix("## ") {
                flush()
                heading = String(line.dropFirst(3)).trimmingCharacters(in: .whitespaces)
                lines = []
            } else {
                lines.append(line)
            }
        }
        flush()
        return out
    }

    /// The inverse of the `tags: [a, "b, c"]` line `conceptPage` writes.
    public static func tags(from value: String?) -> [String] {
        guard var v = value?.trimmingCharacters(in: .whitespaces), !v.isEmpty else { return [] }
        if v.hasPrefix("[") && v.hasSuffix("]") { v = String(v.dropFirst().dropLast()) }
        var tags: [String] = []
        var current = ""
        var quoted = false
        var previous: Character?
        for ch in v {
            if ch == "\"" && previous != "\\" { quoted.toggle() }
            else if ch == "," && !quoted { tags.append(current); current = "" }
            else { current.append(ch) }
            previous = ch
        }
        tags.append(current)
        return tags.map { unquote($0.trimmingCharacters(in: .whitespaces)) }.filter { !$0.isEmpty }
    }

    // MARK: - Tiny helpers

    /// A frontmatter scalar that stays on one line — quote if it contains YAML-special
    /// characters. Good enough for our controlled key set (no multi-line values).
    private static func yamlScalar(_ s: String) -> String {
        let flat = s.replacingOccurrences(of: "\n", with: " ")
        if flat.contains(where: { ":[]{}#,\"".contains($0) }) || flat.hasPrefix(" ") || flat.hasSuffix(" ") {
            return "\"\(flat.replacingOccurrences(of: "\"", with: "\\\""))\""
        }
        return flat
    }

    private static func unquote(_ s: String) -> String {
        guard s.count >= 2, s.hasPrefix("\""), s.hasSuffix("\"") else { return s }
        return String(s.dropFirst().dropLast()).replacingOccurrences(of: "\\\"", with: "\"")
    }

    /// First capture group of every match of `pattern` in `text`.
    private static func matches(of pattern: String, in text: String) -> [String] {
        guard let re = try? NSRegularExpression(pattern: pattern) else { return [] }
        let ns = text as NSString
        return re.matches(in: text, range: NSRange(location: 0, length: ns.length)).compactMap {
            $0.numberOfRanges > 1 ? ns.substring(with: $0.range(at: 1)) : nil
        }
    }
}
