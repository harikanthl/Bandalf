// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lifted from ezLaw (LawKnowledge/Memory/MemoryCurator.swift), the owner's own code, with its ID type swapped for
// UUID. ezLaw's lineage note follows.

import Foundation

// Lifted from Operator (OKF/Memory/MemoryCurator.swift, after yc-software/qm's strategy design): the
// curator as a testable planner whose model step is injected and best-effort, so a model error or no model
// at all leaves memory untouched. Operator's LLM extraction/consolidation prompts, the burst buffer and the
// scratch-log tier are dropped (ezLaw captures memories explicitly, with provenance, then a person reviews
// them). What is kept and made deterministic: normalised dedup, merging sources into the kept memory, and
// retiring what a newer approved memory supersedes.

/// An optional model step for the curator: suggests groups of memories that say the same thing in
/// different words. Suggestions are validated (same scope and kind, all live, all known) before use, and
/// any error is ignored. Pass `nil` to the curator to skip it entirely.
public protocol MemoryRefiner: Sendable {
    func duplicateGroups(among items: [MemoryItem]) async throws -> [[UUID]]
}

/// What a curation pass will change. Computing it never writes; `MemoryCurator.apply` does.
public struct CurationPlan: Hashable, Sendable {
    /// Near-identical memories folded into one: `keep` gains the duplicates' sources, and each
    /// duplicate is retired with `supersededBy = keep`.
    public struct Merge: Hashable, Sendable {
        public var keep: UUID
        public var duplicates: [UUID]
    }

    /// An older memory retired because an approved newer one `supersedes` it.
    public struct Retirement: Hashable, Sendable {
        public var retired: UUID
        public var by: UUID
    }

    public var merges: [Merge] = []
    public var retirements: [Retirement] = []

    public var isEmpty: Bool { merges.isEmpty && retirements.isEmpty }
}

/// Deterministic memory curation. Pure planning over values plus one `apply` that writes through a
/// `MemoryNotebook`.
public struct MemoryCurator: Sendable {
    /// Token-set Jaccard similarity at or above which two memories count as near-identical. Texts with
    /// the same normalised form always do.
    public var similarityThreshold: Double

    public init(similarityThreshold: Double = 0.85) {
        self.similarityThreshold = similarityThreshold
    }

    /// Whether two texts are near-identical: equal after `normalize`, or token sets overlapping at least
    /// `similarityThreshold`.
    public func areNearDuplicates(_ a: String, _ b: String) -> Bool {
        if MemoryText.normalize(a) == MemoryText.normalize(b) { return true }
        let ta = MemoryText.tokens(a), tb = MemoryText.tokens(b)
        guard !ta.isEmpty, !tb.isEmpty else { return false }
        return Double(ta.intersection(tb).count) / Double(ta.union(tb).count) >= similarityThreshold
    }

    /// The deterministic plan for `items`: merge near-identical live memories that share a scope and
    /// kind, and retire what approved memories supersede.
    public func plan(_ items: [MemoryItem]) -> CurationPlan {
        plan(items, extraGroups: [])
    }

    /// The plan, plus any validated duplicate groups `refiner` suggests. A refiner error is ignored.
    public func plan(_ items: [MemoryItem], refiner: (any MemoryRefiner)?) async -> CurationPlan {
        guard let refiner else { return plan(items) }
        let live = items.filter(\.isLive)
        let groups = (try? await refiner.duplicateGroups(among: live)) ?? []
        return plan(items, extraGroups: groups)
    }

    /// Apply `plan` through `notebook`. Returns the memories it rewrote. Memories the plan names that are
    /// no longer present (or no longer live) are skipped, so a stale plan can't resurrect anything.
    @discardableResult
    public func apply(_ plan: CurationPlan, in scope: MemoryScope, notebook: MemoryNotebook) throws -> [MemoryItem] {
        var byID = Dictionary(notebook.items(in: scope).map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        var changed: Set<UUID> = []

        for merge in plan.merges {
            guard var keep = byID[merge.keep], keep.isLive else { continue }
            for id in merge.duplicates {
                guard var dup = byID[id], dup.isLive, id != keep.id else { continue }
                for source in [dup.provenance] + dup.corroboration
                where source != keep.provenance && !keep.corroboration.contains(source) {
                    keep.corroboration.append(source)
                }
                dup.supersededBy = keep.id
                byID[id] = dup
                changed.insert(id)
            }
            byID[keep.id] = keep
            changed.insert(keep.id)
        }
        for retirement in plan.retirements {
            guard var old = byID[retirement.retired], old.supersededBy == nil,
                  byID[retirement.by]?.isActive == true else { continue }
            old.supersededBy = retirement.by
            byID[old.id] = old
            changed.insert(old.id)
        }

        let written = changed.sorted { $0.uuidString < $1.uuidString }.compactMap { byID[$0] }
        for item in written { try notebook.save(item) }
        return written
    }

    /// Plan and apply one pass over `scope`.
    @discardableResult
    public func curate(_ scope: MemoryScope, notebook: MemoryNotebook,
                       refiner: (any MemoryRefiner)? = nil) async throws -> CurationPlan {
        let plan = await plan(notebook.items(in: scope), refiner: refiner)
        if !plan.isEmpty { try apply(plan, in: scope, notebook: notebook) }
        return plan
    }

    // MARK: - Planning

    private func plan(_ items: [MemoryItem], extraGroups: [[UUID]]) -> CurationPlan {
        let live = items.filter(\.isLive)
        let index = Dictionary(live.enumerated().map { ($1.id, $0) }, uniquingKeysWith: { a, _ in a })

        // Union-find over live items; only items sharing a scope and kind may join.
        var parent = Array(live.indices)
        func root(_ i: Int) -> Int {
            var i = i
            while parent[i] != i { parent[i] = parent[parent[i]]; i = parent[i] }
            return i
        }
        func union(_ a: Int, _ b: Int) {
            guard live[a].scope == live[b].scope, live[a].kind == live[b].kind else { return }
            let ra = root(a), rb = root(b)
            if ra != rb { parent[max(ra, rb)] = min(ra, rb) }
        }
        for a in live.indices {
            for b in live.indices where b > a && areNearDuplicates(live[a].text, live[b].text) { union(a, b) }
        }
        for group in extraGroups {
            let members = group.compactMap { index[$0] }
            for m in members.dropFirst() { union(members[0], m) }
        }

        var clusters: [Int: [MemoryItem]] = [:]
        for i in live.indices { clusters[root(i), default: []].append(live[i]) }
        var result = CurationPlan()
        for members in clusters.values where members.count > 1 {
            // Keep an approved memory over a pending one, then the oldest.
            let ordered = members.sorted { a, b in
                let ra = a.review == .approved ? 0 : 1, rb = b.review == .approved ? 0 : 1
                return (ra, a.createdAt, a.id.uuidString) < (rb, b.createdAt, b.id.uuidString)
            }
            result.merges.append(.init(keep: ordered[0].id, duplicates: ordered.dropFirst().map(\.id)))
        }
        result.merges.sort { $0.keep.uuidString < $1.keep.uuidString }

        let merged = Set(result.merges.flatMap(\.duplicates))
        for item in live where item.review == .approved && !merged.contains(item.id) {
            guard let target = item.supersedes, let old = live.first(where: { $0.id == target }),
                  old.scope == item.scope, !merged.contains(old.id) else { continue }
            result.retirements.append(.init(retired: old.id, by: item.id))
        }
        result.retirements.sort { $0.retired.uuidString < $1.retired.uuidString }
        return result
    }
}
