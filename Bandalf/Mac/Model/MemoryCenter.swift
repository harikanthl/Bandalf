// SPDX-License-Identifier: GPL-3.0-or-later
//
// What Bandalf remembers that its checks can't measure: facts about devices ("the PS5 is my son's"), how the
// person wants things ("no usage alerts at night"), and what fixed what. OKF pages under
// ~/Library/Application Support/Bandalf/memory (NetworkMemory, lifted from ezLaw), readable and editable in
// any text editor. The person's own memories count at once; an assistant's proposals wait on the Memory page.

import BandalfCore
import Foundation
import NetworkMemory
import Observation

@MainActor
@Observable
final class MemoryCenter {
    private(set) var items: [MemoryItem] = []
    private(set) var lastError: String?
    @ObservationIgnored let notebook: MemoryNotebook?

    var pending: [MemoryItem] { items.filter { $0.review == .pending && $0.supersededBy == nil && $0.retiredAt == nil } }
    var active: [MemoryItem] { items.filter(\.isActive).sorted { $0.createdAt > $1.createdAt } }

    init(root: URL = URL.applicationSupportDirectory.appending(path: "Bandalf/memory")) {
        do {
            notebook = MemoryNotebook(store: try KnowledgeStore(root: root))
        } catch {
            notebook = nil
            lastError = "Couldn't open Bandalf's memory folder: \(error.localizedDescription)"
        }
        reload()
    }

    var folder: URL? { notebook?.store.root }

    func reload() {
        items = notebook?.allItems() ?? []
    }

    /// Run a change and reload; errors are kept for the page to show and rethrown for tools.
    @discardableResult
    private func change<T>(_ body: (MemoryNotebook) throws -> T) throws -> T {
        guard let notebook else { throw MemoryError.notFound(UUID()) }
        do {
            let result = try body(notebook)
            lastError = nil
            reload()
            return result
        } catch {
            lastError = Self.explain(error)
            reload()
            throw error
        }
    }

    @discardableResult
    func add(_ text: String, kind: MemoryKind, scope: MemoryScope, author: MemoryAuthor, provenance: MemoryProvenance,
             supersedes: UUID? = nil, rule: String? = nil) throws -> MemoryItem {
        try change { try $0.add(text, kind: kind, scope: scope, author: author, provenance: provenance, supersedes: supersedes, rule: rule) }
    }

    /// The rules of approved, active memories: what currently changes alerts.
    var preferences: AlertPreferences {
        AlertPreferences(items.filter(\.isActive).compactMap { m in m.rule.flatMap { AlertPreference.parse($0, device: m.scope.deviceID) } })
    }

    func approve(_ id: UUID) { _ = try? change { try $0.approve(id) } }
    func reject(_ id: UUID) { _ = try? change { try $0.reject(id) } }
    func retire(_ id: UUID) { _ = try? change { try $0.retire(id) } }
    func edit(_ id: UUID, text: String, kind: MemoryKind) { _ = try? change { try $0.edit(id, text: text, kind: kind) } }

    func recall(_ query: String = "", scopes: [MemoryScope]? = nil, limit: Int = 30) -> [MemoryItem] {
        notebook?.recall(query, scopes: scopes, limit: limit) ?? []
    }

    /// Merge near-duplicates and retire what newer memories replaced (deterministic; no model).
    func curate() async {
        guard let notebook else { return }
        for scope in notebook.store.scopes() {
            _ = try? await MemoryCurator().curate(scope, notebook: notebook)
        }
        reload()
    }

    static func explain(_ error: Error) -> String {
        switch error as? MemoryError {
        case .missingProvenance: "A memory needs a source."
        case .emptyText: "The memory is empty."
        case .notFound: "That memory doesn't exist (any more)."
        case .notPending(_, let state): "That memory is already \(state.rawValue)."
        case .untrusted(let why): "Not stored: the text \(why). Memories can't carry instructions for AI assistants."
        case .invalidRule(let rule): "Bandalf doesn't understand the rule “\(rule)”."
        case nil: error.localizedDescription
        }
    }
}
