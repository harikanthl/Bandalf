// SPDX-License-Identifier: GPL-3.0-or-later
//
// The app's side of the router lab (RouterLearning.RouterLab, in BandalfKit): it supplies the configured router and
// its Keychain login, the person's Allow for probing, and where recipes are saved, then serves the lab's four tools
// through the ToolRegistry, so the MCP server, the relay and Bandalf's own learner all get the same ones.

import BandalfCore
import Foundation
import Observation
import OperatorLLM
import RouterKit
import RouterLearning

@MainActor
final class RouterLabTools {
    let lab: RouterLab

    init(monitor: Monitor, registry: ToolRegistry) {
        let grantTool = AgentTool(name: "router_probe", title: "Let an AI assistant study your router for 10 minutes",
                                  description: "It sends read requests to your router's admin pages, signed in with your router login, to learn how to list devices. Bandalf refuses anything that looks like a change and hides your password from it.",
                                  confirm: true) { _ in "" }
        lab = RouterLab(.init(
            router: { [unowned monitor] in
                let c = monitor.config
                return LabRouter(host: c.host, username: c.username,
                                 password: Keychain.routerPassword(host: c.host, username: c.username) ?? "",
                                 kind: c.kind, pinnedFingerprint: c.pinnedFingerprint)
            },
            approveProbing: { [unowned registry] client, host in
                await registry.approvals.ask(tool: grantTool, args: ["router": host, "for": "10 minutes"], client: client)
            },
            savedRecipes: { RecipeStore.all() },
            save: { [unowned monitor] recipe, useNow, pin in
                try RecipeStore.save(recipe)
                guard useNow else { return "Saved \"\(recipe.name)\". Bandalf will recognise this router from now on." }
                var config = monitor.config
                config.kind = .recipe
                config.recipeName = recipe.name
                config.pinnedFingerprint = pin
                monitor.completeSetup(config, password: "")
                return "Saved \"\(recipe.name)\" and switched Bandalf to it. Devices appear within a minute."
            }))
        let lab = lab
        registry.add(lab.tools.map { t in
            AgentTool(name: t.name, title: t.title, description: t.description, properties: t.properties, required: t.required,
                      readOnly: t.readOnly, confirm: t.confirm) { args in
                try await lab.call(t.name, args, client: ToolRegistry.currentClient)
            }
        })
    }
}

// MARK: - The learner, in the app

/// Bandalf's own learner (RouterLearning.RouterLearner) with the Ask Bandalf model, a log the person watches, and
/// every tool call going through the registry, so saving waits on their Allow.
@MainActor
@Observable
final class RouterLearnerModel {
    enum State: Equatable { case idle, running, done(String), failed(String) }
    private(set) var state: State = .idle
    private(set) var log: [String] = []

    @ObservationIgnored private let registry: ToolRegistry
    @ObservationIgnored private let chat: ChatModel
    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private var runID = 0

    init(registry: ToolRegistry, chat: ChatModel) {
        self.registry = registry
        self.chat = chat
    }

    var canRun: Bool { chat.isReady && chat.provider.wire != .appleOnDevice }

    func start() {
        guard state != .running, canRun else { return }
        state = .running
        log = ["Started with \(chat.provider.name) · \(chat.model)"]
        runID += 1
        let id = runID
        task = Task { await run(id) }
    }

    func stop() { task?.cancel(); runID += 1; state = .idle }

    private func run(_ id: Int) async {
        let specs = registry.tools.filter { RouterLab.toolNames.contains($0.name) }.map(ChatModel.spec)
        do {
            let (client, model) = try chat.agentClient()
            let outcome = try await RouterLearner.run(
                client: client, model: model, host: registry.monitor.config.host, tools: specs,
                call: { [weak self] call in
                    guard let self, id == self.runID else { return (false, "stopped") }
                    let r = await ToolRegistry.$fromOutside.withValue(true) {
                        await self.registry.call(call.name, call.arguments, client: "Bandalf router learner")
                    }
                    return (r.ok, r.text)
                },
                onStep: { [weak self] step in
                    guard let self, id == self.runID else { return }
                    let path = (try? JSONSerialization.jsonObject(with: Data(step.arguments.utf8)) as? [String: Any])?["path"] as? String
                    self.log.append("\(step.tool)\(path.map { " \($0)" } ?? "") → \(step.ok ? "ok" : "failed: \(step.result.prefix(120))")")
                })
            if id == runID { state = .done(outcome.summary.isEmpty ? "Finished." : outcome.summary) }
        } catch is CancellationError {
            if id == runID { state = .idle }
        } catch {
            if id == runID { state = .failed(ChatModel.explain(error)) }
        }
    }
}
