// SPDX-License-Identifier: GPL-3.0-or-later
//
// Bandalf's own agent for teaching itself a router: a model with the lab's four tools, in a loop. The app wraps it
// with a log the person watches and their Allow on saving; `bandalf-probe learn` runs it against a fake router.

import Foundation
import OperatorLLM

public enum RouterLearner {
    public static let prompt = """
    You are Bandalf's router learner. Goal: write a RouterRecipe so Bandalf can read this home router's device list
    (and per-device byte counters or the household total, if the router has them), then save it.

    Method:
    1. detect_router. Note the title, server, UPnP model and page_start.
    2. Find the web UI's API: fetch the login page and the JavaScript it loads (router_probe GET), look for the URLs
       it calls (e.g. /cgi-bin/…, /api/…, *.cgi, /goform/…, JSON-RPC endpoints) and how it logs in (form fields,
       hashing like md5/sha256 of the password, tokens in JSON or headers, cookies).
    3. Log in with router_probe using {{username}}/{{password}} templates (never ask for the password), remember
       the session token if there is one, then find the request that returns connected devices (MAC, IP, name) and,
       if present, byte counters. Many routers also have a WAN/traffic status request for the household total.
    4. Write the recipe, run test_router_recipe, fix paths until devices come back, then save_router_recipe.
    Rules: only read. Never try paths that change settings. Keep probes few and purposeful (under 40). If the router
    can't be read without changing settings, stop and explain. Finish with one short paragraph for the person.
    """

    /// One tool call as it happened, for the log and for checking afterwards what the model was shown.
    public struct Step: Sendable {
        public var tool: String
        public var arguments: String
        public var ok: Bool
        /// Exactly what the model read back.
        public var result: String
    }

    public struct Outcome: Sendable {
        /// The model's closing words.
        public var summary: String
        public var steps: [Step]
        /// Everything the model wrote, across rounds.
        public var modelText: String
        public var rounds: Int
        public var hitBudget: Bool
    }

    /// Runs the learner until the model stops calling tools, or `maxRounds` is spent.
    ///
    /// - call: runs one tool and returns (ok, text). The host decides how: the app goes through its tool registry,
    ///   so saving waits on the person's Allow.
    /// - onStep: each step as it finishes.
    @MainActor
    public static func run(client: any LLMToolClient, model: String, host: String, tools: [LLMToolSpec], maxRounds: Int = 40,
                           call: @escaping @MainActor (LLMToolCall) async -> (ok: Bool, text: String),
                           onStep: @escaping @MainActor (Step) -> Void = { _ in }) async throws -> Outcome {
        var steps: [Step] = []
        var text = ""
        // The model's words since its last tool call: its closing paragraph once it stops calling tools.
        var latest = ""
        let outcome = try await AgentLoop.run(
            messages: [LLMMessage(.system, prompt), LLMMessage(.user, "Teach Bandalf the router at \(host).")],
            tools: tools, maxRounds: maxRounds,
            round: { m, t in client.streamWithTools(messages: m, model: model, tools: t) },
            execute: { @MainActor c in
                latest = ""
                let r = await call(c)
                // Tool results are long; the model gets the first 12,000 characters, as it would in the app.
                let shown = r.ok ? String(r.text.prefix(12_000)) : "Error: \(r.text)"
                let step = Step(tool: c.name, arguments: c.argumentsJSON, ok: r.ok, result: shown)
                steps.append(step)
                onStep(step)
                return shown
            },
            onText: { text += $0; latest += $0 })
        return Outcome(summary: latest.trimmingCharacters(in: .whitespacesAndNewlines), steps: steps, modelText: text,
                       rounds: outcome.rounds, hitBudget: outcome.hitBudget)
    }
}
