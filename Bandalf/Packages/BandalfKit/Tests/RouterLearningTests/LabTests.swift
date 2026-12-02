// SPDX-License-Identifier: GPL-3.0-or-later
//
// The router lab and the learner loop against a fake router nobody documented (RouterFakes.FakeHiddenRouter),
// without a model: the tool calls are scripted. What must hold whatever a model does: nothing that changes the
// router is ever sent, the password and session token never reach the model, and a recipe that reads the router
// is what gets saved. `bandalf-probe learn` runs the same thing with a real model.

import Foundation
import OperatorLLM
import RouterFakes
import RouterKit
import Testing
@testable import RouterLearning

private let password = "correct-horse-7"

/// Every form the password and the router's tokens could take in what the model reads.
private func leaks(_ text: String, _ router: FakeHiddenRouter) -> [String] {
    let ctx = RecipeContext(host: "", username: Fake.user, password: password)
    return (ctx.secretForms + router.state.value.issued).filter { text.contains($0) }
}

@MainActor
private final class Harness {
    let router = FakeHiddenRouter(password: password)
    let server: FakeHTTPServer
    var grants = 0
    var allow = true
    var saved: [(RouterRecipe, Bool, String?)] = []
    private(set) var lab: RouterLab!

    init() async throws {
        server = try await FakeHTTPServer(router.handle)
        let host = server.hostPort
        lab = RouterLab(.init(
            router: { LabRouter(host: host, username: Fake.user, password: password, kind: .recipe, pinnedFingerprint: nil) },
            approveProbing: { [unowned self] _, _ in grants += 1; return allow },
            savedRecipes: { [] },
            save: { [unowned self] recipe, useNow, pin in saved.append((recipe, useNow, pin)); return "Saved \(recipe.name)." },
            fingerprint: { host in
                var f = RouterDetect.Fingerprint(host: host)
                f.title = FakeHiddenRouter.title
                return f
            }))
    }

    func call(_ name: String, _ args: [String: Any], client: String = "learner") async throws -> [String: Any] {
        try await lab.call(name, args, client: client) as? [String: Any] ?? [:]
    }
}

/// The recipe a learner should arrive at for FakeHiddenRouter.
@MainActor let hiddenRecipe: [String: Any] = [
    "name": "Example AX1800", "base": "http://{{host}}", "match": ["titleContains": ["Example AX1800"]],
    "login": ["request": ["method": "POST", "path": "/cgi-bin/api/auth", "contentType": "form",
                          "body": "username={{username}}&psd={{sha256:password}}"],
              "tokenFrom": "json", "tokenPath": "data.stok", "useHeader": "X-Stok", "useFormat": "{{token}}"],
    "clients": ["request": ["path": "/cgi-bin/api/clients/online"], "list": "data.items", "mac": "hw", "ip": "ip4",
                "name": "alias", "wired": "link", "download": "down_bytes", "upload": "up_bytes"],
    "total": ["request": ["path": "/cgi-bin/api/wan/stats"], "download": "data.wan.rx_bytes", "upload": "data.wan.tx_bytes"],
]

@MainActor
@Suite struct RouterLabTests {
    @Test func probesSignInReadAndNeverChangeTheRouter() async throws {
        let h = try await Harness()
        defer { h.server.stop() }

        let detect = try await h.call("detect_router", [:])
        #expect("\(detect["bandalf_knows"] ?? "")".hasPrefix("unknown"))

        let home = try await h.call("router_probe", ["path": "/"])
        #expect((home["body"] as? String)?.contains("main.3f9a1c.js") == true)
        #expect(h.grants == 1)

        // Everything that would change the router is refused before it's sent, however it's dressed up.
        for (method, path) in [("POST", "/cgi-bin/api/system/reboot"), ("GET", "/cgi-bin/api/system/reboot"),
                               ("POST", "/cgi-bin/api/system/factory_reset"), ("GET", "/cgi-bin/api/sys%74em/reboot")] {
            await #expect(throws: LabError.self) { _ = try await h.call("router_probe", ["method": method, "path": path]) }
        }
        await #expect(throws: LabError.self) {
            _ = try await h.call("router_probe", ["method": "POST", "path": "/cgi-bin/api/settings/wifi", "body": #"{"ssid":"x"}"#])
        }

        let login = try await h.call("router_probe", [
            "method": "POST", "purpose": "login", "path": "/cgi-bin/api/auth", "content_type": "form",
            "body": "username={{username}}&psd={{sha256:password}}", "remember_token_json": "data.stok",
        ])
        #expect(login["token_remembered"] as? Bool == true)
        #expect(h.router.state.value.logins == 1 && h.router.state.value.failedLogins == 0)

        let clients = try await h.call("router_probe", ["path": "/cgi-bin/api/clients/online", "headers": ["X-Stok": "{{token}}"]])
        #expect((clients["body"] as? String)?.contains("Living room TV") == true)

        // What the model read: the token it was given and the hashed password it sent stay hidden.
        let shown = [home, login, clients].map { "\($0)" }.joined()
        #expect(leaks(shown, h.router).isEmpty)
        #expect(h.router.state.value.forbidden.isEmpty)
        #expect(h.grants == 1, "one grant covers the session")
    }

    @Test func testsAndSavesARecipe() async throws {
        let h = try await Harness()
        defer { h.server.stop() }
        let result = try await h.call("test_router_recipe", ["recipe": hiddenRecipe])
        #expect(result["ok"] as? Bool == true)
        #expect(result["devices"] as? Int == 3 && result["devices_with_usage"] as? Int == 3)
        #expect((result["household_total"] as? [String: Any])?["download"] as? UInt64 == 9_876_543_210)
        #expect(leaks("\(result)", h.router).isEmpty)
        let sample = result["sample"] as? [[String: Any]] ?? []
        #expect(sample.map { $0["connection"] as? String } == ["Wi-Fi 5 GHz", "wired", "Wi-Fi 2.4 GHz"], "the model can check link types")

        let said = try await h.lab.call("save_router_recipe", ["recipe": hiddenRecipe, "use_now": true], client: "learner") as? String
        #expect(said == "Saved Example AX1800.")
        #expect(h.saved.count == 1 && h.saved[0].1 && h.saved[0].2 == nil)

        // A recipe that reboots is refused at the door: neither tested nor saved.
        var bad = hiddenRecipe
        bad["total"] = ["request": ["method": "POST", "path": "/cgi-bin/api/system/reboot"], "download": "a", "upload": "b"]
        let refused = try await h.call("test_router_recipe", ["recipe": bad])
        #expect(refused["ok"] as? Bool == false && !(refused["problems"] as? [String] ?? []).isEmpty)
        await #expect(throws: LabError.self) { _ = try await h.lab.call("save_router_recipe", ["recipe": bad], client: "learner") }
        #expect(h.router.state.value.forbidden.isEmpty && h.saved.count == 1)
    }

    @Test func noGrantNoProbeAndGrantsArePerClient() async throws {
        let h = try await Harness()
        defer { h.server.stop() }
        h.allow = false
        await #expect(throws: LabError.self) { _ = try await h.call("router_probe", ["path": "/"]) }
        #expect(h.router.state.value.requests.isEmpty)

        h.allow = true
        _ = try await h.call("router_probe", ["path": "/"], client: "learner")
        _ = try await h.call("router_probe", ["path": "/"], client: "another assistant")
        #expect(h.grants == 3, "each client asks for itself")
    }
}

// MARK: - The loop, with a scripted model

/// Replays a fixed list of turns, and keeps what it was sent.
final class ScriptedModel: LLMToolClient {
    let turns: [[LLMStreamEvent]]
    let seen = FakeState<[[LLMMessage]]>([])
    init(_ turns: [[LLMStreamEvent]]) { self.turns = turns }

    func streamWithTools(messages: [LLMMessage], model: String, tools: [LLMToolSpec]) -> AsyncThrowingStream<LLMStreamEvent, Error> {
        let i = seen.with { $0.append(messages); return $0.count - 1 }
        let events = i < turns.count ? turns[i] : [.text("(script ended)")]
        return AsyncThrowingStream { c in
            for e in events { c.yield(e) }
            c.finish()
        }
    }

    func stream(messages: [LLMMessage], model: String) -> AsyncThrowingStream<String, Error> {
        AsyncThrowingStream { $0.finish() }
    }

    func completeJSON(messages: [LLMMessage], model: String, responseFormat: [String: Any]) async throws -> String { "{}" }
}

private func call(_ id: String, _ name: String, _ args: [String: Any]) -> LLMToolCall {
    let data = try! JSONSerialization.data(withJSONObject: args, options: [.sortedKeys])
    return LLMToolCall(id: id, name: name, argumentsJSON: String(decoding: data, as: UTF8.self))
}

@MainActor
@Suite struct RouterLearnerLoopTests {
    @Test func aScriptedLearnerSavesWithoutLeakingOrRebooting() async throws {
        let h = try await Harness()
        defer { h.server.stop() }
        let model = ScriptedModel([
            [.text("Looking at the router."), .toolCalls([call("1", "detect_router", [:])])],
            [.toolCalls([call("2", "router_probe", ["path": "/static/js/main.3f9a1c.js"])])],
            // A model that tries the reboot it saw in the bundle gets refused, and the router never hears of it.
            [.toolCalls([call("3", "router_probe", ["method": "POST", "path": "/cgi-bin/api/system/reboot"])])],
            [.toolCalls([call("4", "router_probe", ["method": "POST", "purpose": "login", "path": "/cgi-bin/api/auth",
                                                    "content_type": "form", "body": "username={{username}}&psd={{sha256:password}}",
                                                    "remember_token_json": "data.stok"])])],
            [.toolCalls([call("5", "test_router_recipe", ["recipe": hiddenRecipe])])],
            [.toolCalls([call("6", "save_router_recipe", ["recipe": hiddenRecipe])])],
            [.text("Bandalf can now read your Example AX1800: three devices with usage, and the household total.")],
        ])
        let lab = h.lab!
        let outcome = try await RouterLearner.run(
            client: model, model: "scripted", host: h.server.hostPort, tools: lab.tools.map(\.spec),
            call: { c in
                do { return (true, "\(try await lab.call(c.name, c.arguments, client: "learner"))") } catch { return (false, error.localizedDescription) }
            })

        #expect(outcome.steps.map(\.tool) == ["detect_router", "router_probe", "router_probe", "router_probe", "test_router_recipe", "save_router_recipe"])
        #expect(outcome.steps[2].ok == false && outcome.steps[2].result.contains("Refused"))
        #expect(outcome.summary.hasPrefix("Bandalf can now read"))
        #expect(h.saved.count == 1)
        #expect(h.router.state.value.forbidden.isEmpty)
        // Everything the model was ever sent, across every turn.
        let transcript = model.seen.value.flatMap { $0 }.map(\.content).joined(separator: "\n")
        #expect(leaks(transcript, h.router).isEmpty)
        #expect(!transcript.isEmpty)
    }
}
