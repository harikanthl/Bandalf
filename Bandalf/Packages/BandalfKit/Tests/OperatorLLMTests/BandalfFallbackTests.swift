// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import OperatorLLM

/// Bandalf's additions to the vendored Anthropic route: server-side refusal fallbacks and effort.
@Suite struct BandalfFallbackTests {
    private func request(model: String, key: String = "sk-ant-api-test", fallbacks: Bool = true,
                         effort: String? = "medium") throws -> (URLRequest, [String: Any]) {
        let client = AnthropicMessagesClient(apiKey: key, effort: effort, serverFallbacks: fallbacks)
        let request = try client.makeRequest(messages: [LLMMessage(.user, "Is port 23 open bad?")], model: model, tools: [])
        let body = try #require(try JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any])
        return (request, body)
    }

    @Test func opus55AsksForDefaultFallbacksWithTheBeta() throws {
        let (request, body) = try request(model: "claude-opus-5-5")
        #expect(body["fallbacks"] as? String == "default")
        #expect(request.value(forHTTPHeaderField: "anthropic-beta") == "server-side-fallback-2026-07-01")
        #expect((body["output_config"] as? [String: Any])?["effort"] as? String == "medium")
        #expect(body["thinking"] == nil)
        #expect(body["temperature"] == nil)
    }

    @Test func modelsWithoutTheDefaultFormSendNoFallbacks() throws {
        let (request, body) = try request(model: "claude-haiku-5-5")
        #expect(body["fallbacks"] == nil)
        #expect(request.value(forHTTPHeaderField: "anthropic-beta") == nil)
    }

    @Test func oauthAndFallbackBetasShareOneHeader() throws {
        let (request, _) = try request(model: "claude-opus-5-5", key: "sk-ant-oat01-x")
        #expect(request.value(forHTTPHeaderField: "anthropic-beta") == "oauth-2025-04-20,server-side-fallback-2026-07-01")
    }

    @Test func offMeansOff() throws {
        let (_, body) = try request(model: "claude-opus-5-5", fallbacks: false, effort: nil)
        #expect(body["fallbacks"] == nil)
        #expect(body["output_config"] == nil)
    }

    /// A mid-stream decline: the first model began a tool call, then a fallback block marks the switch. The call
    /// from before the boundary must not run; the fallback model's own call does.
    @Test func toolCallsBeforeAFallbackBoundaryAreDropped() throws {
        var acc = AnthropicStreamAccumulator()
        let events: [[String: Any]] = [
            ["type": "content_block_start", "index": 0, "content_block": ["type": "tool_use", "id": "toolu_a", "name": "run_security_scan"]],
            ["type": "content_block_delta", "index": 0, "delta": ["type": "input_json_delta", "partial_json": "{}"]],
            ["type": "content_block_start", "index": 1, "content_block": ["type": "fallback", "from": ["model": "claude-opus-5-5"], "to": ["model": "claude-opus-5"]]],
            ["type": "content_block_start", "index": 2, "content_block": ["type": "tool_use", "id": "toolu_b", "name": "list_findings"]],
            ["type": "content_block_delta", "index": 2, "delta": ["type": "input_json_delta", "partial_json": "{}"]],
        ]
        for event in events { _ = try acc.ingest(event) }
        #expect(acc.calls.map(\.name) == ["list_findings"])
        #expect(acc.refusal == nil)
    }
}
