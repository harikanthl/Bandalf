// SPDX-License-Identifier: GPL-3.0-or-later
//
// "Ask Bandalf": the in-app chat. The person brings their own key (Claude, OpenAI, xAI, Gemini, OpenRouter or any
// OpenAI-compatible server); the key lives in the Keychain, never in a file.
//
// The model gets exactly the tools the MCP server serves (ToolRegistry), so the chat, Claude Code and any other
// assistant see one Bandalf. Read-only tools run straight away, several at once. Tools marked `confirm` (a scan,
// a rename) put an Allow / Don't Allow card in the conversation and wait for the person's tap: the person typing in
// the chat is not the same as the person agreeing to what the model decided to do.
//
// The loop is OperatorLLM's AgentLoop (vendored from our Operator project): send, run what the model asked for,
// send the results back, until it answers in words or its round budget runs out.

import Foundation
import Observation
import Security
import OperatorLLM

@MainActor
@Observable
final class ChatModel {
    enum Item: Identifiable {
        case user(UUID, String)
        case assistant(UUID, String)
        /// "Checking your plan…" lines while tools run.
        case activity(UUID, String)
        case approval(Approval)
        case notice(UUID, String)

        var id: UUID {
            switch self {
            case .user(let id, _), .assistant(let id, _), .activity(let id, _), .notice(let id, _): id
            case .approval(let a): a.id
            }
        }
    }

    struct Approval: Identifiable {
        enum State { case waiting, allowed, refused }
        let id = UUID()
        let title: String
        let detail: String
        var state: State = .waiting
    }

    /// Providers offered in the picker. On-device is left out until Apple's model handles tool calls reliably.
    static let providers: [LLMProviderPreset] = [.anthropic, .openai, .xai, .gemini, .openrouter, .custom]

    private(set) var items: [Item] = []
    private(set) var isRunning = false

    var provider: LLMProviderPreset {
        didSet {
            defaults.set(provider.rawValue, forKey: Keys.provider)
            model = defaults.string(forKey: Keys.model(provider)) ?? provider.defaultModelId
            refreshKeyState()
        }
    }
    var model: String {
        didSet { defaults.set(model, forKey: Keys.model(provider)) }
    }
    var customBaseURL: String {
        didSet { defaults.set(customBaseURL, forKey: Keys.customBaseURL) }
    }
    private(set) var hasKey = false

    @ObservationIgnored private let registry: ToolRegistry
    @ObservationIgnored private let defaults = UserDefaults.standard
    @ObservationIgnored private var transcript: [LLMMessage] = []
    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private var waiting: [UUID: CheckedContinuation<Bool, Never>] = [:]

    private enum Keys {
        static let provider = "chat.provider"
        static let customBaseURL = "chat.customBaseURL"
        static func model(_ p: LLMProviderPreset) -> String { "chat.model.\(p.rawValue)" }
    }

    init(registry: ToolRegistry) {
        self.registry = registry
        let saved = UserDefaults.standard.string(forKey: Keys.provider).flatMap(LLMProviderPreset.init(rawValue:))
        let provider = saved.flatMap { Self.providers.contains($0) ? $0 : nil } ?? .anthropic
        self.provider = provider
        self.model = UserDefaults.standard.string(forKey: Keys.model(provider)) ?? provider.defaultModelId
        self.customBaseURL = UserDefaults.standard.string(forKey: Keys.customBaseURL) ?? ""
        refreshKeyState()
    }

    // MARK: - Key

    var isReady: Bool {
        guard hasKey || !provider.requiresAPIKey else { return false }
        return !model.trimmingCharacters(in: .whitespaces).isEmpty && (provider != .custom || !customBaseURL.isEmpty)
    }

    /// Saves (or, when empty, removes) this provider's key. Returns an error sentence on failure.
    @discardableResult
    func setKey(_ key: String) -> String? {
        guard let account = provider.keychainAccount else { return nil }
        let status = KeychainService.store(key.trimmingCharacters(in: .whitespacesAndNewlines), for: account)
        refreshKeyState()
        return status == errSecSuccess ? nil : "Couldn't save the key: \(KeychainService.describe(status))"
    }

    func removeKey() {
        if let account = provider.keychainAccount { _ = KeychainService.remove(account) }
        refreshKeyState()
    }

    private func refreshKeyState() {
        hasKey = provider.keychainAccount.map(KeychainService.has) ?? true
    }

    // MARK: - Conversation

    func send(_ text: String) {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, !isRunning else { return }
        items.append(.user(UUID(), text))
        transcript.append(LLMMessage(.user, text))
        isRunning = true
        task = Task { await run() }
    }

    func stop() {
        task?.cancel()
        for (id, continuation) in waiting {
            continuation.resume(returning: false)
            setApproval(id, .refused)
        }
        waiting.removeAll()
    }

    func newChat() {
        stop()
        items.removeAll()
        transcript.removeAll()
    }

    func answer(_ id: UUID, allow: Bool) {
        guard let continuation = waiting.removeValue(forKey: id) else { return }
        setApproval(id, allow ? .allowed : .refused)
        continuation.resume(returning: allow)
    }

    private func run() async {
        defer {
            isRunning = false
            task = nil
            items.removeAll { if case .activity = $0 { true } else { false } }
        }
        let client: any LLMToolClient
        do { client = try makeClient() } catch {
            items.append(.notice(UUID(), error.localizedDescription))
            return
        }
        let model = model.trimmingCharacters(in: .whitespaces)
        let specs = registry.tools.map(Self.spec)
        let readOnly = Set(registry.tools.filter(\.readOnly).map(\.name))
        let system = LLMMessage(.system, Self.systemPrompt)

        // The reply streams into one bubble per round; a round that only calls tools leaves no empty bubble.
        var bubble: UUID?
        do {
            let outcome = try await AgentLoop.run(
                messages: [system] + transcript,
                tools: specs,
                maxRounds: 6,
                round: { messages, tools in client.streamWithTools(messages: messages, model: model, tools: tools) },
                execute: { [weak self] call in await self?.execute(call) ?? "Bandalf closed." },
                parallelSafe: { readOnly.contains($0.name) },
                onText: { [weak self] delta in
                    guard let self else { return }
                    if let id = bubble, let index = items.lastIndex(where: { $0.id == id }),
                       case .assistant(_, let text) = items[index] {
                        items[index] = .assistant(id, text + delta)
                    } else {
                        let id = UUID()
                        bubble = id
                        items.append(.assistant(id, delta))
                    }
                },
                onToolCall: { [weak self] call in
                    bubble = nil
                    self?.items.append(.activity(UUID(), Self.activityLine(call.name)))
                }
            )
            transcript.append(contentsOf: outcome.appended)
            // The final answer is what the model said after its last tool round.
            if let id = bubble, case .assistant(_, let text)? = items.first(where: { $0.id == id }) {
                transcript.append(LLMMessage(.assistant, text))
            }
        } catch LLMError.cancelled {
            items.append(.notice(UUID(), "Stopped."))
            closeDanglingTurn()
        } catch is CancellationError {
            items.append(.notice(UUID(), "Stopped."))
            closeDanglingTurn()
        } catch {
            items.append(.notice(UUID(), Self.explain(error)))
            closeDanglingTurn()
        }
    }

    /// A failed or stopped turn leaves the person's message without a reply; the next request must still alternate.
    private func closeDanglingTurn() {
        if transcript.last?.role == .user { transcript.append(LLMMessage(.assistant, "(No answer: the request stopped.)")) }
    }

    private func execute(_ call: LLMToolCall) async -> String {
        guard let tool = registry.tool(named: call.name) else { return "Unknown tool: \(call.name)." }
        let args = call.arguments
        if tool.confirm {
            let approval = Approval(title: tool.title, detail: AgentApprovals.describe(args))
            items.append(.approval(approval))
            let allowed = await withCheckedContinuation { waiting[approval.id] = $0 }
            guard allowed else {
                return "The person tapped Don't Allow for \(tool.name). Don't retry; ask what they'd like instead."
            }
        }
        let result = await registry.call(call.name, args, client: "Bandalf chat")
        return result.ok ? result.text : "Error: \(result.text)"
    }

    private func setApproval(_ id: UUID, _ state: Approval.State) {
        guard let index = items.firstIndex(where: { $0.id == id }), case .approval(var a) = items[index] else { return }
        a.state = state
        items[index] = .approval(a)
    }

    // MARK: - Client

    private func makeClient() throws -> any LLMToolClient {
        let key = provider.keychainAccount.flatMap(KeychainService.get)
        if provider.requiresAPIKey, (key ?? "").isEmpty { throw LLMError.notConfigured("Add an API key first (the gear above the chat).") }
        switch provider {
        case .anthropic:
            // Opus 5.5's default effort is medium; said explicitly. Fallbacks: a network-security question can trip
            // the cyber classifier even when it's about the person's own router, and the API then retries on another
            // model instead of stopping.
            return AnthropicMessagesClient(apiKey: key ?? "", maxTokens: 32_000, effort: "medium", serverFallbacks: true)
        case .custom:
            guard !customBaseURL.isEmpty else { throw LLMError.invalidURL }
            return OpenAICompatibleClient(baseURL: customBaseURL, apiKey: key)
        default:
            guard let base = provider.defaultBaseURL, !base.isEmpty else { throw LLMError.invalidURL }
            return OpenAICompatibleClient(baseURL: base, apiKey: key, reasoningEffort: provider.defaultReasoningEffort)
        }
    }

    static func spec(_ tool: AgentTool) -> LLMToolSpec {
        LLMToolSpec(name: tool.name, description: tool.description, parametersJSON: JSON.text(tool.inputSchema))
    }

    static let systemPrompt = ToolRegistry.instructions + """


    You are Bandalf, talking with the owner of this network inside the Bandalf app on their Mac. Look things up with
    the tools rather than guessing, and say when Bandalf doesn't know something. Keep answers short: a sentence or
    two, then a few bullets if they help. Use **bold** for the one number or action that matters. Sizes in GB with
    one decimal. Never show raw JSON.
    run_security_scan and rename_device show the person an Allow button in this chat; ask for them only when it
    helps with what they asked.
    """

    static func activityLine(_ tool: String) -> String {
        switch tool {
        case "router_status": "Checking the router…"
        case "quota_status": "Checking your plan…"
        case "list_devices": "Looking at your devices…"
        case "get_usage", "usage_series": "Reading usage…"
        case "list_findings", "explain_finding": "Reading security findings…"
        case "recent_alerts": "Reading recent alerts…"
        case "run_security_scan": "Running a security scan (a few minutes)…"
        case "rename_device": "Renaming the device…"
        default: "Using \(tool)…"
        }
    }

    static func explain(_ error: Error) -> String {
        if let error = error as? LLMError {
            switch error {
            case .missingAPIKey: return "Add an API key first (the gear above the chat)."
            case .http(let status, _) where status == 401: return "The provider didn't accept the key (401). Check it in the chat settings."
            case .http(let status, _) where status == 404: return "The provider doesn't know that model (404). Pick another in the chat settings."
            default: break
            }
        }
        return error.localizedDescription
    }
}
