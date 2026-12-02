// SPDX-License-Identifier: GPL-3.0-or-later
//
// Every model Ask Bandalf can talk to, in three families:
//
// - On this Mac: Apple Intelligence, and any local server Bandalf finds running (Ollama, LM Studio, llama.cpp,
//   MLX, Jan, vLLM, GPT4All, LocalAI). Free, private, nothing leaves the Mac. Bandalf looks for them itself and
//   lists the models each one has loaded.
// - Cloud, bring your own key: Anthropic, OpenAI, Google, xAI, Meta, Zhipu (GLM), Moonshot (Kimi), DeepSeek,
//   Mistral, Alibaba (Qwen), MiniMax, and the hosts that serve open models (Groq, Together, Fireworks,
//   Cerebras, Hugging Face, NVIDIA), plus OpenRouter and any OpenAI-compatible server.
// - Model ids come from three places, freshest first: what the provider lists for your key (`/models`), Operator's
//   daily model catalog (Cloudflare, catalog.operatorok.com; the same feed ezRecord uses), then a short built-in
//   list. Any id can always be typed.
//
// Everything except Anthropic and Apple speaks OpenAI's chat-completions shape, so one client serves them all.

import Foundation
import OperatorLLM

struct AIProvider: Identifiable, Hashable, Sendable {
    enum Wire: Sendable { case anthropic, openAI, appleOnDevice }
    enum Family: Sendable { case local, cloud }

    let id: String
    let name: String
    /// Who makes the models ("Meta", "Zhipu AI"), for the grouped menu.
    let maker: String
    let wire: Wire
    let family: Family
    /// Default OpenAI-compatible base URL (before /chat/completions). Editable per provider.
    let baseURL: String
    var keyHint = "API key"
    var keyURL: String?
    /// The provider's list name in Operator's catalog, when it has one.
    var catalogKey: String?
    /// Built-in suggestions for before the first catalog fetch or key.
    var fallbackModels: [String] = []
    /// Local servers: where to look for an installed app or command when the server isn't running.
    var installHints: [String] = []
    var note: String?

    var needsKey: Bool { family == .cloud }
    /// Same account names the vendored Operator code uses, so keys saved earlier still work.
    var keychainAccount: String? { needsKey ? "bandalf.llm.\(id).apiKey" : nil }
}

enum AIProviders {
    // MARK: Cloud

    static let cloud: [AIProvider] = [
        AIProvider(id: "anthropic", name: "Claude", maker: "Anthropic", wire: .anthropic, family: .cloud,
                   baseURL: "https://api.anthropic.com/v1", keyHint: "sk-ant-…",
                   keyURL: "https://console.anthropic.com/settings/keys", catalogKey: "anthropic",
                   fallbackModels: ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2"]),
        AIProvider(id: "openai", name: "OpenAI (ChatGPT models)", maker: "OpenAI", wire: .openAI, family: .cloud,
                   baseURL: "https://api.openai.com/v1", keyHint: "sk-…",
                   keyURL: "https://platform.openai.com/api-keys", catalogKey: "openai"),
        AIProvider(id: "gemini", name: "Gemini", maker: "Google", wire: .openAI, family: .cloud,
                   baseURL: "https://generativelanguage.googleapis.com/v1beta/openai", keyHint: "AIza…",
                   keyURL: "https://aistudio.google.com/apikey", catalogKey: "gemini"),
        AIProvider(id: "xai", name: "Grok", maker: "xAI", wire: .openAI, family: .cloud,
                   baseURL: "https://api.x.ai/v1", keyHint: "xai-…", keyURL: "https://console.x.ai", catalogKey: "grok",
                   note: "xAI marks Chat Completions as deprecated in favour of its Responses API; it still works today."),
        AIProvider(id: "meta", name: "Llama API", maker: "Meta", wire: .openAI, family: .cloud,
                   baseURL: "https://api.llama.com/compat/v1", keyHint: "LLM|…",
                   keyURL: "https://llama.developer.meta.com"),
        AIProvider(id: "glm", name: "GLM (Z.ai)", maker: "Zhipu AI", wire: .openAI, family: .cloud,
                   baseURL: "https://api.z.ai/api/paas/v4", keyURL: "https://z.ai/manage-apikey/apikey-list",
                   catalogKey: "glm", note: "In mainland China use https://open.bigmodel.cn/api/paas/v4 as the address."),
        AIProvider(id: "kimi", name: "Kimi", maker: "Moonshot AI", wire: .openAI, family: .cloud,
                   baseURL: "https://api.moonshot.ai/v1", keyHint: "sk-…",
                   keyURL: "https://platform.kimi.ai/console/api-keys", catalogKey: "kimi"),
        AIProvider(id: "deepseek", name: "DeepSeek", maker: "DeepSeek", wire: .openAI, family: .cloud,
                   baseURL: "https://api.deepseek.com", keyHint: "sk-…",
                   keyURL: "https://platform.deepseek.com/api_keys", fallbackModels: ["deepseek-v4-pro", "deepseek-flash"]),
        AIProvider(id: "mistral", name: "Mistral", maker: "Mistral AI", wire: .openAI, family: .cloud,
                   baseURL: "https://api.mistral.ai/v1", keyURL: "https://console.mistral.ai/api-keys",
                   fallbackModels: ["mistral-large-latest", "mistral-medium-latest", "mistral-small-latest"]),
        AIProvider(id: "qwen", name: "Qwen (Model Studio)", maker: "Alibaba", wire: .openAI, family: .cloud,
                   baseURL: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1", keyHint: "sk-…",
                   keyURL: "https://modelstudio.console.alibabacloud.com/ap-southeast-1/model/settings/api-key",
                   fallbackModels: ["qwen-max", "qwen-plus", "qwen-turbo"],
                   note: "Alibaba now gives each workspace its own address (https://<workspace>.<region>.maas.aliyuncs.com/compatible-mode/v1); paste yours under Address. Keys work only in the region that made them."),
        AIProvider(id: "minimax", name: "MiniMax", maker: "MiniMax", wire: .openAI, family: .cloud,
                   baseURL: "https://api.minimax.io/v1", keyURL: "https://platform.minimax.io/user-center/basic-information/interface-key"),
        AIProvider(id: "groq", name: "Groq", maker: "Open models, hosted", wire: .openAI, family: .cloud,
                   baseURL: "https://api.groq.com/openai/v1", keyHint: "gsk_…", keyURL: "https://console.groq.com/keys"),
        AIProvider(id: "together", name: "Together AI", maker: "Open models, hosted", wire: .openAI, family: .cloud,
                   baseURL: "https://api.together.ai/v1", keyURL: "https://api.together.ai/settings/projects/~current/api-keys"),
        AIProvider(id: "fireworks", name: "Fireworks", maker: "Open models, hosted", wire: .openAI, family: .cloud,
                   baseURL: "https://api.fireworks.ai/inference/v1", keyHint: "fw_…",
                   keyURL: "https://fireworks.ai/account/api-keys"),
        AIProvider(id: "cerebras", name: "Cerebras", maker: "Open models, hosted", wire: .openAI, family: .cloud,
                   baseURL: "https://api.cerebras.ai/v1", keyHint: "csk-…", keyURL: "https://cloud.cerebras.ai"),
        AIProvider(id: "huggingface", name: "Hugging Face", maker: "Open models, hosted", wire: .openAI, family: .cloud,
                   baseURL: "https://router.huggingface.co/v1", keyHint: "hf_…",
                   keyURL: "https://huggingface.co/settings/tokens"),
        AIProvider(id: "nvidia", name: "NVIDIA NIM", maker: "Open models, hosted", wire: .openAI, family: .cloud,
                   baseURL: "https://integrate.api.nvidia.com/v1", keyHint: "nvapi-…", keyURL: "https://build.nvidia.com"),
        AIProvider(id: "openrouter", name: "OpenRouter (hundreds of models)", maker: "Gateways", wire: .openAI, family: .cloud,
                   baseURL: "https://openrouter.ai/api/v1", keyHint: "sk-or-…", keyURL: "https://openrouter.ai/keys"),
        AIProvider(id: "opencode", name: "OpenCode Zen", maker: "Gateways", wire: .openAI, family: .cloud,
                   baseURL: "https://opencode.ai/zen/v1", keyURL: "https://opencode.ai/auth", catalogKey: "opencode"),
        AIProvider(id: "custom", name: "Other OpenAI-compatible server", maker: "Gateways", wire: .openAI, family: .cloud,
                   baseURL: "", note: "Any server that speaks OpenAI's chat completions, local or remote. Leave the key empty if it takes none."),
    ]

    // MARK: On this Mac

    static let apple = AIProvider(id: "apple", name: "Apple Intelligence", maker: "Apple", wire: .appleOnDevice, family: .local,
                                  baseURL: "", note: "Built into macOS. Free and private; small, so best for short questions.")

    static let localServers: [AIProvider] = [
        AIProvider(id: "ollama", name: "Ollama", maker: "On this Mac", wire: .openAI, family: .local,
                   baseURL: "http://127.0.0.1:11434/v1",
                   installHints: ["/Applications/Ollama.app", "/opt/homebrew/bin/ollama", "/usr/local/bin/ollama"],
                   note: "Start it with the Ollama app or `ollama serve`. Get models with `ollama pull qwen3`."),
        AIProvider(id: "lmstudio", name: "LM Studio", maker: "On this Mac", wire: .openAI, family: .local,
                   baseURL: "http://127.0.0.1:1234/v1", installHints: ["/Applications/LM Studio.app"],
                   note: "Turn on LM Studio's local server (Developer tab, or `lms server start`)."),
        AIProvider(id: "llamacpp", name: "llama.cpp", maker: "On this Mac", wire: .openAI, family: .local,
                   baseURL: "http://127.0.0.1:9931/v1",
                   installHints: ["/opt/homebrew/bin/llama-server", "/usr/local/bin/llama-server"],
                   note: "Start a server, e.g. `llama-server -hf ggml-org/Qwen3-8B-GGUF` (default port 9931)."),
        AIProvider(id: "mlx", name: "MLX / LocalAI / older llama.cpp", maker: "On this Mac", wire: .openAI, family: .local,
                   baseURL: "http://127.0.0.1:8080/v1",
                   installHints: ["/opt/homebrew/bin/mlx_lm.server", "/usr/local/bin/local-ai"],
                   note: "`mlx_lm.server --model mlx-community/Qwen3-8B-4bit` serves on port 8080."),
        AIProvider(id: "jan", name: "Jan", maker: "On this Mac", wire: .openAI, family: .local,
                   baseURL: "http://127.0.0.1:1337/v1", installHints: ["/Applications/Jan.app"],
                   note: "Turn on Jan's Local API Server in its settings."),
        AIProvider(id: "vllm", name: "vLLM", maker: "On this Mac", wire: .openAI, family: .local,
                   baseURL: "http://127.0.0.1:8000/v1", note: "`vllm serve <model> --enable-auto-tool-choice`"),
        AIProvider(id: "gpt4all", name: "GPT4All", maker: "On this Mac", wire: .openAI, family: .local,
                   baseURL: "http://127.0.0.1:4891/v1", installHints: ["/Applications/GPT4All.app"],
                   note: "Turn on GPT4All's Local API Server in its settings."),
    ]

    static var all: [AIProvider] { [apple] + localServers + cloud }

    static func provider(_ id: String) -> AIProvider? { all.first { $0.id == id } }

    /// Cloud providers grouped by maker, in the order above.
    static var cloudGroups: [(maker: String, providers: [AIProvider])] {
        var order: [String] = []
        var groups: [String: [AIProvider]] = [:]
        for p in cloud {
            if groups[p.maker] == nil { order.append(p.maker) }
            groups[p.maker, default: []].append(p)
        }
        return order.map { ($0, groups[$0]!) }
    }
}

// MARK: - Model lists

/// Operator's daily model catalog (Cloudflare), as ezRecord's `ModelCatalog` reads it: at most once a day, cached.
enum ModelCatalogFeed {
    private struct Entry: Codable { let id: String; let label: String }
    private struct Document: Codable { let providerModels: [String: [Entry]]; let updatedAt: String? }

    static let url = URL(string: "https://catalog.operatorok.com/provider-models")!
    private static let cacheKey = "modelCatalog.document"
    private static let fetchedKey = "modelCatalog.fetchedAt"
    private static let nonChat = ["embed", "whisper", "tts", "dall-e", "moderation", "rerank", "transcribe",
                                  "image", "audio", "realtime", "veo", "imagen", "sora", "banana", "live"]

    /// Catalog ids for a provider, newest first; empty before the first fetch.
    static func models(_ key: String) -> [String] {
        guard let data = UserDefaults.standard.data(forKey: cacheKey),
              let doc = try? JSONDecoder().decode(Document.self, from: data) else { return [] }
        return (doc.providerModels[key] ?? []).map(\.id).filter(isChat)
    }

    static func isChat(_ id: String) -> Bool {
        let lower = id.lowercased()
        return !nonChat.contains { lower.contains($0) }
    }

    static func refreshIfNeeded() async {
        let last = UserDefaults.standard.object(forKey: fetchedKey) as? Date ?? .distantPast
        guard Date().timeIntervalSince(last) > 24 * 3600 else { return }
        var request = URLRequest(url: url, timeoutInterval: 15)
        request.setValue("Bandalf", forHTTPHeaderField: "User-Agent")
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200,
              let doc = try? JSONDecoder().decode(Document.self, from: data), !doc.providerModels.isEmpty,
              let slim = try? JSONEncoder().encode(doc) else { return }
        UserDefaults.standard.set(slim, forKey: cacheKey)
        UserDefaults.standard.set(Date(), forKey: fetchedKey)
    }
}

/// `GET {base}/models` on any OpenAI-compatible server (Anthropic goes through OperatorLLM's catalog fetch).
enum ModelLister {
    static func list(_ provider: AIProvider, baseURL: String, key: String?, timeout: TimeInterval = 8) async throws -> [String] {
        if provider.wire == .anthropic {
            return try await LLMModelCatalog.fetch(preset: .anthropic, baseURL: baseURL, apiKey: key ?? "").map(\.id)
        }
        let base = baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        guard let url = URL(string: base + "/models") else { throw LLMError.invalidURL }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        if let key, !key.isEmpty { request.setValue("Bearer \(key)", forHTTPHeaderField: "Authorization") }
        let (data, response) = try await URLSession.shared.data(for: request)
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw LLMError.http(status: http.statusCode, body: String(decoding: data.prefix(300), as: UTF8.self))
        }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [] }
        // OpenAI shape `data: [{id}]`; Ollama's native `/api/tags` shape `models: [{name}]` just in case.
        let entries = (json["data"] as? [[String: Any]]) ?? (json["models"] as? [[String: Any]]) ?? []
        let ids = entries.compactMap { ($0["id"] as? String) ?? ($0["name"] as? String) }
        return ids.map { $0.hasPrefix("models/") ? String($0.dropFirst(7)) : $0 }.filter(ModelCatalogFeed.isChat)
    }
}

/// What's running on this Mac right now.
struct LocalScan: Sendable {
    struct Server: Sendable, Identifiable {
        let provider: AIProvider
        var models: [String]
        var id: String { provider.id }
    }
    var running: [Server] = []
    /// Installed but not answering (so the settings can say how to start it).
    var installedIdle: [AIProvider] = []
    var appleAvailable = false

    static func run() async -> LocalScan {
        var scan = LocalScan(appleAvailable: OnDeviceLLM.isAvailable)
        await withTaskGroup(of: (AIProvider, [String]?).self) { group in
            for p in AIProviders.localServers {
                group.addTask { (p, try? await ModelLister.list(p, baseURL: p.baseURL, key: nil, timeout: 1.5)) }
            }
            for await (p, models) in group {
                if let models {
                    scan.running.append(Server(provider: p, models: models))
                } else if p.installHints.contains(where: { FileManager.default.fileExists(atPath: $0) }) {
                    scan.installedIdle.append(p)
                }
            }
        }
        let order = AIProviders.localServers.map(\.id)
        scan.running.sort { order.firstIndex(of: $0.id)! < order.firstIndex(of: $1.id)! }
        return scan
    }
}
