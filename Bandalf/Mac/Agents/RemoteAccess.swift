// SPDX-License-Identifier: GPL-3.0-or-later
//
// Remote access: lets cloud assistants (claude.ai, ChatGPT, Grok, Gemini…) use Bandalf, which they can't reach on
// 127.0.0.1. The relay is a Cloudflare Worker in the person's own Cloudflare account (repo `relay/`, deployed with
// relay/scripts/deploy.sh). Assistants sign in to it with OAuth, approved with a one-time pairing code made here;
// this Mac keeps one outgoing WebSocket open to it and answers each request in-process through AgentServer.
//
// What remote assistants can do: read-only tools by default; scans and renames only if the person allows them, and
// even then each one waits for Allow on this Mac (AgentApprovals). The relay terminates TLS in the person's
// Cloudflare account, so requests are readable there: Settings says so.
//
// Wire protocol: TopRelay protocol 1.1 (relay/PROTOCOL.md), agent side, written for Bandalf (our own TopRelay's
// agent is Go; this is a Swift port of the parts Bandalf needs: hello, request/response, cancel, keepalive).

import CryptoKit
import Foundation
import Observation

@MainActor
@Observable
final class RemoteAccess {
    enum State: Equatable {
        case off
        case notSetUp
        case connecting
        case connected
        case failed(String)
    }

    struct Status: Equatable {
        var requestsToday = 0
        var rejectedToday = 0
    }

    struct Activity: Identifiable {
        let id = UUID()
        let date: Date
        let client: String
        let summary: String
    }

    static let service = "bandalf"
    static let pairAlphabet = Array("ABCDEFGHJKMNPQRSTUVWXYZ23456789")

    private(set) var state: State = .off
    private(set) var status = Status()
    private(set) var pairing: (code: String, expires: Date)?
    private(set) var activity: [Activity] = []

    var enabled: Bool { didSet { d.set(enabled, forKey: "relay.enabled"); enabled ? connect() : disconnect() } }
    var allowActions: Bool { didSet { d.set(allowActions, forKey: "relay.allowActions"); sendHello() } }
    private(set) var relayURL: String

    @ObservationIgnored private let server: AgentServer
    @ObservationIgnored private let registry: ToolRegistry
    @ObservationIgnored private let d = UserDefaults.standard
    @ObservationIgnored private var socket: URLSessionWebSocketTask?
    @ObservationIgnored private var inflight: [String: Task<Void, Never>] = [:]
    @ObservationIgnored private var keepalive: Task<Void, Never>?
    @ObservationIgnored private var attempts = 0
    @ObservationIgnored private var lastPong = Date()

    init(server: AgentServer, registry: ToolRegistry) {
        self.server = server
        self.registry = registry
        relayURL = UserDefaults.standard.string(forKey: "relay.url") ?? ""
        enabled = UserDefaults.standard.bool(forKey: "relay.enabled")
        allowActions = UserDefaults.standard.bool(forKey: "relay.allowActions")
        #if DEBUG
        // Development: `--args -debug.relayCode <connection code>` sets up against a local `wrangler dev`.
        if let code = UserDefaults.standard.string(forKey: "debug.relayCode") { _ = importConnectionCode(code); enabled = true }
        #endif
        if enabled { connect() } else { state = .off }
    }

    // MARK: Setup

    private var root: String? { Keychain.secret("relay.agentRoot") }
    var isSetUp: Bool { !relayURL.isEmpty && root != nil }

    /// The address assistants are given (claude.ai › Connectors, ChatGPT › Connectors, …).
    var mcpURL: String { relayURL.isEmpty ? "" : "\(relayURL)/\(Self.service)/mcp" }

    /// The deploy script prints a connection code: base64url JSON {"url","root"}. Returns an error sentence or nil.
    func importConnectionCode(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = Self.b64urlDecode(trimmed.hasPrefix("bandalf-relay:") ? String(trimmed.dropFirst(14)) : trimmed),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: String],
              let url = obj["url"], let root = obj["root"], URL(string: url) != nil, Self.b64urlDecode(root)?.count == 32
        else { return "That isn't a Bandalf relay connection code. Copy the whole line the deploy script printed." }
        relayURL = url.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        d.set(relayURL, forKey: "relay.url")
        Keychain.setSecret(root, for: "relay.agentRoot")
        if enabled { connect() }
        return nil
    }

    func forget() {
        disconnect()
        Keychain.deleteSecret("relay.agentRoot")
        relayURL = ""
        d.removeObject(forKey: "relay.url")
        state = .notSetUp
    }

    /// `agent_key(service, gen)` from the protocol: the relay recomputes it from the same root.
    var agentKey: String? {
        guard let root, let key = Self.b64urlDecode(root) else { return nil }
        let mac = HMAC<SHA256>.authenticationCode(for: Data("toprelay/agent/v1/\(Self.service)/1".utf8), using: SymmetricKey(data: key))
        return "tra1." + Self.b64url(Data(mac))
    }

    /// Tools remote assistants may see and call.
    var allowedTools: [String] {
        registry.tools.filter { $0.readOnly || (allowActions && $0.confirm) }.map(\.name).sorted()
    }

    // MARK: Connection

    func connect() {
        disconnect()
        guard enabled else { state = .off; return }
        guard isSetUp, let key = agentKey, let base = URL(string: relayURL) else { state = .notSetUp; return }
        #if !DEBUG
        // The agent key travels in this request: only over TLS.
        guard base.scheme == "https" else { state = .failed("The relay address must start with https://"); return }
        #endif
        var comps = URLComponents(url: base.appending(path: "\(Self.service)/connect"), resolvingAgainstBaseURL: false)!
        comps.scheme = comps.scheme == "http" ? "ws" : "wss"
        var request = URLRequest(url: comps.url!)
        request.setValue("Bearer \(key)", forHTTPHeaderField: "Authorization")
        let task = URLSession.shared.webSocketTask(with: request)
        task.maximumMessageSize = 32 * 1024 * 1024
        socket = task
        state = .connecting
        task.resume()
        sendHello()
        receive(on: task)
        lastPong = .now
        keepalive = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30))
                guard let self, self.socket === task else { return }
                if Date().timeIntervalSince(self.lastPong) > 75 { self.dropped("no answer from the relay"); return }
                try? await task.send(.string("ping"))
            }
        }
        Task { await refreshStatus() }
        // A relay that accepts the socket but never says welcome isn't connected: try again.
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(20))
            guard let self, self.socket === task, self.state == .connecting else { return }
            self.dropped("no welcome from the relay")
        }
    }

    func disconnect() {
        keepalive?.cancel()
        socket?.cancel(with: .normalClosure, reason: nil)
        socket = nil
        inflight.values.forEach { $0.cancel() }
        inflight.removeAll()
        if !enabled { state = .off }
    }

    private func sendHello() {
        guard let socket else { return }
        send(["v": 1, "type": "hello", "agent": "bandalf/\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.1")",
              "caps": [], "kind": "mcp", "tools": allowedTools], on: socket)
    }

    private func receive(on task: URLSessionWebSocketTask) {
        task.receive { [weak self] result in
            Task { @MainActor in
                guard let self, self.socket === task else { return }
                switch result {
                case .failure(let error):
                    self.dropped(error.localizedDescription)
                case .success(let message):
                    if case .string(let text) = message { self.handle(text, on: task) }
                    self.receive(on: task)
                }
            }
        }
    }

    private func dropped(_ why: String) {
        socket?.cancel(with: .goingAway, reason: nil)
        socket = nil
        keepalive?.cancel()
        inflight.values.forEach { $0.cancel() }
        inflight.removeAll()
        guard enabled else { return }
        state = .failed(Self.explain(why))
        // Exponential backoff with full jitter (protocol: random(0, min(30 s, 0.5 s × 2^n))).
        attempts += 1
        let delay = Double.random(in: 0...min(30, 0.5 * pow(2, Double(attempts))))
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(delay))
            guard let self, self.enabled, self.socket == nil else { return }
            self.connect()
        }
    }

    private func handle(_ text: String, on task: URLSessionWebSocketTask) {
        if text == "pong" { lastPong = .now; return }
        guard let frame = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any],
              let type = frame["type"] as? String else { return }
        switch type {
        case "welcome":
            state = .connected
            attempts = 0
        case "request":
            guard let id = frame["id"] as? String else { return }
            if frame["internal"] != nil {  // files aren't offered (no `files` capability), so refuse anything internal
                send(["v": 1, "type": "response", "id": id, "status": 404], on: task)
                return
            }
            inflight[id] = Task { [weak self] in
                await self?.serve(id: id, frame: frame, on: task)
                self?.inflight[id] = nil
            }
        case "cancel":
            if let id = frame["id"] as? String { inflight.removeValue(forKey: id)?.cancel() }
        default:
            break
        }
    }

    private func serve(id: String, frame: [String: Any], on task: URLSessionWebSocketTask) async {
        let headers = (frame["headers"] as? [String: String]) ?? [:]
        let body = (frame["body"] as? String).flatMap { Data(base64Encoded: $0) } ?? Data()
        // A bearer key may narrow tools further than this Mac's own list: both must allow a tool.
        var allowed = Set(allowedTools)
        if let narrowed = frame["tools"] as? [String] { allowed.formIntersection(narrowed) }
        let client = Self.clientName(headers["x-toprelay-client"] ?? "")
        let method = frame["method"] as? String ?? "POST"
        let path = frame["path"] as? String ?? "/mcp"
        let response = await server.respondRemote(method: method, path: path, headers: headers, body: body,
                                                  client: client, allowed: allowed)
        guard !Task.isCancelled else { return }
        send(["v": 1, "type": "response", "id": id, "status": response.status,
              "headers": ["content-type": response.contentType], "body": response.body.base64EncodedString()], on: task)
        if let rpc = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any], let m = rpc["method"] as? String, m == "tools/call" {
            let tool = (rpc["params"] as? [String: Any])?["name"] as? String ?? "?"
            activity.insert(Activity(date: .now, client: client, summary: tool), at: 0)
            if activity.count > 30 { activity.removeLast() }
        }
    }

    private func send(_ object: [String: Any], on task: URLSessionWebSocketTask) {
        guard let data = try? JSONSerialization.data(withJSONObject: object), let text = String(data: data, encoding: .utf8) else { return }
        task.send(.string(text)) { _ in }
    }

    // MARK: Admin (pairing, status, revoke)

    /// A one-time code for an assistant's sign-in page, valid for 10 minutes.
    func makePairingCode() async -> String? {
        let code = String((0..<12).map { _ in Self.pairAlphabet.randomElement()! })
        guard let json = await admin("pair", body: ["code": code, "ttl": 600]) else { return "Couldn't reach the relay." }
        let expires = (json["expires"] as? Double).map { Date(timeIntervalSince1970: $0) } ?? .now.addingTimeInterval(600)
        pairing = (Self.grouped(code), expires)
        return nil
    }

    func refreshStatus() async {
        guard let json = await admin("status", body: nil) else { return }
        status = Status(requestsToday: json["requests"] as? Int ?? 0, rejectedToday: json["rejected"] as? Int ?? 0)
    }

    /// Outside-in check: the relay connects back to this network's public address on common ports and says which
    /// answered. nil when the relay isn't set up or didn't answer.
    func selfScan() async -> (ip: String, open: [Int])? {
        guard isSetUp, let json = await admin("selfscan", body: [:]), let ip = json["ip"] as? String else { return nil }
        return (ip, (json["open"] as? [Int]) ?? [])
    }

    /// Signs out every assistant (they'd need a new pairing code to come back).
    func revokeAll() async -> Int? {
        (await admin("revoke-oauth", body: [:]))?["revoked"] as? Int
    }

    private func admin(_ op: String, body: [String: Any]?) async -> [String: Any]? {
        guard let key = agentKey, let base = URL(string: relayURL) else { return nil }
        var request = URLRequest(url: base.appending(path: "\(Self.service)/admin/\(op)"), timeoutInterval: 15)
        request.setValue("Bearer \(key)", forHTTPHeaderField: "Authorization")
        if let body {
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try? JSONSerialization.data(withJSONObject: body)
        }
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    // MARK: Helpers

    static func grouped(_ code: String) -> String {
        stride(from: 0, to: code.count, by: 4).map { i -> String in
            let start = code.index(code.startIndex, offsetBy: i)
            return String(code[start..<code.index(start, offsetBy: min(4, code.count - i))])
        }.joined(separator: "-")
    }

    /// The relay passes the OAuth client id it verified. Client ID Metadata Documents use the client's own https URL
    /// as the id, so a well-known host is shown by name; anything else shows its host (or opaque id) as is, never a
    /// friendlier name it merely contains.
    static func clientName(_ raw: String) -> String {
        if raw.hasPrefix("key:") { return "API key \(raw.dropFirst(4).prefix(6))" }
        guard let url = URL(string: raw), url.scheme == "https", let host = url.host()?.lowercased() else {
            return raw.isEmpty ? "Remote assistant" : "Remote client \(raw.prefix(24))"
        }
        let known: [String: String] = ["claude.ai": "Claude (claude.ai)", "anthropic.com": "Claude", "chatgpt.com": "ChatGPT",
                                       "openai.com": "ChatGPT", "x.ai": "Grok", "grok.com": "Grok", "gemini.google.com": "Gemini",
                                       "copilot.microsoft.com": "Copilot"]
        for (suffix, name) in known where host == suffix || host.hasSuffix("." + suffix) { return name }
        return "Remote: \(host)"
    }

    static func explain(_ why: String) -> String {
        if why.contains("401") || why.lowercased().contains("bad response") { return "The relay refused this Mac's key. Run the deploy script again and paste the new code." }
        return "Disconnected (\(why)). Reconnecting…"
    }

    static func b64url(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func b64urlDecode(_ s: String) -> Data? {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)
    }
}
