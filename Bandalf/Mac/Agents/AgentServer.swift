// SPDX-License-Identifier: GPL-3.0-or-later
//
// The local agent server: AI assistants drive Bandalf through the ToolRegistry.
// - MCP over Streamable HTTP at /mcp, JSON responses. Dual-era: modern clients (2026-07-28: `_meta` versioning,
//   `server/discover`, `resultType`, Mcp-Method header check) and legacy clients that open with `initialize`
//   (2025-03-26 … 2025-11-25: Claude Code, Codex, Cursor, Claude Desktop via mcp-remote). No sessions.
// - Plain HTTP for function-calling bots: GET /tools, GET /tools/openai, POST /tools/<name> {arguments}.
// - Loopback only (127.0.0.1). Requests with a browser Origin are refused (DNS rebinding, drive-by pages).
// - Every call needs the passcode, as a Bearer header or as the last path segment (/mcp/<passcode>), because the
//   tools reveal who is home and what's vulnerable on the network: no other program on this Mac gets that for free.
// - Forwarded requests (a tunnel, a proxy) are refused. Cloud assistants (claude.ai, ChatGPT, Grok) come through
//   Bandalf's own OAuth relay instead (RemoteAccess), which calls `respondRemote` in-process with its own allow-list.
//
// Lifted from ezRecord `Agents/AgentServer.swift` (our own code): the NWListener, the minimal HTTP/1.1 parser and
// the origin checks are the same.
//
//   claude mcp add --transport http bandalf http://127.0.0.1:7848/mcp/<passcode>

import Foundation
import Network
import Observation
import os

@MainActor
@Observable
final class AgentServer {
    static let port: UInt16 = 7848
    static let modernVersions = ["2026-07-28"]
    static let legacyVersions = ["2025-11-25", "2025-06-18", "2025-03-26"]
    static let log = Logger(subsystem: "com.harikanthlingutla.Bandalf", category: "agents")
    private static let tokenAccount = "agentServer.localToken"
    private static var cachedToken: String?

    /// The passcode, made on first use and kept in the Keychain.
    static var token: String {
        if let cachedToken { return cachedToken }
        let token = Keychain.secret(tokenAccount) ?? newToken()
        cachedToken = token
        writeTokenFile(token)
        return token
    }

    /// A fresh passcode; assistants set up with the old one stop working until they get the new address.
    @discardableResult
    static func newToken() -> String {
        let token = (0..<24).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
        Keychain.setSecret(token, for: tokenAccount)
        cachedToken = token
        writeTokenFile(token)
        return token
    }

    /// Debug builds only: the passcode in a file for curl during development, readable only by this user.
    private static func writeTokenFile(_ token: String) {
        #if DEBUG
        let file = URL.applicationSupportDirectory.appending(path: "Bandalf/agent-token")
        try? FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: file.path(percentEncoded: false), contents: Data(token.utf8), attributes: [.posixPermissions: 0o600])
        #endif
    }

    static var baseURL: String { "http://127.0.0.1:\(port)" }
    static var mcpURL: String { "\(baseURL)/mcp/\(token)" }

    var isEnabled: Bool = UserDefaults.standard.object(forKey: "agentServer.enabled") as? Bool ?? true {
        didSet { UserDefaults.standard.set(isEnabled, forKey: "agentServer.enabled"); restart() }
    }
    private(set) var isRunning = false
    private(set) var error: String?
    private(set) var activity: [Activity] = []

    struct Activity: Identifiable {
        let id = UUID()
        let date: Date
        let tool: String
        let ok: Bool
        let client: String
    }

    @ObservationIgnored private var listener: NWListener?
    @ObservationIgnored private var retries = 0
    @ObservationIgnored let registry: ToolRegistry

    init(registry: ToolRegistry) {
        self.registry = registry
    }

    func start() {
        guard isEnabled, listener == nil else { return }
        _ = Self.token
        error = nil
        do {
            let params = NWParameters.tcp
            params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: Self.port)!)
            params.allowLocalEndpointReuse = true
            let listener = try NWListener(using: params)
            listener.newConnectionHandler = { [weak self] connection in
                connection.start(queue: .main)
                MainActor.assumeIsolated {
                    guard let self else { connection.cancel(); return }
                    HTTPConnection(connection, server: self).receive()
                }
            }
            listener.stateUpdateHandler = { [weak self, weak listener] state in
                MainActor.assumeIsolated {
                    guard let self, self.listener === listener else { return }
                    switch state {
                    case .ready:
                        self.isRunning = true
                        self.error = nil
                        self.retries = 0
                    case .failed(let e), .waiting(let e):
                        // Usually the port is still held by an instance that just quit: try again shortly.
                        self.isRunning = false
                        self.error = "Port \(Self.port) is busy (\(e)). Is another copy of Bandalf running?"
                        self.listener?.cancel()
                        self.listener = nil
                        self.retryStart()
                    case .cancelled: self.isRunning = false
                    default: break
                    }
                }
            }
            listener.start(queue: .main)
            self.listener = listener
        } catch {
            self.error = "The assistant server couldn't start: \(error.localizedDescription)"
        }
    }

    private func retryStart() {
        guard retries < 20 else { return }
        retries += 1
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(1))
            self?.start()
        }
    }

    func stop() {
        retries = 20
        listener?.cancel()
        listener = nil
        isRunning = false
    }

    func restart() {
        stop()
        retries = 0
        start()
    }

    // MARK: Routing

    func respond(to original: HTTPRequest) async -> HTTPResponse {
        var request = original
        if request.isForwarded {
            return .json(["error": "Bandalf only answers assistants on this Mac. Remote access isn't available yet."], status: 403)
        }
        // Agents don't send Origin; browsers always do. Any web page, even one on another localhost port, is refused.
        if request.headers["origin"] != nil {
            return .json(["error": "forbidden origin"], status: 403)
        }
        let token = Self.token
        if request.path.count > token.count, Self.constantTimeEqual(String(request.path.suffix(token.count + 1)), "/\(token)") {
            request.path = String(request.path.dropLast(token.count + 1))
        } else if !Self.constantTimeEqual(request.headers["authorization"] ?? "", "Bearer \(token)") {
            return .json(["error": "Bandalf needs its passcode: copy the address from Bandalf › Settings › AI assistants (…/mcp/<passcode>), or send it as a Bearer header"],
                         status: 401)
        }
        let client = request.headers["user-agent"].map { String($0.prefix(40)) } ?? "assistant"
        switch (request.method, request.path) {
        case ("POST", "/mcp"):
            return await handleMCP(request, client: client)
        case ("GET", "/mcp"), ("DELETE", "/mcp"):
            return HTTPResponse(status: 405, contentType: "text/plain", body: Data("Method Not Allowed".utf8))
        case ("GET", "/tools"):
            return .json(["tools": registry.tools.map(\.definition)])
        case ("GET", "/tools/openai"):
            return .json(["tools": registry.tools.map { tool in
                ["type": "function", "function": ["name": tool.name, "description": tool.description, "parameters": tool.inputSchema]]
            }])
        case ("POST", let path) where path.hasPrefix("/tools/"):
            let name = String(path.dropFirst("/tools/".count))
            let args = (try? JSONSerialization.jsonObject(with: request.body)) as? [String: Any] ?? [:]
            let result = await call(name, args, client: client)
            return .json(["ok": result.ok, "result": result.structured ?? result.text], status: result.ok ? 200 : 400)
        case ("GET", "/"):
            return HTTPResponse(status: 200, contentType: "text/plain", body: Data("""
            Bandalf assistant server
            MCP: \(Self.baseURL)/mcp (passcode as Bearer, or /mcp/<passcode>)
            Tools: GET /tools · OpenAI format: GET /tools/openai · call: POST /tools/<name> {arguments}

            """.utf8))
        default:
            return .json(["error": "not found"], status: 404)
        }
    }

    /// A request that came through the relay (RemoteAccess): already authenticated by the relay's OAuth, so no
    /// passcode; MCP only; and only the tools in `allowed` exist for it (tools/list is filtered, other calls refused).
    func respondRemote(method: String, path: String, headers: [String: String], body: Data, client: String,
                       allowed: Set<String>) async -> HTTPResponse {
        guard path == "/mcp" || path == "/mcp/" else { return .json(["error": "not found"], status: 404) }
        guard method == "POST" else { return HTTPResponse(status: 405, contentType: "text/plain", body: Data("Method Not Allowed".utf8)) }
        let request = HTTPRequest(method: "POST", path: "/mcp", headers: headers, body: body)
        return await handleMCP(request, client: client, allowed: allowed, clientIsVerified: true)
    }

    /// Compares without stopping at the first difference, so timing doesn't reveal how much of a guess was right.
    nonisolated static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let x = Array(a.utf8), y = Array(b.utf8)
        var diff = UInt8(x.count == y.count ? 0 : 1)
        for i in 0..<max(x.count, y.count) { diff |= (i < x.count ? x[i] : 0) ^ (i < y.count ? y[i] : 0) }
        return diff == 0
    }

    private func call(_ name: String, _ args: [String: Any], client: String) async -> ToolResult {
        let result = await ToolRegistry.$fromOutside.withValue(true) {
            await registry.call(name, args, client: client)
        }
        activity.insert(Activity(date: .now, tool: name, ok: result.ok, client: client), at: 0)
        if activity.count > 50 { activity.removeLast(activity.count - 50) }
        Self.log.info("Assistant tool \(name, privacy: .public): \(result.ok ? "ok" : "failed", privacy: .public)")
        return result
    }

    // MARK: MCP (JSON-RPC 2.0)

    /// - clientIsVerified: the name came from the relay's OAuth (remote calls); the caller's own `clientInfo` claim is
    ///   then ignored, so the approval window can't be made to show a name of the caller's choosing.
    private func handleMCP(_ request: HTTPRequest, client: String, allowed: Set<String>? = nil, clientIsVerified: Bool = false) async -> HTTPResponse {
        guard let message = (try? JSONSerialization.jsonObject(with: request.body)) as? [String: Any],
              let method = message["method"] as? String else {
            return .json(Self.rpcError(id: nil, code: -32700, message: "Parse error"), status: 400)
        }
        let id = message["id"]
        guard id != nil else { return HTTPResponse(status: 202, contentType: "text/plain", body: Data()) } // a notification
        let params = message["params"] as? [String: Any] ?? [:]
        let meta = params["_meta"] as? [String: Any] ?? [:]

        if let header = request.headers["mcp-method"], header != method {
            return .json(Self.rpcError(id: id, code: -32020, message: "Mcp-Method header doesn't match the request body"), status: 400)
        }
        if let requested = meta["io.modelcontextprotocol/protocolVersion"] as? String,
           !(Self.modernVersions + Self.legacyVersions).contains(requested) {
            return .json(Self.rpcError(id: id, code: -32022, message: "Unsupported protocol version",
                                       data: ["supported": Self.modernVersions + Self.legacyVersions, "requested": requested]))
        }

        switch method {
        case "server/discover":
            return .json(Self.rpcResult(id: id, [
                "supportedVersions": Self.modernVersions + Self.legacyVersions,
                "capabilities": ["tools": ["listChanged": false]],
                "instructions": ToolRegistry.instructions,
                "ttlMs": 3_600_000, "cacheScope": "private",
            ]))
        case "initialize":
            let asked = params["protocolVersion"] as? String ?? ""
            return .json(Self.rpcResult(id: id, [
                "protocolVersion": Self.legacyVersions.contains(asked) ? asked : Self.legacyVersions[0],
                "capabilities": ["tools": ["listChanged": false]],
                "serverInfo": Self.serverInfo,
                "instructions": ToolRegistry.instructions,
            ]))
        case "ping":
            return .json(Self.rpcResult(id: id, [:]))
        case "tools/list":
            let visible = registry.tools.filter { allowed?.contains($0.name) ?? true }
            return .json(Self.rpcResult(id: id, ["tools": visible.map(\.definition), "ttlMs": 3_600_000, "cacheScope": "private"]))
        case "tools/call":
            let name = params["name"] as? String ?? ""
            let args = params["arguments"] as? [String: Any] ?? [:]
            if let allowed, !allowed.contains(name) {
                return .json(Self.rpcResult(id: id, ["content": [["type": "text", "text": "The tool \"\(name)\" isn't available to remote assistants. The owner can allow it in Bandalf › Settings › Remote access."]], "isError": true]))
            }
            let named = clientIsVerified ? nil : (meta["io.modelcontextprotocol/clientInfo"] as? [String: Any])?["name"] as? String
            let result = await call(name, args, client: named.map { String($0.prefix(40)) } ?? client)
            return .json(Self.rpcResult(id: id, ["content": result.mcpContent, "isError": !result.ok]))
        default:
            return .json(Self.rpcError(id: id, code: -32601, message: "Method not found: \(method)"))
        }
    }

    private static let serverInfo: [String: Any] = [
        "name": "bandalf", "title": "Bandalf",
        "version": Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.1",
    ]

    private static func rpcResult(id: Any?, _ result: [String: Any]) -> [String: Any] {
        var result = result
        result["resultType"] = "complete"
        result["_meta"] = ["io.modelcontextprotocol/serverInfo": serverInfo]
        return ["jsonrpc": "2.0", "id": id ?? NSNull(), "result": result]
    }

    private static func rpcError(id: Any?, code: Int, message: String, data: [String: Any]? = nil) -> [String: Any] {
        var error: [String: Any] = ["code": code, "message": message]
        if let data { error["data"] = data }
        return ["jsonrpc": "2.0", "id": id ?? NSNull(), "error": error]
    }
}

// MARK: - Minimal HTTP/1.1

struct HTTPRequest {
    var method: String
    var path: String
    var headers: [String: String]
    var body: Data

    /// Came through a proxy or tunnel rather than straight from this Mac.
    var isForwarded: Bool {
        if ["x-forwarded-for", "forwarded", "cf-connecting-ip", "x-real-ip", "tailscale-funnel-request"].contains(where: { headers[$0] != nil }) {
            return true
        }
        let host = (headers["host"] ?? "").split(separator: ":").first.map(String.init) ?? ""
        return !["", "127.0.0.1", "localhost"].contains(host.lowercased())
    }
}

struct HTTPResponse {
    var status: Int
    var contentType: String
    var body: Data

    static func json(_ object: Any, status: Int = 200) -> HTTPResponse {
        // A value JSON can't hold raises an Objective-C exception `try?` doesn't catch: check first.
        guard JSONSerialization.isValidJSONObject(object) else {
            AgentServer.log.error("A tool result isn't valid JSON: \(String(describing: type(of: object)), privacy: .public)")
            return HTTPResponse(status: 500, contentType: "application/json", body: Data(#"{"ok":false,"error":"Bandalf made a reply it couldn't send as JSON (a bug, logged)."}"#.utf8))
        }
        // Sorted keys: the same answer is the same bytes, so clients' prompt caches hit.
        let data = (try? JSONSerialization.data(withJSONObject: object, options: [.withoutEscapingSlashes, .sortedKeys])) ?? Data("{}".utf8)
        return HTTPResponse(status: status, contentType: "application/json", body: data)
    }

    var serialized: Data {
        let reason = [200: "OK", 202: "Accepted", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
                      405: "Method Not Allowed", 411: "Length Required", 500: "Internal Server Error", 503: "Service Unavailable"][status] ?? "OK"
        var head = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: \(contentType)\r\nContent-Length: \(body.count)\r\nConnection: close\r\n"
        if status == 405 { head += "Allow: POST\r\n" }
        head += "\r\n"
        return Data(head.utf8) + body
    }
}

private final class HTTPConnection {
    private let connection: NWConnection
    private weak var server: AgentServer?
    private var buffer = Data()
    private var malformed = false
    private var rejection: HTTPResponse?
    private var responding = false
    /// The request being answered: cancelled if the client hangs up, so a pending approval leaves the screen as a no.
    private var work: Task<Void, Never>?
    private static var retained: [ObjectIdentifier: HTTPConnection] = [:]
    private static let maxBody = 1 << 20

    init(_ connection: NWConnection, server: AgentServer) {
        self.connection = connection
        self.server = server
        Self.retained[ObjectIdentifier(self)] = self
        // A client that connects and never finishes its request would otherwise hold the socket.
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) { [weak self] in
            MainActor.assumeIsolated {
                guard let self, !self.responding else { return }
                self.close()
            }
        }
    }

    func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { [self] data, _, isComplete, error in
            MainActor.assumeIsolated {
                if let data { buffer.append(data) }
                if let request = parse() {
                    responding = true
                    work = Task {
                        let response = await server?.respond(to: request) ?? .json(["error": "shutting down"], status: 503)
                        guard !Task.isCancelled else { return }
                        connection.send(content: response.serialized, completion: .contentProcessed { _ in
                            MainActor.assumeIsolated { self.close() }
                        })
                    }
                    watchForHangUp()
                } else if let rejection {
                    responding = true
                    connection.send(content: rejection.serialized, completion: .contentProcessed { _ in
                        MainActor.assumeIsolated { self.close() }
                    })
                } else if malformed || isComplete || error != nil || buffer.count > Self.maxBody + 16_384 {
                    close()
                } else {
                    receive()
                }
            }
        }
    }

    /// While the answer is being worked out, the client sends nothing more; the connection ending means it left.
    private func watchForHangUp() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1024) { [self] _, _, isComplete, error in
            MainActor.assumeIsolated {
                guard Self.retained[ObjectIdentifier(self)] != nil else { return }
                if isComplete || error != nil {
                    work?.cancel()
                    close()
                } else {
                    watchForHangUp()
                }
            }
        }
    }

    private func close() {
        connection.cancel()
        Self.retained[ObjectIdentifier(self)] = nil
    }

    private func parse() -> HTTPRequest? {
        guard let headerEnd = buffer.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        let head = String(decoding: buffer[..<headerEnd.lowerBound], as: UTF8.self)
        var lines = head.components(separatedBy: "\r\n")
        let requestLine = lines.removeFirst().split(separator: " ")
        guard requestLine.count >= 2 else { malformed = true; return nil }
        var headers: [String: String] = [:]
        for line in lines {
            guard let colon = line.firstIndex(of: ":") else { continue }
            headers[line[..<colon].lowercased()] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        if headers["transfer-encoding"]?.lowercased().contains("chunked") == true {
            rejection = .json(["error": "chunked request bodies aren't supported; send Content-Length"], status: 411)
            return nil
        }
        guard let length = Int(headers["content-length"] ?? "0"), (0...Self.maxBody).contains(length) else {
            malformed = true
            return nil
        }
        let bodyStart = headerEnd.upperBound
        guard buffer.count - bodyStart >= length else { return nil }
        let path = String(requestLine[1].split(separator: "?", maxSplits: 1).first ?? "/")
        return HTTPRequest(method: String(requestLine[0]), path: path, headers: headers,
                           body: buffer.subdata(in: bodyStart..<(bodyStart + length)))
    }
}
