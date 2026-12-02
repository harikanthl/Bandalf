// SPDX-License-Identifier: GPL-3.0-or-later
//
// A small HTTP/1.1 server on 127.0.0.1 (an ephemeral port) for running the real router adapters against fake
// routers in tests. Each connection carries one request (Content-Length bodies only) and is closed after the answer,
// which URLSession handles. Every request is recorded, so tests can assert exactly what an adapter sent.

import Foundation
import Network
import Synchronization

public struct FakeRequest: Sendable {
    public let method: String
    public let path: String
    public let query: String
    /// Lowercased header names.
    public let headers: [String: String]
    public let body: Data

    public var bodyText: String { String(decoding: body, as: UTF8.self) }
    public var json: Any? { try? JSONSerialization.jsonObject(with: body) }
    public func header(_ name: String) -> String? { headers[name.lowercased()] }
    /// Cookie value by name, from the Cookie header.
    public func cookie(_ name: String) -> String? {
        header("cookie")?.split(separator: ";").lazy.map { $0.trimmingCharacters(in: .whitespaces) }
            .first { $0.hasPrefix(name + "=") }.map { String($0.dropFirst(name.count + 1)) }
    }
    /// Form fields (application/x-www-form-urlencoded).
    public var form: [String: String] {
        var out: [String: String] = [:]
        for pair in bodyText.split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1).map { String($0).replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? String($0) }
            if kv.count == 2 { out[kv[0]] = kv[1] }
        }
        return out
    }
}

public struct FakeResponse: Sendable {
    public var status: Int = 200
    public var headers: [String: String] = [:]
    public var body: Data = Data()

    public static func json(_ object: Any, status: Int = 200, headers: [String: String] = [:]) -> FakeResponse {
        var h = headers
        h["Content-Type"] = "application/json"
        return FakeResponse(status: status, headers: h, body: (try? JSONSerialization.data(withJSONObject: object)) ?? Data())
    }
    public static func text(_ s: String, status: Int = 200, type: String = "text/plain", headers: [String: String] = [:]) -> FakeResponse {
        var h = headers
        h["Content-Type"] = type
        return FakeResponse(status: status, headers: h, body: Data(s.utf8))
    }
    public static let notFound = FakeResponse.text("not found", status: 404)
}

public final class FakeHTTPServer: Sendable {
    public typealias Handler = @Sendable (FakeRequest) -> FakeResponse

    private let listener: NWListener
    private let handler: Handler
    private let log = FakeState<[FakeRequest]>([])
    private let queue = DispatchQueue(label: "fake-http")
    public let port: UInt16

    /// Every request received so far, in order.
    public var requests: [FakeRequest] { log.value }
    /// "127.0.0.1:<port>", the form adapters take as a host.
    public var hostPort: String { "127.0.0.1:\(port)" }
    public var baseURL: String { "http://\(hostPort)" }

    public init(_ handler: @escaping Handler) async throws {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        params.allowLocalEndpointReuse = true
        let listener = try NWListener(using: params)
        self.listener = listener
        self.handler = handler
        let log = self.log
        let queue = self.queue
        listener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            Self.read(conn, buffer: Data(), handler: handler, log: log)
        }
        port = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<UInt16, Error>) in
            let resumed = FakeState(false)
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready, .failed:
                    guard resumed.with({ done -> Bool in defer { done = true }; return !done }) else { return }
                    if case .failed(let e) = state { cont.resume(throwing: e) }
                    else { cont.resume(returning: listener.port?.rawValue ?? 0) }
                default: break
                }
            }
            listener.start(queue: queue)
        }
    }

    public func stop() { listener.cancel() }

    private static func read(_ conn: NWConnection, buffer: Data, handler: @escaping Handler, log: FakeState<[FakeRequest]>) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, done, error in
            var buf = buffer
            if let data { buf.append(data) }
            if let request = parse(buf) {
                log.with { $0.append(request) }
                send(handler(request), on: conn)
            } else if error != nil || done {
                conn.cancel()
            } else {
                read(conn, buffer: buf, handler: handler, log: log)
            }
        }
    }

    /// A complete request, or nil if more bytes are needed.
    private static func parse(_ data: Data) -> FakeRequest? {
        guard let end = data.firstRange(of: Data("\r\n\r\n".utf8)) else { return nil }
        let head = String(decoding: data[..<end.lowerBound], as: UTF8.self)
        var lines = head.components(separatedBy: "\r\n")
        let start = lines.removeFirst().split(separator: " ")
        guard start.count >= 2 else { return nil }
        var headers: [String: String] = [:]
        for line in lines {
            guard let colon = line.firstIndex(of: ":") else { continue }
            headers[line[..<colon].lowercased()] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        let length = Int(headers["content-length"] ?? "0") ?? 0
        let bodyStart = end.upperBound
        guard data.count - bodyStart >= length else { return nil }
        let target = String(start[1])
        let parts = target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        return FakeRequest(method: String(start[0]), path: String(parts[0]), query: parts.count > 1 ? String(parts[1]) : "",
                           headers: headers, body: Data(data[bodyStart..<bodyStart + length]))
    }

    private static func send(_ r: FakeResponse, on conn: NWConnection) {
        let reason = [200: "OK", 204: "No Content", 302: "Found", 400: "Bad Request", 401: "Unauthorized",
                      403: "Forbidden", 404: "Not Found", 500: "Internal Server Error"][r.status] ?? "Status"
        var head = "HTTP/1.1 \(r.status) \(reason)\r\nContent-Length: \(r.body.count)\r\nConnection: close\r\n"
        for (k, v) in r.headers { head += "\(k): \(v)\r\n" }
        head += "\r\n"
        conn.send(content: Data(head.utf8) + r.body, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
            conn.cancel()
        })
    }
}

/// Mutable fake-router state shared between the handler (network queue) and the test.
public final class FakeState<T: Sendable>: Sendable {
    private let m: Mutex<T>
    public init(_ value: T) { m = Mutex(value) }
    public func with<R>(_ body: (inout T) -> R) -> R { m.withLock { body(&$0) } }
    public var value: T { m.withLock { $0 } }
}
