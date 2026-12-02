// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation

/// Jio AirFiber IDU (JIDU6801) — JSON-RPC 2.0 over `POST https://<gateway>/WCGI`.
///
/// Login flow (from the router's own web UI): `preLogin {}` → `login {username, password}` → `{token}` →
/// later calls carry `Authorization: Bearer <token>`. Per-device byte counters exist only for Wi-Fi clients;
/// wired devices are derived upstream as "WAN total − Wi-Fi sum".
public actor JioAirFiberAdapter: RouterAdapter {
    public nonisolated let displayName = "Jio AirFiber"
    public nonisolated let capabilities: RouterCapabilities = [.listClients, .perDeviceBytes, .wanBytes]

    public typealias PasswordProvider = @Sendable () async throws -> String

    private let endpoint: URL
    private let username: String
    private let password: PasswordProvider
    private let trust: PinnedTrustDelegate
    private let session: URLSession
    private var token: String?

    /// - Parameters:
    ///   - host: the gateway, e.g. "192.168.31.1".
    ///   - pinnedFingerprint: SHA-256 of the router's certificate. nil only during first-time setup.
    ///   - password: fetched on demand (e.g. from the Keychain) so it isn't held in memory longer than needed.
    public init(host: String, username: String, pinnedFingerprint: String?, password: @escaping PasswordProvider) {
        endpoint = URL(string: "https://\(host)/WCGI")!
        self.username = username
        self.password = password
        trust = PinnedTrustDelegate(pinnedFingerprint: pinnedFingerprint)
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 10
        config.httpCookieStorage = nil
        config.urlCache = nil
        session = URLSession(configuration: config, delegate: trust, delegateQueue: nil)
    }

    /// A URLSession lives until it's invalidated; without this every reconnect would leak one.
    deinit { session.finishTasksAndInvalidate() }

    /// The router certificate fingerprint seen on the last connection (show it to the user to pin on first setup).
    public nonisolated var certificateFingerprint: String? { trust.lastSeenFingerprint }

    // MARK: RouterAdapter

    public func snapshot() async throws -> RouterSnapshot {
        try await withSession {
            // One request at a time: the router's CGI handles requests serially and may drop concurrent ones.
            let wireless: [JioWirelessClient]? = try await self.call("getWirelessClients")
            let lan: [JioLanClient]? = try await self.call("getLanClients")
            let ports: [JioPortStatistics]? = try await self.call("getDeviceStatistics")
            return Self.merge(wireless: wireless ?? [], lan: lan ?? [], ports: ports ?? [], at: Date())
        }
    }

    /// `getSystemInformation`: the model and firmware ("GMOBJIO_JIDU6801_R3.2.6"). Jio isn't a product NVD lists
    /// for this model, so there's no CPE.
    public func deviceInfo() async throws -> RouterDeviceInfo {
        try await withSession {
            let info: FlatJSON? = try await self.call("getSystemInformation")
            let flat = info?.values ?? [:]
            func pick(_ words: [String]) -> String? {
                for w in words { if let hit = flat.first(where: { $0.key.lowercased().hasSuffix(w) && !$0.value.isEmpty }) { return hit.value } }
                return nil
            }
            guard let firmware = pick(["firmwareversion", "softwareversion", "fwversion", "swversion", "firmware", "version"]) else {
                throw RouterError.malformedResponse("getSystemInformation: no firmware version (fields: \(flat.keys.sorted().prefix(20).joined(separator: ", ")))")
            }
            return RouterDeviceInfo(vendor: "Jio", model: pick(["modelname", "productclass", "model", "devicename"]) ?? "AirFiber", firmware: firmware)
        }
    }

    public func logout() async {
        guard let token else { return }
        struct LogoutParams: Encodable { let authHeader: String }
        let _: EmptyParams? = try? await call("logout", params: LogoutParams(authHeader: "Bearer \(token)"))
        self.token = nil
    }

    // MARK: Merge (pure, unit-tested)

    static func merge(wireless: [JioWirelessClient], lan: [JioLanClient], ports: [JioPortStatistics], at now: Date) -> RouterSnapshot {
        var byID: [DeviceID: ClientSnapshot] = [:]

        for lease in lan {
            guard let id = DeviceID(mac: lease.macAddress) else { continue }
            let ips = JioParse.addresses(lease.ipv4Address) + JioParse.addresses(lease.ipv6Address)
            byID[id] = ClientSnapshot(
                id: id,
                hostname: JioAirFiberAdapter.realHostname(lease.hostName),
                ipv4: ips.first(where: { !$0.contains(":") }),
                ipv6: ips.filter { $0.contains(":") },
                medium: .wired // until the Wi-Fi list says otherwise (a stale lease also lands here)
            )
        }

        for station in wireless {
            guard let id = DeviceID(mac: station.macAddress) else { continue }
            var client = byID[id] ?? ClientSnapshot(id: id)
            client.medium = .wifi(band: station.radio)
            if station.bytesRx != nil || station.bytesTx != nil {
                client.reading = CounterReading(
                    // AP perspective → device perspective: AP transmit = device download.
                    counters: ByteCounters(download: station.bytesTx?.value ?? 0, upload: station.bytesRx?.value ?? 0),
                    sessionSeconds: JioParse.seconds(fromDuration: station.timeConnected),
                    at: now
                )
            }
            byID[id] = client
        }

        func port(_ name: String, downloadIsRx: Bool) -> CounterReading? {
            ports.first { $0.port?.uppercased() == name }.map {
                let rx = $0.rxBs?.value ?? 0, tx = $0.txBs?.value ?? 0
                return CounterReading(
                    counters: downloadIsRx ? ByteCounters(download: rx, upload: tx) : ByteCounters(download: tx, upload: rx),
                    sessionSeconds: JioParse.seconds(fromDuration: $0.uptime),
                    at: now
                )
            }
        }
        // Router perspective → device perspective. WAN: received from the internet = download.
        // LAN: transmitted towards the devices = their download.
        return RouterSnapshot(
            clients: byID.values.sorted { $0.id < $1.id },
            wan: port("WAN", downloadIsRx: true),
            lan: port("LAN", downloadIsRx: false),
            takenAt: now
        )
    }

    // MARK: Session handling

    private func withSession<T: Sendable>(_ body: () async throws -> T) async throws -> T {
        if token == nil { try await login() }
        do {
            return try await body()
        } catch RouterError.sessionExpired(_) {
            token = nil
            try await login()
            return try await body()
        }
    }

    private func login() async throws {
        let _: JioPreLogin? = try? await call("preLogin")
        let result: JioLoginResult?
        do {
            result = try await call("login", params: JioLoginParams(username: username, password: try await password()))
        } catch RouterError.rpc(let code, let message) {
            // One admin at a time: a session held elsewhere isn't a wrong password.
            if code.uppercased().contains("DUPLICATE") { throw RouterError.sessionBusy(code: code) }
            throw RouterError.badCredentials(code: code, message: message)
        }
        guard let token = result?.token, !token.isEmpty else {
            throw RouterError.malformedResponse("login returned no token")
        }
        self.token = token
        // The web UI always follows login with these two calls; the session may not be active until they run.
        let _: EmptyParams? = try? await call("postLogin")
        let _: EmptyParams? = try? await call("getSessionStatus")
    }

    // MARK: Transport

    private func call<R: Decodable>(_ method: String) async throws -> R? {
        try await call(method, params: EmptyParams())
    }

    private func call<P: Encodable, R: Decodable>(_ method: String, params: P) async throws -> R? {
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json, text/plain, */*", forHTTPHeaderField: "Accept")
        request.setValue("Bearer \(token ?? "undefined")", forHTTPHeaderField: "Authorization")
        request.setValue("no-cache, no-store, must-revalidate", forHTTPHeaderField: "Cache-Control")
        // The web UI's requests carry these automatically; some firmwares check them (CSRF guard).
        if let host = endpoint.host() {
            request.setValue("https://\(host)", forHTTPHeaderField: "Origin")
            request.setValue("https://\(host)/", forHTTPHeaderField: "Referer")
        }
        request.httpBody = try JSONEncoder().encode(RPCRequest(method: method, params: params, id: UUID().uuidString))

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch let error as URLError where error.code == .serverCertificateUntrusted
                    || (error.code == .cancelled && trust.pinnedFingerprint != nil && trust.lastSeenFingerprint != trust.pinnedFingerprint) {
            // The pinning delegate cancels the handshake when the certificate differs from the pinned one.
            throw RouterError.untrustedCertificate(fingerprint: trust.lastSeenFingerprint ?? "unknown")
        } catch let error as URLError where error.code == .cancelled {
            throw CancellationError()
        } catch {
            throw RouterError.unreachable(error.localizedDescription)
        }

        let isLoginStep = method == "login" || method == "preLogin"
        if let http = response as? HTTPURLResponse, http.statusCode == 401 || http.statusCode == 403 {
            if isLoginStep { throw RouterError.rpc(code: "HTTP_\(http.statusCode)", message: "rejected by router") }
            throw RouterError.sessionExpired(code: "HTTP_\(http.statusCode) on \(method)")
        }
        let envelope: RPCEnvelope<R>
        do {
            envelope = try JSONDecoder().decode(RPCEnvelope<R>.self, from: data)
        } catch {
            throw RouterError.malformedResponse("\(method): \(error)")
        }
        guard envelope.status?.uppercased() == "OK" else {
            let code = envelope.code ?? "UNKNOWN"
            let upper = code.uppercased()
            if !isLoginStep, upper.contains("SESSION") || upper.contains("TOKEN") || upper.contains("AUTH") {
                throw RouterError.sessionExpired(code: "\(code) on \(method): \(envelope.message ?? "")")
            }
            throw RouterError.rpc(code: code, message: envelope.message ?? "")
        }
        return envelope.results
    }

    /// The router fills unknown hostnames with placeholders; those aren't names.
    static func realHostname(_ raw: String?) -> String? {
        guard let h = raw?.trimmingCharacters(in: .whitespaces), !h.isEmpty else { return nil }
        let placeholders = ["not available", "unknown", "n/a", "*", "-", "none"]
        return placeholders.contains(h.lowercased()) ? nil : h
    }
}

/// Any JSON, flattened to dotted keys and scalar strings (for answers whose shape isn't fixed).
struct FlatJSON: Decodable, Sendable {
    var values: [String: String] = [:]

    private struct Key: CodingKey {
        var stringValue: String
        var intValue: Int?
        init(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { stringValue = String(intValue); self.intValue = intValue }
    }

    init(from decoder: any Decoder) throws {
        try Self.walk(decoder, prefix: "", into: &values, depth: 0)
    }

    private static func walk(_ d: any Decoder, prefix: String, into out: inout [String: String], depth: Int) throws {
        guard depth < 6 else { return }
        if let c = try? d.container(keyedBy: Key.self) {
            for k in c.allKeys {
                let sub = try c.superDecoder(forKey: k)
                try walk(sub, prefix: prefix.isEmpty ? k.stringValue : "\(prefix).\(k.stringValue)", into: &out, depth: depth + 1)
            }
        } else if var a = try? d.unkeyedContainer() {
            var i = 0
            while !a.isAtEnd, i < 50 {
                try walk(try a.superDecoder(), prefix: "\(prefix).\(i)", into: &out, depth: depth + 1)
                i += 1
            }
        } else if let c = try? d.singleValueContainer() {
            if let s = try? c.decode(String.self) { out[prefix] = s }
            else if let n = try? c.decode(Double.self) { out[prefix] = n == n.rounded() ? String(Int(n)) : String(n) }
            else if let b = try? c.decode(Bool.self) { out[prefix] = b ? "true" : "false" }
        }
    }
}
