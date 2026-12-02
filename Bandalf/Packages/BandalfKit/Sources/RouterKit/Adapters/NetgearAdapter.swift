// SPDX-License-Identifier: GPL-3.0-or-later
//
// NETGEAR routers and Orbi mesh: the SOAP API the NETGEAR app uses, on the router itself (port 5000 over HTTP by
// default; some firmware uses 80, or HTTPS on 443 / 5555). The same API Home Assistant's built-in NETGEAR
// integration reads through pynetgear (MIT, © 2013 Paulus Schoutsen and contributors), from which the message
// shapes, the session header and the response-code rules here are taken; no code is copied.
//
//   POST /soap/server_sa/   SOAPAction: urn:NETGEAR-ROUTER:service:<Service>:1#<Method>
//   sign in    DeviceConfig#SOAPLogin {Username, Password} → a session cookie (newer firmware), or
//              ParentalControl#Authenticate {NewUsername, NewPassword} (older; the session is tied to this address)
//   devices    DeviceInfo#GetAttachDevice2 (XML list), else GetAttachDevice ("count@1;IP;Name;MAC;…@2;…")
//   total      DeviceConfig#GetTrafficMeterStatistics (MB; the router's Traffic Meter must be on)
//   block      DeviceConfig#ConfigurationStarted → SetBlockDeviceByMAC {NewAllowOrBlock, NewMACAddress}
//              → ConfigurationFinished (needs Access Control on)
//   info       DeviceInfo#GetInfo (model, firmware); reboot: DeviceConfig#Reboot

import BandalfCore
import Foundation

public actor NetgearAdapter: RouterAdapter {
    public nonisolated let displayName = "NETGEAR"
    public nonisolated let capabilities: RouterCapabilities = [.listClients, .wanBytes, .pauseDevice, .reboot]

    /// The one session id the router accepts from apps (it has never been anything else).
    static let sessionID = "A7D88AE69687E58D9A00"
    static let servicePrefix = "urn:NETGEAR-ROUTER:service:"

    private let c: RouterConnection
    private let http: RouterHTTP
    /// Candidate base URLs, the configured one first; the one that signs in is kept.
    private var bases: [URL]
    private var signedIn = false
    private var useOldLogin = false
    /// One operation at a time: the actor alone lets a poll run between a pause's three calls (or sign in twice).
    private var busy = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    private func exclusive<T: Sendable>(_ body: () async throws -> T) async throws -> T {
        if busy { await withCheckedContinuation { waiting.append($0) } } else { busy = true }
        defer { if waiting.isEmpty { busy = false } else { waiting.removeFirst().resume() } }
        return try await body()
    }

    public init(_ c: RouterConnection) {
        self.init(c, bases: Self.defaultBases(c.host))
    }

    /// `bases`: exact addresses to try, in order (tests pass their own).
    init(_ c: RouterConnection, bases: [URL]) {
        self.c = c
        http = RouterHTTP(pinnedFingerprint: c.pinnedFingerprint, timeout: 15, host: c.host)
        self.bases = bases
    }

    /// The configured address when it names a scheme or port; otherwise the ports NETGEAR firmware uses, in the
    /// order its own app tries them.
    static func defaultBases(_ host: String) -> [URL] {
        if host.contains("://") || host.contains(":") {
            return URL(string: host.contains("://") ? host : "http://\(host)").map { [$0] } ?? []
        }
        return ["http://\(host):5000", "http://\(host)", "https://\(host)", "https://\(host):5555"].compactMap(URL.init)
    }

    public nonisolated var certificateFingerprint: String? { http.lastSeenFingerprint }

    // MARK: RouterAdapter

    public func snapshot() async throws -> RouterSnapshot {
        try await exclusive { try await readSnapshot() }
    }

    private func readSnapshot() async throws -> RouterSnapshot {
        let now = Date()
        var clients: [ClientSnapshot]
        if let xml = try? await call("DeviceInfo", "GetAttachDevice2") {
            clients = Self.parseAttach2(xml)
        } else {
            clients = Self.parseAttach1(try await call("DeviceInfo", "GetAttachDevice"))
        }
        // The Traffic Meter is optional: without it there's simply no household total.
        if let meter = try? await call("DeviceConfig", "GetTrafficMeterStatistics"), let total = Self.parseMonthTotal(meter) {
            clients.append(.wholeHome(CounterReading(counters: total, at: now)))
        }
        return RouterSnapshot(clients: clients, wan: nil, lan: nil, takenAt: now)
    }

    public func setPaused(_ id: DeviceID, paused: Bool) async throws {
        try await exclusive {
            try await configure("SetBlockDeviceByMAC", ["NewAllowOrBlock": paused ? "Block" : "Allow", "NewMACAddress": id.mac.uppercased()])
        }
    }

    public func reboot() async throws {
        try await exclusive {
            _ = try await call("DeviceConfig", "ConfigurationStarted", ["NewSessionID": Self.sessionID])
            do {
                _ = try await call("DeviceConfig", "Reboot")
            } catch {
                await finishConfiguration()
                throw error
            }
        }
    }

    public func deviceInfo() async throws -> RouterDeviceInfo {
        let v = Self.values(try await exclusive { try await call("DeviceInfo", "GetInfo") })
        guard let model = v["ModelName"], let fw = v["Firmwareversion"] ?? v["FirmwareVersion"] else {
            throw RouterError.malformedResponse("GetInfo: no model or firmware")
        }
        // NVD files NETGEAR firmware per model: cpe:2.3:o:netgear:rax50_firmware, versions without the leading V.
        let version = fw.hasPrefix("V") || fw.hasPrefix("v") ? String(fw.dropFirst()) : fw
        return RouterDeviceInfo(vendor: "NETGEAR", model: model, firmware: fw,
                                cpeBases: ["cpe:2.3:o:netgear:\(model.lowercased())_firmware"], cpeVersion: version)
    }

    public func logout() async {
        // The API has no sign-out; dropping the cookie ends Bandalf's side of the session (after any operation in
        // progress, so a pause isn't cut in half).
        _ = try? await exclusive {
            signedIn = false
            http.clearCookies()
        }
    }

    // MARK: Requests

    /// A setting change: the router wants it wrapped in a configuration session.
    private func configure(_ method: String, _ params: [String: String]) async throws {
        _ = try await call("DeviceConfig", "ConfigurationStarted", ["NewSessionID": Self.sessionID])
        do {
            _ = try await call("DeviceConfig", method, params)
        } catch {
            await finishConfiguration()
            if case RouterError.rpc(let code, _) = error, code == "501" {
                throw RouterError.unsupported("Turn on Access Control in the NETGEAR app or the router's page (Security › Access Control) so devices can be paused.")
            }
            throw error
        }
        await finishConfiguration()
    }

    /// Close the router's configuration session, even if the caller was cancelled (an open one blocks the
    /// router's own app and page from changing settings).
    private func finishConfiguration() async {
        let close = Task { try await self.send("DeviceConfig", "ConfigurationFinished", ["NewStatus": "ChangesApplied"]) }
        _ = try? await close.value
    }

    /// One SOAP call, signed in first; a session that lapsed (401) is renewed once.
    private func call(_ service: String, _ method: String, _ params: [String: String] = [:]) async throws -> Data {
        if !signedIn { try await signIn() }
        do {
            return try await send(service, method, params)
        } catch RouterError.badCredentials {
            signedIn = false
            try await signIn()
            return try await send(service, method, params)
        }
    }

    private func signIn() async throws {
        let password = try await c.password()
        let user = c.username.isEmpty ? "admin" : c.username
        var lastError: Error = RouterError.unreachable("no address answered")
        for (i, base) in bases.enumerated() {
            do {
                if !useOldLogin {
                    do {
                        // The session cookie it sets is kept by RouterHTTP and sent with every later call.
                        _ = try await send("DeviceConfig", "SOAPLogin", ["Username": user, "Password": password], base: base)
                    } catch RouterError.rpc(let code, _) where code == "501" || code == "404" {
                        useOldLogin = true
                    }
                }
                if useOldLogin {
                    _ = try await send("ParentalControl", "Authenticate", ["NewUsername": user, "NewPassword": password], base: base)
                }
                bases = [base] + bases.enumerated().filter { $0.offset != i }.map(\.element)
                signedIn = true
                return
            } catch RouterError.badCredentials(let code, _) where code == Self.soapRefusal {
                // The SOAP API itself said no: that's the password, whichever address.
                throw RouterError.badCredentials(code: "401", message: "NETGEAR refused the user name or password")
            } catch {
                // Anything else from this address (closed port, a web page instead of the API, an HTTP 401 or 404
                // from the web server, a certificate) means try the next one.
                lastError = error
                continue
            }
        }
        throw lastError
    }

    private func send(_ service: String, _ method: String, _ params: [String: String], base: URL? = nil) async throws -> Data {
        guard let base = base ?? bases.first else { throw RouterError.unreachable("no address") }
        var r = URLRequest(url: base.appending(path: "soap/server_sa/"), timeoutInterval: 30)
        r.httpMethod = "POST"
        r.setValue("\(Self.servicePrefix)\(service)#\(method)", forHTTPHeaderField: "SOAPAction")
        r.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
        // What the router expects from its own app (pynetgear sends the same).
        r.setValue("multipart/form-data", forHTTPHeaderField: "Content-Type")
        r.httpBody = Data(Self.envelope(service: service, method: method, params: params).utf8)
        let (data, _) = try await http.send(r)
        let text = String(decoding: data, as: UTF8.self)
        switch Self.responseCode(text) {
        case nil: throw RouterError.malformedResponse("\(method): no ResponseCode")
        case let code? where Self.okCodes.contains(code): return data
        case "401"?: throw RouterError.badCredentials(code: Self.soapRefusal, message: "\(method) refused")
        case let code?: throw RouterError.rpc(code: code, message: "\(method) failed")
        }
    }

    // MARK: Message shapes (pure, tested)

    /// The code `badCredentials` carries when the SOAP API (not the web server) refused: a session to renew, or at
    /// sign-in a wrong password.
    static let soapRefusal = "SOAP-401"

    /// Response codes that mean success (some calls answer 1, 2 or 3 with data).
    static let okCodes: Set<String> = ["0", "000", "0000", "1", "001", "2", "002", "3", "003"]

    static func envelope(service: String, method: String, params: [String: String]) -> String {
        let inner = params.sorted { $0.key < $1.key }.map { "<\($0.key)>\(escape($0.value))</\($0.key)>" }.joined(separator: "\n")
        let body: String
        if service == "ParentalControl", method == "Authenticate" {
            body = "<SOAP-ENV:Body>\n<Authenticate>\n\(inner)\n</Authenticate>\n</SOAP-ENV:Body>"
        } else {
            body = "<SOAP-ENV:Body>\n<M1:\(method) xmlns:M1=\"\(servicePrefix)\(service):1\">\n\(inner)\n</M1:\(method)>\n</SOAP-ENV:Body>"
        }
        return """
        <?xml version="1.0" encoding="utf-8" standalone="no"?>
        <SOAP-ENV:Envelope xmlns:SOAPSDK1="http://www.w3.org/2001/XMLSchema" xmlns:SOAPSDK2="http://www.w3.org/2001/XMLSchema-instance" xmlns:SOAPSDK3="http://schemas.xmlsoap.org/soap/encoding/" xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">
        <SOAP-ENV:Header>
        <SessionID>\(sessionID)</SessionID>
        </SOAP-ENV:Header>
        \(body)
        </SOAP-ENV:Envelope>
        """
    }

    static func escape(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;").replacingOccurrences(of: "\"", with: "&quot;")
    }

    static func responseCode(_ text: String) -> String? {
        guard let a = text.range(of: "<ResponseCode>"), let b = text.range(of: "</ResponseCode>", range: a.upperBound..<text.endIndex) else { return nil }
        return text[a.upperBound..<b.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Every element inside the method's response, by local name.
    static func values(_ data: Data) -> [String: String] {
        guard let doc = XMLTree.parse(data), let body = doc.first("Body") else { return [:] }
        var out: [String: String] = [:]
        func walk(_ n: XMLTree.Node) {
            if n.children.isEmpty { out[n.name] = n.text.trimmingCharacters(in: .whitespacesAndNewlines) }
            n.children.forEach(walk)
        }
        walk(body)
        return out
    }

    static func isIPv4(_ s: String) -> Bool {
        let p = s.split(separator: ".", omittingEmptySubsequences: false)
        return p.count == 4 && p.allSatisfy { UInt8($0) != nil }
    }

    static func clean(_ s: String?) -> String? {
        guard let s = s?.trimmingCharacters(in: .whitespaces), !s.isEmpty, !["unknown", "<unknown>", "--"].contains(s.lowercased()) else { return nil }
        return s
    }

    static func medium(_ connection: String?) -> LinkMedium {
        let c = (connection ?? "").lowercased()
        if c.contains("wired") || c.contains("ethernet") { return .wired }
        if c.contains("5g") || c.contains("5 g") { return .wifi(band: "5 GHz") }
        if c.contains("6g") || c.contains("6 g") { return .wifi(band: "6 GHz") }
        if c.contains("2.4") { return .wifi(band: "2.4 GHz") }
        if c.contains("wireless") || c.contains("wifi") || c.contains("802.11") { return .wifi(band: nil) }
        return .unknown
    }

    static func parseAttach2(_ data: Data) -> [ClientSnapshot] {
        guard let doc = XMLTree.parse(data) else { return [] }
        return doc.all("Device").compactMap { d in
            guard let mac = clean(d.value("MAC")), let id = DeviceID(mac: mac) else { return nil }
            return ClientSnapshot(id: id, hostname: realName(clean(d.value("Name"))), ipv4: clean(d.value("IP")),
                                  medium: medium(d.value("ConnectionType")))
        }
    }

    /// The older form: "3@1;192.168.1.2;Laptop;AA:BB:…;wireless;144;80;Allow@2;…" (the first field is a count).
    /// A device chooses its own name, and a name can hold ";" or "@". So: the fixed fields are read from the ends;
    /// when the router uses the full eight-field form, every entry must have it; an entry's number must be within
    /// the count the router announced, and above the previous one. Anything else is a fragment and is dropped
    /// (losing one oddly named device is better than inventing one).
    static func parseAttach1(_ data: Data) -> [ClientSnapshot] {
        guard let doc = XMLTree.parse(data), let text = doc.value("NewAttachDevice") else { return [] }
        var parts = text.replacingOccurrences(of: "&lt;unknown&gt;", with: "<unknown>").split(separator: "@").map(String.init)
        guard parts.count > 1, let count = Int(parts.removeFirst()) else { return [] }
        let rows = parts.map { $0.split(separator: ";", omittingEmptySubsequences: false).map(String.init) }
        let fullForm = rows.filter { $0.count >= 8 }.count * 2 >= rows.count
        var lastIndex = 0
        var out: [ClientSnapshot] = []
        for f in rows {
            guard f.count >= 4, let index = Int(f[0]), index > lastIndex, index <= count, isIPv4(f[1]) else { continue }
            if fullForm, f.count < 8 { continue }
            let macField = fullForm ? f[f.count - 5] : f[3]
            guard let id = DeviceID(mac: macField) else { continue }
            let name = fullForm ? f[2..<(f.count - 5)].joined(separator: ";") : f[2]
            lastIndex = index
            out.append(ClientSnapshot(id: id, hostname: realName(clean(name)), ipv4: f[1],
                                      medium: fullForm ? medium(f[f.count - 4]) : (f.count >= 5 ? medium(f[4]) : .unknown)))
        }
        return out
    }

    /// This month's totals from the Traffic Meter ("25,350.10" MB, or "6.19/0.88" total/average). Nil when the
    /// meter is off ("--") or the answer is malformed. NETGEAR's MB are decimal megabytes here.
    static func parseMonthTotal(_ data: Data) -> ByteCounters? {
        let v = values(data)
        func mb(_ key: String) -> UInt64? {
            guard let raw = v[key]?.replacingOccurrences(of: ",", with: ""), !raw.contains("--") else { return nil }
            let first = raw.split(separator: "/").first.map(String.init) ?? raw
            return Double(first).map { UInt64(max(0, $0) * 1_000_000) }
        }
        guard let d = mb("NewMonthDownload"), let u = mb("NewMonthUpload") else { return nil }
        return ByteCounters(download: d, upload: u)
    }
}
