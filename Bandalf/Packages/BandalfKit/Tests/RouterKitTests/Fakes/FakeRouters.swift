// SPDX-License-Identifier: GPL-3.0-or-later
//
// Fake routers for integration tests: each imitates its vendor's documented API closely enough to exercise the real
// adapter end to end (sign-in, sessions and their expiry, cookies, CSRF tokens, HTTP Digest, logout). Example
// addresses only (00:00:5e:00:53:xx, 192.0.2.x). The user name is "admin" and the password "pw" everywhere.

import CryptoKit
import Foundation

enum Fake {
    static let user = "admin", password = "pw"
    static let macA = "00:00:5E:00:53:01", macB = "00:00:5E:00:53:02"

    static func md5(_ s: String) -> String { Insecure.MD5.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }
    static func token() -> String { UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased() }
}

// MARK: - OpenWrt (rpcd ubus over /ubus)

final class FakeOpenWrt: Sendable {
    struct State: Sendable {
        var sessions: Set<String> = []
        var logins = 0
        var destroyed = 0
        var rebooted = 0
        var nlbwInstalled = true
    }
    let state = FakeState(State())

    func handle(_ r: FakeRequest) -> FakeResponse {
        guard r.method == "POST", r.path == "/ubus", let body = r.json as? [String: Any],
              let params = body["params"] as? [Any], params.count >= 3,
              let sid = params[0] as? String, let object = params[1] as? String, let method = params[2] as? String else { return .notFound }
        let args = params.count > 3 ? params[3] as? [String: Any] ?? [:] : [:]
        func result(_ status: Int, _ data: Any? = nil) -> FakeResponse {
            .json(["jsonrpc": "2.0", "id": body["id"] ?? 1, "result": data.map { [status, $0] } ?? [status]])
        }
        if object == "session", method == "login" {
            state.with { $0.logins += 1 }
            // rpcd answers a wrong password with status 6 (permission denied).
            guard args["username"] as? String == "root", args["password"] as? String == Fake.password else { return result(6) }
            let sid = Fake.token()
            state.with { _ = $0.sessions.insert(sid) }
            return result(0, ["ubus_rpc_session": sid, "timeout": 300])
        }
        // An unknown or expired session: rpcd's JSON-RPC "Access denied".
        guard state.value.sessions.contains(sid) else {
            return .json(["jsonrpc": "2.0", "id": body["id"] ?? 1, "error": ["code": -32002, "message": "Access denied"]])
        }
        switch (object, method) {
        case ("session", "destroy"):
            state.with { $0.sessions.remove(sid); $0.destroyed += 1 }
            return result(0)
        case ("luci-rpc", "getHostHints"):
            return result(0, [Fake.macA: ["ipaddrs": ["192.0.2.10"], "ip6addrs": ["2001:db8::10"], "name": "laptop"],
                              Fake.macB: ["ipaddrs": ["192.0.2.11"]]])
        case ("file", "exec"):
            guard state.value.nlbwInstalled else { return result(2) }  // not found
            let csv = #"{"columns":["mac","conns","rx_bytes","rx_pkts","tx_bytes","tx_pkts"],"data":[["00:00:5e:00:53:01",3,5000000,10,200000,5]]}"#
            return result(0, ["code": 0, "stdout": csv])
        case ("system", "reboot"):
            state.with { $0.rebooted += 1 }
            return result(0)
        default:
            return result(3)  // method not found
        }
    }

    func expireSessions() { state.with { $0.sessions.removeAll() } }
}

// MARK: - UniFi OS (Network application)

final class FakeUniFi: Sendable {
    struct State: Sendable {
        var tokens: Set<String> = []
        var csrf: [String: String] = [:]  // token → current CSRF
        var logins = 0
        var loggedOut = 0
        var rotateCSRF = false
        var commands: [String] = []
    }
    let state = FakeState(State())

    func handle(_ r: FakeRequest) -> FakeResponse {
        if r.method == "POST", r.path == "/api/auth/login" {
            state.with { $0.logins += 1 }
            let j = r.json as? [String: Any]
            guard j?["username"] as? String == Fake.user, j?["password"] as? String == Fake.password else {
                return .json(["code": "AUTHENTICATION_FAILED_INVALID_CREDENTIALS"], status: 401)
            }
            let token = Fake.token(), csrf = Fake.token()
            state.with { $0.tokens.insert(token); $0.csrf[token] = csrf }
            return .json(["username": Fake.user], headers: ["Set-Cookie": "TOKEN=\(token); Path=/; HttpOnly", "X-CSRF-Token": csrf])
        }
        // Everything else needs the cookie and the CSRF token that goes with it.
        guard let token = r.cookie("TOKEN"), state.value.tokens.contains(token),
              r.header("x-csrf-token") == state.value.csrf[token] else { return .json(["error": "unauthorized"], status: 401) }
        var headers: [String: String] = [:]
        if state.value.rotateCSRF {
            let next = Fake.token()
            state.with { $0.csrf[token] = next }
            headers["X-Updated-CSRF-Token"] = next
        }
        switch (r.method, r.path) {
        case ("GET", "/proxy/network/api/s/default/stat/sta"):
            return .json(["meta": ["rc": "ok"], "data": [
                ["mac": Fake.macA.lowercased(), "hostname": "tv", "ip": "192.0.2.20", "is_wired": false, "radio": "na",
                 "tx_bytes": 9_000, "rx_bytes": 1_000, "uptime": 300],
                ["mac": Fake.macB.lowercased(), "name": "Desk", "is_wired": true, "wired-tx_bytes": 700, "wired-rx_bytes": 70],
            ]], headers: headers)
        case ("POST", "/proxy/network/api/s/default/cmd/stamgr"):
            let j = r.json as? [String: Any]
            state.with { $0.commands.append("\(j?["cmd"] ?? "?") \(j?["mac"] ?? "?")") }
            return .json(["meta": ["rc": "ok"], "data": []], headers: headers)
        case ("POST", "/api/auth/logout"):
            state.with { $0.tokens.remove(token); $0.loggedOut += 1 }
            return .json([:])
        default:
            return .notFound
        }
    }

    func expireSessions() { state.with { $0.tokens.removeAll() } }
}

// MARK: - MikroTik RouterOS 7 REST

final class FakeMikroTik: Sendable {
    struct State: Sendable {
        var kidControl = true
        var rebooted = 0
        var unauthorized = 0
    }
    let state = FakeState(State())

    func handle(_ r: FakeRequest) -> FakeResponse {
        let expected = "Basic " + Data("\(Fake.user):\(Fake.password)".utf8).base64EncodedString()
        guard r.header("authorization") == expected else {
            state.with { $0.unauthorized += 1 }
            return .json(["error": 401, "message": "Unauthorized"], status: 401, headers: ["WWW-Authenticate": #"Basic realm="REST API""#])
        }
        switch (r.method, r.path) {
        case ("GET", "/rest/ip/dhcp-server/lease"):
            return .json([["mac-address": Fake.macA, "address": "192.0.2.30", "host-name": "phone", "status": "bound"],
                          ["mac-address": Fake.macB, "address": "192.0.2.31", "status": "bound"]])
        case ("GET", "/rest/ip/kid-control/device"):
            guard state.value.kidControl else { return .json(["error": 404, "message": "Not Found"], status: 404) }
            return .json([["mac-address": Fake.macA, "name": "phone", "bytes-down": "123456", "bytes-up": "789"]])
        case ("POST", "/rest/system/reboot"):
            state.with { $0.rebooted += 1 }
            return .json([])
        default:
            return .notFound
        }
    }
}

// MARK: - FRITZ!Box TR-064 (SOAP, HTTP Digest)

final class FakeFritz: Sendable {
    struct State: Sendable {
        var nonce = Fake.token()
        var calls: [String] = []
        var digestFailures = 0
    }
    let state = FakeState(State())
    static let realm = "F!Box SOAP-Auth"

    func handle(_ r: FakeRequest) -> FakeResponse {
        if r.path == "/devicehostlist.lua" {
            return .text("""
            <?xml version="1.0"?><List>
            <Item><Index>1</Index><IPAddress>192.0.2.40</IPAddress><MACAddress>\(Fake.macA)</MACAddress><Active>1</Active><HostName>Printer &amp; Scanner</HostName><InterfaceType>Ethernet</InterfaceType></Item>
            <Item><Index>2</Index><IPAddress>192.0.2.41</IPAddress><MACAddress>\(Fake.macB)</MACAddress><Active>1</Active><HostName>phone</HostName><InterfaceType>802.11</InterfaceType></Item>
            </List>
            """, type: "text/xml")
        }
        guard r.method == "POST", r.path.hasPrefix("/upnp/control/") else { return .notFound }
        guard verifyDigest(r) else {
            state.with { $0.digestFailures += 1 }
            return .text("", status: 401, headers: ["WWW-Authenticate": #"Digest realm="\#(Self.realm)", nonce="\#(state.value.nonce)", qop="auth", algorithm=MD5"#])
        }
        let action = r.header("soapaction")?.split(separator: "#").last.map { String($0).trimmingCharacters(in: CharacterSet(charactersIn: "\"")) } ?? ""
        state.with { $0.calls.append(action + (r.bodyText.contains("<NewDisallow>1</NewDisallow>") ? "(1)" : r.bodyText.contains("<NewDisallow>0</NewDisallow>") ? "(0)" : "")) }
        let values: [String: String]
        switch action {
        case "X_AVM-DE_GetHostListPath": values = ["NewX_AVM-DE_HostListPath": "/devicehostlist.lua?sid=\(Fake.token())"]
        case "GetAddonInfos": values = ["NewX_AVM_DE_TotalBytesSent64": "1234567", "NewX_AVM_DE_TotalBytesReceived64": "98765432"]
        case "DisallowWANAccessByIP", "Reboot": values = [:]
        default: return .text("", status: 500)
        }
        let out = values.map { "<\($0.key)>\($0.value)</\($0.key)>" }.joined()
        return .text("""
        <?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:\(action)Response xmlns:u="urn:dslforum-org:service:x:1">\(out)</u:\(action)Response></s:Body></s:Envelope>
        """, type: "text/xml")
    }

    /// RFC 2617 Digest with qop=auth, as the FRITZ!Box requires.
    private func verifyDigest(_ r: FakeRequest) -> Bool {
        guard let auth = r.header("authorization"), auth.hasPrefix("Digest ") else { return false }
        var f: [String: String] = [:]
        let re = try! NSRegularExpression(pattern: #"(\w+)=("([^"]*)"|[^,\s]+)"#)
        for m in re.matches(in: auth, range: NSRange(auth.startIndex..., in: auth)) {
            let key = String(auth[Range(m.range(at: 1), in: auth)!])
            let value = Range(m.range(at: 3), in: auth).map { String(auth[$0]) } ?? String(auth[Range(m.range(at: 2), in: auth)!])
            f[key] = value
        }
        guard f["username"] == Fake.user, f["realm"] == Self.realm, f["nonce"] == state.value.nonce,
              let uri = f["uri"], let nc = f["nc"], let cnonce = f["cnonce"], let qop = f["qop"], let response = f["response"] else { return false }
        let ha1 = Fake.md5("\(Fake.user):\(Self.realm):\(Fake.password)"), ha2 = Fake.md5("\(r.method):\(uri)")
        return response == Fake.md5("\(ha1):\(state.value.nonce):\(nc):\(cnonce):\(qop):\(ha2)")
    }
}

// MARK: - ASUS (Asuswrt app endpoints)

final class FakeAsus: Sendable {
    struct State: Sendable {
        var tokens: Set<String> = []
        var logins = 0
        var loggedOut = 0
        var rebooted = 0
        var wrongAgent = 0
    }
    let state = FakeState(State())
    static let agent = "asusrouter-Android-DUTUtil-1.0.0.245"

    func handle(_ r: FakeRequest) -> FakeResponse {
        // The firmware only serves these endpoints to its own app's User-Agent.
        guard r.header("user-agent") == Self.agent else {
            state.with { $0.wrongAgent += 1 }
            return .text("<html>Main_Login.asp</html>", type: "text/html")
        }
        switch (r.method, r.path) {
        case ("POST", "/login.cgi"):
            state.with { $0.logins += 1 }
            guard r.form["login_authorization"] == Data("\(Fake.user):\(Fake.password)".utf8).base64EncodedString() else {
                return .json(["error_status": "3"])
            }
            let token = Fake.token()
            state.with { _ = $0.tokens.insert(token) }
            return .json(["asus_token": token], headers: ["Set-Cookie": "asus_token=\(token); HttpOnly"])
        case ("POST", "/appGet.cgi"):
            // A lapsed session gets an empty object, not an error: the adapter must notice the missing hook.
            guard let token = r.cookie("asus_token"), state.value.tokens.contains(token) else { return .json([:]) }
            return .json([
                "get_clientlist": [Fake.macA: ["name": "PS5", "ip": "192.0.2.50", "isWL": "2", "isOnline": "1"],
                                   Fake.macB: ["name": "Old", "ip": "192.0.2.51", "isWL": "0", "isOnline": "0"],
                                   "maclist": [Fake.macA, Fake.macB]],
                "netdev": ["INTERNET_rx": "0x3b9aca00", "INTERNET_tx": "0x5f5e100"],
            ])
        case ("POST", "/applyapp.cgi"):
            guard let token = r.cookie("asus_token"), state.value.tokens.contains(token) else { return .text("", status: 403) }
            if r.form["action_mode"] == "reboot" { state.with { $0.rebooted += 1 } }
            return .json([:])
        case ("GET", "/Logout.asp"):
            if let token = r.cookie("asus_token") { state.with { $0.tokens.remove(token); $0.loggedOut += 1 } }
            return .text("logged out", type: "text/html")
        default:
            return .notFound
        }
    }

    func expireSessions() { state.with { $0.tokens.removeAll() } }
}

// MARK: - UPnP Internet Gateway Device (miniupnpd-style)

final class FakeIGD: Sendable {
    struct State: Sendable {
        var rx: UInt64 = 1_000
        var tx: UInt64 = 100
        var uptime: UInt64 = 5_000
    }
    let state = FakeState(State())

    func handle(_ r: FakeRequest) -> FakeResponse {
        switch r.path {
        case "/rootDesc.xml":
            return .text("""
            <?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
            <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><manufacturer>Example</manufacturer>
            <deviceList><device><deviceList><device><serviceList>
            <service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType><controlURL>/ctl/CmnIfCfg</controlURL></service>
            <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service>
            </serviceList></device></deviceList></device></deviceList></device></root>
            """, type: "text/xml")
        case "/ctl/CmnIfCfg", "/ctl/IPConn":
            let action = r.header("soapaction")?.split(separator: "#").last.map { String($0).trimmingCharacters(in: CharacterSet(charactersIn: "\"")) } ?? ""
            let s = state.value
            let (name, value): (String, UInt64) = switch action {
            case "GetTotalBytesReceived": ("NewTotalBytesReceived", s.rx)
            case "GetTotalBytesSent": ("NewTotalBytesSent", s.tx)
            case "GetStatusInfo": ("NewUptime", s.uptime)
            default: ("", 0)
            }
            guard !name.isEmpty else { return .text("", status: 500) }
            return .text("""
            <?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:\(action)Response xmlns:u="urn:schemas-upnp-org:service:x:1"><\(name)>\(value)</\(name)></u:\(action)Response></s:Body></s:Envelope>
            """, type: "text/xml")
        default:
            return .notFound
        }
    }
}

// MARK: - A JSON router with no adapter (for recipes)

final class FakeJSONRouter: Sendable {
    struct State: Sendable {
        var tokens: Set<String> = []
        var logins = 0
        var rebootCalls = 0
    }
    let state = FakeState(State())

    func handle(_ r: FakeRequest) -> FakeResponse {
        switch (r.method, r.path) {
        case ("POST", "/api/login"):
            state.with { $0.logins += 1 }
            let j = r.json as? [String: Any]
            guard j?["user"] as? String == Fake.user, j?["pass"] as? String == Fake.md5(Fake.password) else { return .json(["ok": false], status: 401) }
            let t = Fake.token()
            state.with { _ = $0.tokens.insert(t) }
            return .json(["ok": true, "data": ["token": t]])
        case (_, "/api/system/reboot"):
            state.with { $0.rebootCalls += 1 }
            return .json(["ok": true])
        case ("GET", "/api/devices"):
            guard let auth = r.header("authorization"), auth.hasPrefix("Bearer "), state.value.tokens.contains(String(auth.dropFirst(7))) else {
                return .json(["ok": false], status: 401)
            }
            return .json(["data": ["devices": [
                ["mac": "00-00-5E-00-53-01", "addr": "192.0.2.60", "label": "Tablet", "stats": ["rx": 900, "tx": 100]],
                ["mac": "00-00-5E-00-53-02", "addr": "not-an-ip", "label": "TV", "stats": ["rx": 5, "tx": 1]],
            ]]])
        default:
            return .notFound
        }
    }

    func expireSessions() { state.with { $0.tokens.removeAll() } }
}
