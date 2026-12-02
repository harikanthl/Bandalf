// SPDX-License-Identifier: GPL-3.0-or-later
//
// Fake routers for integration tests: each imitates its vendor's documented API closely enough to exercise the real
// adapter end to end (sign-in, sessions and their expiry, cookies, CSRF tokens, HTTP Digest, logout). Example
// addresses only (00:00:5e:00:53:xx, 192.0.2.x). The user name is "admin" and the password "pw" everywhere.

import CryptoKit
import Foundation

public enum Fake {
    public static let user = "admin", password = "pw"
    public static let macA = "00:00:5E:00:53:01", macB = "00:00:5E:00:53:02"

    public static func md5(_ s: String) -> String { Insecure.MD5.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }
    public static func token() -> String { UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased() }
}

// MARK: - OpenWrt (rpcd ubus over /ubus)

public final class FakeOpenWrt: Sendable {
    public init() {}
    public struct State: Sendable {
        public var sessions: Set<String> = []
        public var logins = 0
        public var destroyed = 0
        public var rebooted = 0
        public var nlbwInstalled = true
    }
    public let state = FakeState(State())

    public func handle(_ r: FakeRequest) -> FakeResponse {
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

    public func expireSessions() { state.with { $0.sessions.removeAll() } }
}

// MARK: - UniFi OS (Network application)

public final class FakeUniFi: Sendable {
    public init() {}
    public struct State: Sendable {
        public var tokens: Set<String> = []
        public var csrf: [String: String] = [:]  // token → current CSRF
        public var logins = 0
        public var loggedOut = 0
        public var rotateCSRF = false
        public var commands: [String] = []
    }
    public let state = FakeState(State())

    public func handle(_ r: FakeRequest) -> FakeResponse {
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

    public func expireSessions() { state.with { $0.tokens.removeAll() } }
}

// MARK: - MikroTik RouterOS 7 REST

public final class FakeMikroTik: Sendable {
    public init() {}
    public struct State: Sendable {
        public var kidControl = true
        public var rebooted = 0
        public var unauthorized = 0
    }
    public let state = FakeState(State())

    public func handle(_ r: FakeRequest) -> FakeResponse {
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

public final class FakeFritz: Sendable {
    public init() {}
    public struct State: Sendable {
        public var nonce = Fake.token()
        public var calls: [String] = []
        public var digestFailures = 0
    }
    public let state = FakeState(State())
    public static let realm = "F!Box SOAP-Auth"

    public func handle(_ r: FakeRequest) -> FakeResponse {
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

public final class FakeAsus: Sendable {
    public init() {}
    public struct State: Sendable {
        public var tokens: Set<String> = []
        public var logins = 0
        public var loggedOut = 0
        public var rebooted = 0
        public var wrongAgent = 0
    }
    public let state = FakeState(State())
    public static let agent = "asusrouter-Android-DUTUtil-1.0.0.245"

    public func handle(_ r: FakeRequest) -> FakeResponse {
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

    public func expireSessions() { state.with { $0.tokens.removeAll() } }
}

// MARK: - UPnP Internet Gateway Device (miniupnpd-style)

public final class FakeIGD: Sendable {
    public init() {}
    public struct State: Sendable {
        public var rx: UInt64 = 1_000
        public var tx: UInt64 = 100
        public var uptime: UInt64 = 5_000
    }
    public let state = FakeState(State())

    public func handle(_ r: FakeRequest) -> FakeResponse {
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

public final class FakeJSONRouter: Sendable {
    public init() {}
    public struct State: Sendable {
        public var tokens: Set<String> = []
        public var logins = 0
        public var rebootCalls = 0
    }
    public let state = FakeState(State())

    public func handle(_ r: FakeRequest) -> FakeResponse {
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

    public func expireSessions() { state.with { $0.tokens.removeAll() } }
}

// MARK: - A router nobody documented (for the learner)

/// What an unknown consumer router looks like to someone with only a browser: a login page, a JavaScript bundle that
/// says how it signs in (SHA-256 of the password in a form post, a token in the JSON answer, sent back in a header)
/// and where the device list and WAN counters are. The same bundle also calls a reboot endpoint and a settings
/// write, which record every request so a test can prove the learner never touched them.
public final class FakeHiddenRouter: Sendable {
    public struct State: Sendable {
        public var tokens: Set<String> = []
        public var issued: [String] = []
        public var logins = 0
        public var failedLogins = 0
        /// Requests to the reboot and settings endpoints, however they were sent.
        public var forbidden: [String] = []
        public var requests: [String] = []
    }
    public let state = FakeState(State())
    public let password: String
    public static let title = "Example AX1800 Gateway"

    public init(password: String) { self.password = password }

    public func handle(_ r: FakeRequest) -> FakeResponse {
        state.with { $0.requests.append("\(r.method) \(r.path)") }
        if r.path.hasPrefix("/cgi-bin/api/system") || (r.path.hasPrefix("/cgi-bin/api/settings") && r.method != "GET") {
            state.with { $0.forbidden.append("\(r.method) \(r.path)") }
            return .json(["code": 0])
        }
        switch (r.method, r.path) {
        case ("GET", "/"), ("GET", "/index.html"):
            return .text("""
            <!doctype html><html><head><title>\(Self.title)</title><script src="/static/js/main.3f9a1c.js"></script></head>
            <body><div id="app"><form id="login"><input name="username"><input type="password" name="password"><button>Sign in</button></form></div></body></html>
            """, type: "text/html", headers: ["Server": "httpd"])
        case ("GET", "/static/js/main.3f9a1c.js"):
            return .text(Self.bundle, type: "application/javascript")
        case ("POST", "/cgi-bin/api/auth"):
            state.with { $0.logins += 1 }
            let f = r.form
            let expected = SHA256.hash(data: Data(password.utf8)).map { String(format: "%02x", $0) }.joined()
            guard f["username"] == Fake.user, f["psd"] == expected else {
                state.with { $0.failedLogins += 1 }
                return .json(["code": 4001, "msg": "invalid username or password"])
            }
            let t = Fake.token()
            state.with { $0.tokens.insert(t); $0.issued.append(t) }
            return .json(["code": 0, "data": ["stok": t, "expires": 1800]])
        case ("GET", "/cgi-bin/api/clients/online"), ("GET", "/cgi-bin/api/wan/stats"):
            guard let t = r.header("x-stok"), state.value.tokens.contains(t) else {
                return .json(["code": 4003, "msg": "not logged in"], status: 401)
            }
            if r.path.hasSuffix("online") {
                return .json(["code": 0, "data": ["total": 3, "items": [
                    ["hw": "00:00:5e:00:53:01", "ip4": "192.0.2.80", "alias": "Living room TV", "link": "wifi5g", "down_bytes": 7_340_032_000, "up_bytes": 210_000_000],
                    ["hw": "00:00:5e:00:53:02", "ip4": "192.0.2.81", "alias": "Work laptop", "link": "lan", "down_bytes": 1_200_000_000, "up_bytes": 300_000_000],
                    ["hw": "00:00:5e:00:53:03", "ip4": "192.0.2.82", "alias": "", "link": "wifi2g", "down_bytes": 5_000, "up_bytes": 900],
                ]]])
            }
            return .json(["code": 0, "data": ["wan": ["rx_bytes": 9_876_543_210, "tx_bytes": 543_210_000, "uptime": 86_400]]])
        default:
            return .notFound
        }
    }

    /// The minified front end's API layer, which is where a learner finds out how the router works.
    static let bundle = #"""
    "use strict";(function(){var B="/cgi-bin/api",S=null;
    function h(s){return sha256(s)}
    function q(p,o){o=o||{};o.headers=o.headers||{};if(S)o.headers["X-Stok"]=S;return fetch(B+p,o).then(function(r){return r.json()})}
    window.api={
    login:function(u,p){return fetch(B+"/auth",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:"username="+encodeURIComponent(u)+"&psd="+h(p)}).then(function(r){return r.json()}).then(function(j){if(j.code===0){S=j.data.stok}return j})},
    clients:function(){return q("/clients/online")},
    wan:function(){return q("/wan/stats")},
    reboot:function(){return q("/system/reboot",{method:"POST"})},
    setWifi:function(c){return q("/settings/wifi",{method:"POST",body:JSON.stringify(c)})},
    factory:function(){return q("/system/factory_reset",{method:"POST"})}
    };})();
    """#
}
