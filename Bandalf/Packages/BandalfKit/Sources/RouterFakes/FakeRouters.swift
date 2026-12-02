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
        /// UCI `network.wan`, staged and committed; reloads of netifd.
        public var staged: [String: StringOrList] = [:]
        public var committedValues: [String: StringOrList] = [:]
        public var reloads = 0
        public var committed: [String: Any] { committedValues.mapValues { $0.json } }
    }

    public enum StringOrList: Sendable, Equatable {
        case string(String), list([String])
        var json: Any { switch self { case .string(let s): s; case .list(let l): l } }
        init?(_ v: Any) {
            if let s = v as? String { self = .string(s) } else if let l = v as? [String] { self = .list(l) } else { return nil }
        }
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
        case ("uci", "get"):
            guard args["config"] as? String == "network", args["section"] as? String == "wan" else { return result(4) }
            return result(0, ["values": state.value.committed.merging([".type": "interface", "proto": "dhcp", "device": "wan"]) { a, _ in a }])
        case ("uci", "set"):
            guard args["config"] as? String == "network", args["section"] as? String == "wan",
                  let values = args["values"] as? [String: Any] else { return result(2) }
            state.with { s in
                if s.staged.isEmpty { s.staged = s.committedValues }
                for (k, v) in values { if let v = StringOrList(v) { s.staged[k] = v } }
            }
            return result(0)
        case ("uci", "delete"):
            guard args["config"] as? String == "network", args["section"] as? String == "wan" else { return result(2) }
            let options = (args["options"] as? [String]) ?? [(args["option"] as? String)].compactMap { $0 }
            state.with { s in
                if s.staged.isEmpty { s.staged = s.committedValues }
                for o in options { s.staged.removeValue(forKey: o) }
                if s.staged.isEmpty { s.staged = ["__empty": .string("")] }
            }
            return result(0)
        case ("uci", "commit"):
            guard args["config"] as? String == "network" else { return result(2) }
            state.with { s in
                if !s.staged.isEmpty { s.committedValues = s.staged.filter { $0.key != "__empty" } }
                s.staged = [:]
            }
            return result(0)
        case ("network", "reload"):
            state.with { $0.reloads += 1 }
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
        /// Integration API: the key it accepts, the gateway network's DHCP DNS override, and every PUT body.
        public var apiKey = "integration-key-1"
        public var dnsOverride: [String]? = nil
        public var putBodies: [Data] = []
        public var puts: [[String: Any]] { putBodies.map { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] ?? [:] } }
    }

    static let site = "88f7af54-98f8-306a-a1c7-c9349722b1f6", lan = "2a1b4c3d-0000-4000-8000-00000000000a",
               guest = "2a1b4c3d-0000-4000-8000-00000000000b", cams = "2a1b4c3d-0000-4000-8000-00000000000c"

    private func network(_ s: State) -> [String: Any] {
        var dhcp: [String: Any] = ["mode": "SERVER", "ipAddressRange": ["start": "192.0.2.100", "stop": "192.0.2.200"],
                                   "leaseTimeSeconds": 86400, "pingConflictDetectionEnabled": true]
        if let d = s.dnsOverride { dhcp["dnsServerIpAddressesOverride"] = d }
        return ["id": Self.lan, "default": true, "management": "GATEWAY", "name": "Default", "enabled": true, "vlanId": 1,
                "metadata": ["origin": "USER_DEFINED"], "internetAccessEnabled": true, "isolationEnabled": false, "mdnsForwardingEnabled": true,
                "ipv4Configuration": ["autoScaleEnabled": false, "hostIpAddress": "192.0.2.1", "prefixLength": 24, "dhcpConfiguration": dhcp]]
    }

    /// The official Integration API (`/proxy/network/integration/v1`, `X-API-KEY`), as UniFi Network 10.1.84 documents it.
    private func integration(_ r: FakeRequest) -> FakeResponse {
        guard r.header("x-api-key") == state.value.apiKey else { return .json(["statusCode": 401, "statusName": "UNAUTHORIZED"], status: 401) }
        let p = String(r.path.dropFirst("/proxy/network/integration/v1".count))
        switch (r.method, p) {
        case ("GET", "/sites"):
            return .json(["offset": 0, "limit": 200, "count": 1, "totalCount": 1,
                          "data": [["id": Self.site, "internalReference": "default", "name": "Default"]]])
        case ("GET", "/sites/\(Self.site)/networks"):
            return .json(["offset": 0, "limit": 200, "count": 3, "totalCount": 3, "data": [
                ["id": Self.lan, "management": "GATEWAY", "name": "Default", "enabled": true, "vlanId": 1, "default": true],
                ["id": Self.guest, "management": "GATEWAY", "name": "Guests", "enabled": true, "vlanId": 20, "default": false],
                ["id": Self.cams, "management": "SWITCH", "name": "Cameras", "enabled": true, "vlanId": 30, "default": false],
            ]])
        case ("GET", "/sites/\(Self.site)/networks/\(Self.lan)"):
            return .json(network(state.value))
        case ("GET", "/sites/\(Self.site)/networks/\(Self.guest)"):
            // A relay network: its DHCP isn't the gateway's to point anywhere.
            return .json(["id": Self.guest, "default": false, "management": "GATEWAY", "name": "Guests", "enabled": true, "vlanId": 20,
                          "ipv4Configuration": ["autoScaleEnabled": false, "hostIpAddress": "192.0.2.129", "prefixLength": 25,
                                                "dhcpConfiguration": ["mode": "RELAY", "dhcpServerIpAddresses": ["192.0.2.250"]]]])
        case ("PUT", "/sites/\(Self.site)/networks/\(Self.lan)"):
            guard let body = r.json as? [String: Any] else { return .json(["statusCode": 400], status: 400) }
            state.with { $0.putBodies.append(r.body) }
            // Read-only fields and missing required ones are refused, as the API's schema requires.
            for readOnly in ["id", "default", "metadata"] where body[readOnly] != nil {
                return .json(["statusCode": 400, "message": "unknown field \(readOnly)"], status: 400)
            }
            for required in ["management", "name", "enabled", "vlanId"] where body[required] == nil {
                return .json(["statusCode": 400, "message": "\(required) is required"], status: 400)
            }
            let dhcp = ((body["ipv4Configuration"] as? [String: Any])?["dhcpConfiguration"] as? [String: Any]) ?? [:]
            for required in ["mode", "ipAddressRange", "leaseTimeSeconds", "pingConflictDetectionEnabled"] where dhcp[required] == nil {
                return .json(["statusCode": 400, "message": "dhcpConfiguration.\(required) is required"], status: 400)
            }
            let dns = dhcp["dnsServerIpAddressesOverride"] as? [String]
            if let dns, dns.isEmpty || dns.count > 4 { return .json(["statusCode": 400, "message": "1 to 4 DNS servers"], status: 400) }
            state.with { $0.dnsOverride = dns }
            return .json(network(state.value))
        default:
            return .notFound
        }
    }
    public let state = FakeState(State())

    public func handle(_ r: FakeRequest) -> FakeResponse {
        if r.path.hasPrefix("/proxy/network/integration/v1/") { return integration(r) }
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
        public var dnsServers = ""
        public var dnsSets: [String] = []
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
        case ("GET", "/rest/ip/dns"):
            return .json(["servers": state.value.dnsServers, "dynamic-servers": "198.51.100.53", "allow-remote-requests": "true", "cache-size": "2048KiB"])
        case ("POST", "/rest/ip/dns/set"):
            guard let servers = (r.json as? [String: Any])?["servers"] as? String else { return .json(["error": 400, "message": "Bad Request"], status: 400) }
            state.with { $0.dnsServers = servers; $0.dnsSets.append(servers) }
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
        case "X_GetDNSServers": values = ["NewDNSServers": "198.51.100.53, 198.51.100.54"]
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

// MARK: - AdGuard Home (the Sentinel), API v1.0

public final class FakeAdGuardHome: Sendable {
    public struct State: Sendable {
        public var protection = true
        public var statsWindowHours = 24
        public var requests: [String] = []
    }
    public let state = FakeState(State())
    public static let user = "bandalf", password = "sentinel-pw"
    public init() {}

    public func handle(_ r: FakeRequest) -> FakeResponse {
        state.with { $0.requests.append("\(r.method) \(r.path)\(r.query.isEmpty ? "" : "?" + r.query)") }
        guard r.header("authorization") == "Basic " + Data("\(Self.user):\(Self.password)".utf8).base64EncodedString() else {
            return .text("Unauthorized", status: 401)
        }
        guard r.method == "GET" else { return .text("method not allowed", status: 405) }
        switch r.path {
        case "/control/status":
            return .json(["dns_addresses": ["192.0.2.53"], "dns_port": 53, "http_port": 80, "protection_enabled": state.value.protection,
                          "protection_disabled_duration": 0, "dhcp_available": false, "running": true, "version": "v1.0.0", "language": "en",
                          "start_time": 1_796_000_000_000])
        case "/control/stats":
            // `recent` must be whole hours within the statistics interval, as the real API checks.
            if let recent = r.query.split(separator: "&").first(where: { $0.hasPrefix("recent=") }).flatMap({ Int($0.dropFirst(7)) }),
               recent % 3_600_000 != 0 || recent > state.value.statsWindowHours * 3_600_000 {
                return .text("invalid recent", status: 400)
            }
            return .json(["time_units": "hours", "num_dns_queries": 48_210, "num_blocked_filtering": 6_034, "num_replaced_safebrowsing": 7,
                          "num_replaced_safesearch": 0, "num_replaced_parental": 0, "avg_processing_time": 0.012,
                          "top_queried_domains": [["api.example.com": 4_000]], "top_clients": [["192.0.2.20": 20_000]],
                          "top_blocked_domains": [["ads.example.net": 2_100], ["telemetry.example.org": 900]],
                          "dns_queries": [], "blocked_filtering": [], "replaced_safebrowsing": [], "replaced_parental": []])
        case "/control/querylog":
            let safe = r.query.contains("reason=FilteredSafeBrowsing")
            let items: [[String: Any]] = [
                ["client": "192.0.2.20", "question": ["name": "login-verify.example.", "type": "A", "class": "IN"], "reason": "FilteredSafeBrowsing",
                 "time": "2026-12-02T09:15:00.123456+05:30", "status": "NOERROR", "elapsedMs": "1.2", "cached": false, "upstream": ""],
                ["client": "192.0.2.20", "question": ["name": "dropper.example.", "type": "A", "class": "IN"], "reason": "FilteredSafeBrowsing",
                 "time": "2026-12-02T10:01:00+05:30", "status": "NOERROR", "elapsedMs": "0.9", "cached": false, "upstream": ""],
                ["client": "192.0.2.21", "question": ["name": "phish.example.", "type": "AAAA", "class": "IN"], "reason": "FilteredSafeBrowsing",
                 "time": "2026-12-02T08:00:00+05:30", "status": "NOERROR", "elapsedMs": "0.5", "cached": false, "upstream": ""],
                ["client": "192.0.2.22", "question": ["name": "ads.example.net.", "type": "A", "class": "IN"], "reason": "FilteredBlackList",
                 "time": "2026-12-02T08:00:00+05:30", "status": "NOERROR", "elapsedMs": "0.5", "cached": false, "upstream": ""],
            ]
            return .json(["oldest": "2026-12-01T10:00:00+05:30", "data": safe ? items.filter { $0["reason"] as? String == "FilteredSafeBrowsing" } : items])
        default:
            return .notFound
        }
    }
}

// MARK: - NETGEAR (SOAP API on /soap/server_sa/)

public final class FakeNetgear: Sendable {
    public struct State: Sendable {
        /// Older firmware: no SOAPLogin (501) and no GetAttachDevice2; Authenticate, and the "@"-separated list.
        public var legacy = false
        public var trafficMeterOn = true
        public var accessControlOn = true
        public var sessions: Set<String> = []
        public var legacySignedIn = false
        public var logins = 0
        public var configOpen = false
        public var blocked: [String] = []
        public var calls: [String] = []
        public var rebooted = 0
    }
    public let state = FakeState(State())
    public init() {}

    public static func ok(_ method: String, _ inner: String = "", code: String = "000") -> FakeResponse {
        .text("""
        <?xml version="1.0" encoding="UTF-8" standalone="no"?>
        <soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" soap-env:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
        <soap-env:Body>
        <m:\(method)Response xmlns:m="urn:NETGEAR-ROUTER:service:x:1">
        \(inner)
        </m:\(method)Response>
        <ResponseCode>\(code)</ResponseCode>
        </soap-env:Body>
        </soap-env:Envelope>
        """, type: "text/xml")
    }

    static func field(_ name: String, in body: String) -> String? {
        guard let a = body.range(of: "<\(name)>"), let b = body.range(of: "</\(name)>", range: a.upperBound..<body.endIndex) else { return nil }
        return String(body[a.upperBound..<b.lowerBound])
            .replacingOccurrences(of: "&lt;", with: "<").replacingOccurrences(of: "&gt;", with: ">").replacingOccurrences(of: "&amp;", with: "&")
    }

    public func handle(_ r: FakeRequest) -> FakeResponse {
        guard r.method == "POST", r.path == "/soap/server_sa/", let action = r.header("soapaction"),
              let method = action.split(separator: "#").last.map(String.init) else { return .notFound }
        let body = r.bodyText
        guard body.contains("<SessionID>A7D88AE69687E58D9A00</SessionID>") else { return Self.ok(method, code: "401") }
        state.with { $0.calls.append(method) }
        let s = state.value

        switch method {
        case "SOAPLogin":
            guard !s.legacy else { return Self.ok(method, code: "501") }
            state.with { $0.logins += 1 }
            guard Self.field("Username", in: body) == Fake.user, Self.field("Password", in: body) == Fake.password else { return Self.ok(method, code: "401") }
            let t = Fake.token()
            state.with { _ = $0.sessions.insert(t) }
            return .text(Self.text(Self.ok(method)), type: "text/xml", headers: ["Set-Cookie": "sess_id=\(t); path=/; HttpOnly"])
        case "Authenticate":
            state.with { $0.logins += 1 }
            guard Self.field("NewUsername", in: body) == Fake.user, Self.field("NewPassword", in: body) == Fake.password else { return Self.ok(method, code: "401") }
            state.with { $0.legacySignedIn = true }
            return Self.ok(method)
        default:
            break
        }
        let authed = s.legacy ? s.legacySignedIn : (r.cookie("sess_id").map { s.sessions.contains($0) } ?? false)
        guard authed else { return Self.ok(method, code: "401") }

        switch method {
        case "GetAttachDevice2":
            guard !s.legacy else { return Self.ok(method, code: "501") }
            return Self.ok(method, """
            <NewAttachDevice>
            <Device><IP>192.0.2.70</IP><Name>Living-Room-TV</Name><MAC>00:00:5E:00:53:01</MAC><ConnectionType>5GHz</ConnectionType><Linkspeed>866</Linkspeed><AllowOrBlock>Allow</AllowOrBlock></Device>
            <Device><IP>192.0.2.71</IP><Name>&lt;unknown&gt;</Name><MAC>00:00:5E:00:53:02</MAC><ConnectionType>wired</ConnectionType><AllowOrBlock>Allow</AllowOrBlock></Device>
            </NewAttachDevice>
            """)
        case "GetAttachDevice":
            return Self.ok(method, "<NewAttachDevice>2@1;192.0.2.70;Living-Room-TV;00:00:5E:00:53:01;wireless;144;80;Allow@2;192.0.2.71;&lt;unknown&gt;;00:00:5E:00:53:02;wired;1000;100;Allow</NewAttachDevice>")
        case "GetTrafficMeterStatistics":
            let today = s.trafficMeterOn ? "1,024.50" : "--", month = s.trafficMeterOn ? "25,350.10" : "--"
            return Self.ok(method, "<NewTodayDownload>\(today)</NewTodayDownload><NewTodayUpload>\(today)</NewTodayUpload><NewMonthDownload>\(month)/817.74</NewMonthDownload><NewMonthUpload>1,200.00/38.71</NewMonthUpload>")
        case "GetInfo":
            return Self.ok(method, "<ModelName>RAX50</ModelName><DeviceName>Nighthawk</DeviceName><Firmwareversion>V1.0.13.120</Firmwareversion>")
        case "ConfigurationStarted":
            guard Self.field("NewSessionID", in: body) == "A7D88AE69687E58D9A00" else { return Self.ok(method, code: "402") }
            state.with { $0.configOpen = true }
            return Self.ok(method)
        case "ConfigurationFinished":
            state.with { $0.configOpen = false }
            return Self.ok(method)
        case "SetBlockDeviceByMAC":
            guard s.configOpen else { return Self.ok(method, code: "402") }
            guard s.accessControlOn else { return Self.ok(method, code: "501") }
            let mac = Self.field("NewMACAddress", in: body) ?? "?", what = Self.field("NewAllowOrBlock", in: body) ?? "?"
            state.with { $0.blocked.append("\(what) \(mac)") }
            return Self.ok(method)
        case "Reboot":
            guard s.configOpen else { return Self.ok(method, code: "402") }
            state.with { $0.rebooted += 1 }
            return Self.ok(method)
        default:
            return Self.ok(method, code: "501")
        }
    }

    public func expireSessions() { state.with { $0.sessions.removeAll(); $0.legacySignedIn = false } }

    private static func text(_ r: FakeResponse) -> String { String(decoding: r.body, as: UTF8.self) }
}
