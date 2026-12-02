// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation
import Testing
@testable import RouterKit

/// Each adapter's parsing against response shapes from the routers' documented APIs. Example MACs only.
@Suite struct AdapterParsingTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let a = DeviceID(mac: "00:00:5e:00:53:01")!, b = DeviceID(mac: "00:00:5e:00:53:02")!

    @Test func openWrtHostHintsAndNlbw() throws {
        let hints: [String: Any] = [
            "00:00:5E:00:53:01": ["ipaddrs": ["192.0.2.10"], "ip6addrs": ["2001:db8::10"], "name": "laptop"],
            "00:00:5E:00:53:02": ["ipaddrs": ["192.0.2.11"]],
        ]
        let clients = OpenWrtAdapter.parseHostHints(hints)
        #expect(clients.map(\.id) == [a, b])
        #expect(clients[0].hostname == "laptop" && clients[0].ipv6 == ["2001:db8::10"])
        let nlbw = #"{"columns":["mac","conns","rx_bytes","rx_pkts","tx_bytes","tx_pkts"],"data":[["00:00:5e:00:53:01",12,5000000,100,200000,50]]}"#
        #expect(OpenWrtAdapter.parseNlbw(nlbw)[a] == ByteCounters(download: 5_000_000, upload: 200_000))
        #expect(throws: RouterError.self) { try OpenWrtAdapter.unwrap(["result": [6]]) }
        #expect((try OpenWrtAdapter.unwrap(["result": [0, ["x": 1]]]) as? [String: Int]) == ["x": 1])
    }

    @Test func uniFiClientsFlipAPPerspective() {
        let json: [String: Any] = ["data": [
            ["mac": "00:00:5e:00:53:01", "hostname": "tv", "ip": "192.0.2.20", "is_wired": false, "radio": "na",
             "tx_bytes": 9_000, "rx_bytes": 1_000, "uptime": 300],
            ["mac": "00:00:5e:00:53:02", "name": "Desk", "is_wired": true, "wired-tx_bytes": 700, "wired-rx_bytes": 70],
        ]]
        let c = UniFiAdapter.parseClients(json, at: now)
        #expect(c[0].reading?.counters == ByteCounters(download: 9_000, upload: 1_000))
        #expect(c[0].medium == .wifi(band: "5 GHz") && c[0].reading?.sessionSeconds == 300)
        #expect(c[1].hostname == "Desk" && c[1].medium == .wired && c[1].reading?.counters.download == 700)
    }

    @Test func mikroTikLeasesPlusKidControl() {
        let leases: [[String: Any]] = [["mac-address": "00:00:5E:00:53:01", "address": "192.0.2.30", "host-name": "phone"]]
        let kid: [[String: Any]] = [["mac-address": "00:00:5E:00:53:01", "bytes-down": "123456", "bytes-up": "789"]]
        let c = MikroTikAdapter.merge(leases: leases, kid: kid, at: now)
        #expect(c.count == 1 && c[0].hostname == "phone" && c[0].reading?.counters == ByteCounters(download: 123_456, upload: 789))
    }

    @Test func fritzHostListAndSoap() {
        let xml = """
        <List><Item><Index>1</Index><IPAddress>192.0.2.40</IPAddress><MACAddress>00:00:5E:00:53:01</MACAddress><Active>1</Active><HostName>Printer</HostName><InterfaceType>Ethernet</InterfaceType></Item>
        <Item><IPAddress>192.0.2.41</IPAddress><MACAddress>00:00:5E:00:53:02</MACAddress><Active>0</Active><HostName>Old</HostName></Item></List>
        """
        let c = FritzBoxAdapter.parseHostList(xml)
        #expect(c.count == 1 && c[0].hostname == "Printer" && c[0].medium == .wired)
        let soap = "<s:Envelope><s:Body><u:GetAddonInfosResponse><NewX_AVM_DE_TotalBytesSent64>1234</NewX_AVM_DE_TotalBytesSent64><NewX_AVM_DE_TotalBytesReceived64>98765</NewX_AVM_DE_TotalBytesReceived64></u:GetAddonInfosResponse></s:Body></s:Envelope>"
        #expect(FritzBoxAdapter.values(soap)["NewX_AVM_DE_TotalBytesReceived64"] == "98765")
    }

    @Test func asusClientListAndHexWAN() {
        let json: [String: Any] = [
            "get_clientlist": ["00:00:5E:00:53:01": ["name": "PS5", "ip": "192.0.2.50", "isWL": "2", "isOnline": "1"],
                               "maclist": ["00:00:5E:00:53:01"]],
            "netdev": ["INTERNET_rx": "0x3b9aca00", "INTERNET_tx": "0x5f5e100"],
        ]
        let c = AsusAdapter.parseClients(json)
        #expect(c.count == 1 && c[0].hostname == "PS5" && c[0].medium == .wifi(band: "5 GHz"))
        #expect(AsusAdapter.parseWAN(json) == ByteCounters(download: 1_000_000_000, upload: 100_000_000))
    }

    @Test func upnpWrapExtension() {
        var w = UPnPRouterAdapter.Wrap()
        _ = w.extend(rx: 4_000_000_000, tx: 10)
        let after = w.extend(rx: 5_000, tx: 20)   // wrapped once
        #expect(after.download == (1 << 32) + 5_000)
        // A reboot (uptime went backwards) restarts the count instead of adding a phantom 4 GB.
        var r = UPnPRouterAdapter.Wrap()
        _ = r.extend(rx: 3_900_000_000, tx: 0, uptime: 90_000)
        #expect(r.extend(rx: 1_000, tx: 0, uptime: 30).download == 1_000)
        let xml = """
        <root xmlns="urn:schemas-upnp-org:device-1-0"><device><serviceList>
        <service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType><controlURL>/ctl/CmnIfCfg</controlURL></service>
        <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service>
        </serviceList></device></root>
        """
        let c = UPnPRouterAdapter.controls(Data(xml.utf8), base: URL(string: "http://192.0.2.1:5000/rootDesc.xml")!)
        #expect(c?.url.absoluteString == "http://192.0.2.1:5000/ctl/CmnIfCfg")
        #expect(c?.ipService?.url.absoluteString == "http://192.0.2.1:5000/ctl/IPConn")
    }

    @Test func recipeExtractionAndTemplates() throws {
        let spec = RouterRecipe.Clients(request: .init(path: "/api/devices"), list: "data.devices", mac: "mac", ip: "addr",
                                        name: "label", wired: nil, download: "stats.tx", upload: "stats.rx", uptime: nil, routerPerspective: true)
        let json: [String: Any] = ["data": ["devices": [["mac": "00-00-5E-00-53-01", "addr": "192.0.2.60", "label": "Tablet", "stats": ["tx": 900, "rx": 100]]]]]
        let c = RecipeAdapter.extract(spec, from: json, at: now)
        #expect(c.first?.id == a && c.first?.reading?.counters == ByteCounters(download: 100, upload: 900))
        // Bad mappings can't smuggle secrets out as names or IPs.
        let sneaky = RouterRecipe.Clients(request: .init(path: "/x"), list: "", mac: "mac", ip: "psk", name: "psk")
        let leak = RecipeAdapter.extract(sneaky, from: [["mac": "00:00:5e:00:53:09", "psk": String(repeating: "k", count: 100)]], at: now)
        #expect(leak.first?.ipv4 == nil && (leak.first?.hostname?.count ?? 0) <= 64)
        let keyed = RouterRecipe.Clients(request: .init(path: "/x"), list: "", mac: "$key", ip: "ip", name: nil, wired: nil, download: nil, upload: nil, uptime: nil, routerPerspective: nil)
        #expect(RecipeAdapter.extract(keyed, from: ["00:00:5e:00:53:02": ["ip": "192.0.2.61"]], at: now).first?.ipv4 == "192.0.2.61")
        let ctx = RecipeContext(host: "192.0.2.1", username: "admin", password: "pw")
        #expect(ctx.fill("{{basic}}") == "YWRtaW46cHc=")
        #expect(ctx.fill("{{md5:password}}") == "8fe4c11451281c094a6578e6ddbf5eed")   // md5("pw")
        #expect(JSONPath.get(["a": [["b": 7]]], "a.0.b") as? Int == 7)
    }

    @Test func recipesMayOnlyReadTheRouter() {
        var r = RouterRecipe(name: "X", base: "http://{{host}}", clients: .init(request: .init(path: "/api/devices"), list: "", mac: "mac"))
        #expect(r.problems.isEmpty)
        r.base = "https://evil.example.com"
        #expect(!r.problems.isEmpty)
        r.base = "http://{{host}}"
        r.clients?.request.path = "/cgi-bin/reboot"
        #expect(r.problems.contains { $0.contains("may only read") })
        r.clients?.request.path = "/information"           // "format" inside a word isn't a verb
        #expect(r.problems.isEmpty)
        r.clients?.request = .init(method: "POST", path: "/ubus", contentType: "json", body: #"{"method":"call","params":["x","system","reboot",{}]}"#)
        #expect(!r.problems.isEmpty)                         // bodies are checked too
        r.clients?.request = .init(method: "POST", path: "/WCGI", contentType: "json", body: #"{"method":"setWifiConfig"}"#)
        #expect(!r.problems.isEmpty)
        r.clients?.request = .init(method: "POST", path: "/WCGI", contentType: "json", body: #"{"method":"getLanClients"}"#)
        #expect(r.problems.isEmpty, "\(r.problems)")
        for evil in ["http://{{host}}@evil.example", "http://{{host}}.evil.example", "https://{{host}}/x?y", "ftp://{{host}}"] {
            r.base = evil
            #expect(!r.problems.isEmpty, "\(evil)")
        }
        r.base = "https://{{host}}:8443"
        #expect(r.problems.isEmpty)
        // Values are escaped for where they land.
        let ctx = RecipeContext(host: "192.0.2.1", username: "a b", password: "p\"&+=")
        #expect(ctx.fill(#"{"p":"{{password}}"}"#, as: .json) == #"{"p":"p\"&+="}"#)
        #expect(ctx.fill("u={{username}}&p={{password}}", as: .form) == "u=a%20b&p=p%22%26%2B%3D")
        #expect(ctx.secretForms.contains("p\"&+=") && ctx.secretForms.contains(Data("a b:p\"&+=".utf8).base64EncodedString()))
    }

    @Test func detection() {
        var f = RouterDetect.Fingerprint(host: "192.0.2.1")
        f.title = "FRITZ!Box"
        #expect(RouterDetect.classify(f) == .builtIn(.fritzbox))
        f = .init(host: "192.0.2.1"); f.body = "<html><script src=\"/luci-static/resources/cbi.js\">"
        #expect(RouterDetect.classify(f) == .builtIn(.openWrt))
        f = .init(host: "192.0.2.1"); f.paths = ["/WCGI"]
        #expect(RouterDetect.classify(f) == .builtIn(.jioAirFiber))
        f = .init(host: "192.0.2.1"); f.title = "Archer AX55"; f.upnpModel = "Archer AX55"
        #expect(RouterDetect.classify(f) == .upnpOnly)
        let learned = RouterRecipe(name: "TP-Link Archer AX55", base: "http://{{host}}",
                                   match: .init(titleContains: ["archer"], bodyContains: nil, serverContains: nil, upnpModelContains: nil),
                                   clients: .init(request: .init(path: "/api/devices"), list: "", mac: "mac"))
        #expect(RouterDetect.classify(f, recipes: [learned]) == .recipe("TP-Link Archer AX55"))
        #expect(RouterDetect.classify(.init(host: "192.0.2.1")) == .unknown)
        // Jio's real preLogin answer (plural "results"), a spec answer, and a non-answer.
        #expect(RouterDetect.isJSONRPCEnvelope(Data(#"{"message":"Pre login details received.","jsonrpc":"2.0","code":"OK_PRELOGIN","status":"OK","results":{"isRetail":false}}"#.utf8)))
        #expect(RouterDetect.isJSONRPCEnvelope(Data(#"{"jsonrpc":"2.0","id":1,"result":[0]}"#.utf8)))
        #expect(!RouterDetect.isJSONRPCEnvelope(Data("<html>Not found</html>".utf8)))
        var lucida = RouterDetect.Fingerprint(host: "192.0.2.1"); lucida.body = "font-family: lucida grande"
        #expect(RouterDetect.classify(lucida) == .unknown)
    }

    @Test func requestPolicyBlocksWritesHoweverSpelled() {
        func blocked(_ m: String, _ p: String, _ b: String? = nil, login: Bool = false) -> Bool {
            RequestPolicy.check(method: m, path: p, body: b, headers: [:], isLogin: login) != nil
        }
        // Reads pass.
        #expect(!blocked("GET", "/information"))
        #expect(!blocked("GET", "/api/getDnsSettings"))
        #expect(!blocked("POST", "/WCGI", #"{"jsonrpc":"2.0","method":"getLanClients","params":{}}"#))
        #expect(!blocked("POST", "/ubus", #"{"method":"call","params":["s","luci-rpc","getHostHints",{}]}"#))
        #expect(!blocked("POST", "/WCGI", #"{"method":"login","params":{"username":"{{username}}","password":"{{password}}"}}"#))
        #expect(!blocked("POST", "/login.cgi", "login_authorization={{basic}}"))
        #expect(!blocked("POST", "/cgi-bin/luci", "luci_username={{username}}&luci_password={{password}}", login: true))
        // The reviewer's bypasses, and friends.
        #expect(blocked("GET", "/goform/SetWifi"))
        #expect(blocked("GET", "/SetDNS"))
        #expect(blocked("GET", "/cgi-bin/formReboot"))
        #expect(blocked("GET", "/SysRebootRpm.htm"))
        #expect(blocked("GET", "/cgi-bin/sysupgrade"))
        #expect(blocked("GET", "/re%62oot.cgi"))
        #expect(blocked("POST", "/WCGI", #"{"method":"\u0072eboot"}"#))
        #expect(blocked("POST", "/WCGI", #"{"method":"setWifiConfig"}"#))
        #expect(blocked("POST", "/ubus", #"{"method":"call","params":["s","system","reboot",{}]}"#))
        #expect(blocked("POST", "/ubus", #"{"method":"call","params":["s","file","exec",{"command":"/bin/sh"}]}"#))
        #expect(blocked("POST", "/apply.cgi", "action_mode=reboot"))
        #expect(blocked("POST", "/api/whatever", #"{"x":1}"#))          // POST that's neither a read nor a sign-in
        #expect(blocked("DELETE", "/api/devices/1"))
        #expect(RequestPolicy.check(method: "GET", path: "/status", body: nil, headers: ["X-Action": "factoryReset"]) != nil)
    }
}
