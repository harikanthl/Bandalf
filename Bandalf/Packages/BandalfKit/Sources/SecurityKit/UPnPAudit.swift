// SPDX-License-Identifier: GPL-3.0-or-later
//
// UPnP Internet Gateway Device audit. UPnP lets any device on the LAN ask the router to open a port to the internet,
// silently: cameras, consoles and malware all use it. We discover the router (SSDP), read its port-mapping table
// (GetGenericPortMappingEntry, read-only) and its external address, and explain what's exposed.
// Protocol: UPnP Device Architecture + IGD WANIPConnection:1/2. Design reference: miniupnp (BSD-3).

import BandalfCore
import Foundation

public struct PortMapping: Sendable, Hashable {
    public let externalPort: Int
    public let proto: String
    public let internalClient: String
    public let internalPort: Int
    public let description: String
    public let enabled: Bool
    public let leaseSeconds: Int
}

public struct UPnPGateway: Sendable, Hashable {
    public let location: URL
    public let controlURL: URL
    public let serviceType: String
    public let friendlyName: String?
}

public enum UPnPAudit {
    // MARK: Pure parsing (tested)

    /// The LOCATION header of an SSDP response.
    public static func location(fromSSDP response: String) -> URL? {
        SSDP.header("LOCATION", in: response).flatMap(URL.init(string:))
    }

    /// Find the WAN connection service's control URL in a device-description XML.
    public static func gateway(fromDescription xml: Data, location: URL) -> UPnPGateway? {
        let p = DescriptionParser()
        let parser = XMLParser(data: xml)
        parser.delegate = p
        guard parser.parse() else { return nil }
        let base = p.urlBase.flatMap(URL.init(string:)) ?? location
        guard let svc = p.services.first(where: { $0.type.contains("WANIPConnection") })
                ?? p.services.first(where: { $0.type.contains("WANPPPConnection") }),
              let control = URL(string: svc.control, relativeTo: base)?.absoluteURL,
              // Control requests stay on the device that answered: a description can't redirect them elsewhere.
              control.scheme == "http", control.host()?.lowercased() == location.host()?.lowercased() else { return nil }
        return UPnPGateway(location: location, controlURL: control, serviceType: svc.type, friendlyName: p.friendlyName)
    }

    /// Values of the named elements in a SOAP response (namespace-agnostic).
    public static func soapValues(_ xml: Data) -> [String: String] {
        let p = FlatParser()
        let parser = XMLParser(data: xml)
        parser.delegate = p
        parser.parse()
        return p.values
    }

    static func mapping(from v: [String: String]) -> PortMapping? {
        guard let ext = v["NewExternalPort"].flatMap(Int.init) else { return nil }
        return PortMapping(externalPort: ext, proto: v["NewProtocol"] ?? "?", internalClient: v["NewInternalClient"] ?? "?",
                           internalPort: v["NewInternalPort"].flatMap(Int.init) ?? ext,
                           description: v["NewPortMappingDescription"] ?? "", enabled: v["NewEnabled"] != "0",
                           leaseSeconds: v["NewLeaseDuration"].flatMap(Int.init) ?? 0)
    }

    /// 100.64.0.0/10 (carrier-grade NAT) or RFC 1918: the "external" address isn't reachable from the internet.
    public static func isBehindCarrierNAT(_ externalIP: String?) -> Bool {
        guard let o = externalIP?.split(separator: ".").compactMap({ Int($0) }), o.count == 4 else { return false }
        return (o[0] == 100 && (64...127).contains(o[1])) || o[0] == 10 || (o[0] == 192 && o[1] == 168)
            || (o[0] == 172 && (16...31).contains(o[1]))
    }

    public static func findings(gateway: UPnPGateway?, mappings: [PortMapping], externalIP: String?,
                                labels: [String: String] = [:], at time: Date = .now) -> [Finding] {
        guard let gateway else { return [] }
        let cgnat = isBehindCarrierNAT(externalIP)
        var out = [Finding(
            source: .upnp, rule: "upnp.enabled", severity: .low,
            title: "Your router lets devices open internet ports by themselves (UPnP)",
            detail: "Any device or app on your Wi-Fi, including malware, can ask \(gateway.friendlyName ?? "the router") to expose it to the internet without asking you.",
            fix: "If nothing at home needs it (some game consoles do), turn UPnP off in the router's settings.",
            target: gateway.location.host() ?? "router", foundAt: time)]
        for m in mappings where m.enabled {
            let who = labels[m.internalClient].map { "\($0) (\(m.internalClient))" } ?? m.internalClient
            out.append(Finding(
                source: .upnp, rule: "upnp.map.\(m.proto).\(m.externalPort)", severity: cgnat ? .low : .medium,
                title: "\(who) opened port \(m.externalPort)/\(m.proto) to the internet",
                detail: cgnat
                    ? "A device asked the router to forward this port. Your ISP puts you behind carrier-grade NAT (\(externalIP ?? "")), so it probably isn't reachable from the internet today, but it would be if that changes."
                    : "Anyone on the internet can reach port \(m.internalPort) on \(who) through your router (\(externalIP ?? "your public address")).",
                fix: "If you don't know why \(who) needs this, remove the mapping (Bandalf can do it with your approval) or turn off UPnP.",
                target: "\(m.internalClient):\(m.internalPort)",
                evidence: ["External \(m.externalPort)/\(m.proto) → \(m.internalClient):\(m.internalPort)",
                           m.description.isEmpty ? "No description" : "Description: \(m.description)",
                           m.leaseSeconds == 0 ? "Permanent (no expiry)" : "Expires in \(m.leaseSeconds)s"],
                foundAt: time))
        }
        return out
    }

    /// Devices that have public (global unicast) IPv6 addresses: reachable from the internet unless the router's
    /// IPv6 firewall blocks inbound traffic. Bandalf can't yet test that from outside, so this is a heads-up.
    public static func ipv6Findings(devices: [(name: String, ipv6: [String])], at time: Date = .now) -> [Finding] {
        let exposed = devices.compactMap { d -> String? in
            let globals = d.ipv6.filter { a in
                let l = a.lowercased()
                return (l.hasPrefix("2") || l.hasPrefix("3")) && l.contains(":")
            }
            return globals.isEmpty ? nil : "\(d.name): \(globals.first!)"
        }
        guard !exposed.isEmpty else { return [] }
        return [Finding(
            source: .router, rule: "ipv6.global", severity: .medium,
            title: "\(exposed.count) device\(exposed.count == 1 ? " has" : "s have") a public IPv6 address",
            detail: "With IPv6 every device gets its own internet address. They're only private if your router's IPv6 firewall blocks incoming connections. Many ISP routers allow them by default.",
            fix: "In your router's security settings, make sure the IPv6 firewall blocks unsolicited inbound traffic. On Jio, check Security → Firewall and avoid an \"Allow Always\" policy.",
            target: "Home network", evidence: exposed, foundAt: time)]
    }

    // MARK: Network (macOS hub)

    #if os(macOS)
    /// SSDP M-SEARCH for an Internet Gateway Device (the shared BandalfCore.SSDP search). nil if none answers.
    /// - gateway: the router's address; only its own answer counts (any LAN device can answer SSDP).
    public static func discover(gateway: String?, timeout: TimeInterval = 3) async -> URL? {
        for st in ["urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
                   "urn:schemas-upnp-org:service:WANIPConnection:1"] {
            let answers = await SSDP.search(st, listen: timeout)
            if let a = answers.first(where: { gateway == nil || $0.from == gateway }) { return a.location }
        }
        return nil
    }

    /// Requests to the gateway follow no redirects (a redirect could point them anywhere).
    private final class NoRedirect: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? { nil }
    }
    private static let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 5
        return URLSession(configuration: c, delegate: NoRedirect(), delegateQueue: nil)
    }()

    static func soap(_ gw: UPnPGateway, action: String, args: [String: String] = [:]) async throws -> [String: String] {
        let body = args.map { "<\($0.key)>\($0.value)</\($0.key)>" }.joined()
        let envelope = """
        <?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" \
        s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:\(action) xmlns:u="\(gw.serviceType)">\(body)</u:\(action)></s:Body></s:Envelope>
        """
        var req = URLRequest(url: gw.controlURL, timeoutInterval: 5)
        req.httpMethod = "POST"
        req.setValue("text/xml; charset=\"utf-8\"", forHTTPHeaderField: "Content-Type")
        req.setValue("\"\(gw.serviceType)#\(action)\"", forHTTPHeaderField: "SOAPAction")
        req.httpBody = Data(envelope.utf8)
        let (data, resp) = try await session.data(for: req)
        guard (resp as? HTTPURLResponse)?.statusCode == 200 else { throw ToolError.badOutput(tool: "UPnP", why: "\(action) refused") }
        return soapValues(data)
    }

    /// Full read-only audit: discovery → description → external IP → every port mapping (capped at 128).
    public static func run(gateway router: String?, labels: [String: String] = [:]) async -> [Finding] {
        guard let loc = await discover(gateway: router),
              let (desc, _) = try? await session.data(from: loc),
              let gw = gateway(fromDescription: desc, location: loc) else { return [] }
        let external = try? await soap(gw, action: "GetExternalIPAddress")["NewExternalIPAddress"]
        var maps: [PortMapping] = []
        for i in 0..<128 {
            guard let v = try? await soap(gw, action: "GetGenericPortMappingEntry", args: ["NewPortMappingIndex": "\(i)"]),
                  let m = mapping(from: v) else { break }
            maps.append(m)
        }
        return findings(gateway: gw, mappings: maps, externalIP: external ?? nil, labels: labels)
    }
    #endif
}

// MARK: - XML helpers

private final class DescriptionParser: NSObject, XMLParserDelegate {
    var services: [(type: String, control: String)] = []
    var urlBase: String?
    var friendlyName: String?
    private var stack: [String] = []
    private var text = ""
    private var type = "", control = ""

    func parser(_ p: XMLParser, didStartElement e: String, namespaceURI: String?, qualifiedName: String?, attributes: [String: String] = [:]) {
        stack.append(local(e)); text = ""
        if local(e) == "service" { type = ""; control = "" }
    }
    func parser(_ p: XMLParser, foundCharacters s: String) { text += s }
    func parser(_ p: XMLParser, didEndElement e: String, namespaceURI: String?, qualifiedName: String?) {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        switch local(e) {
        case "serviceType": type = t
        case "controlURL": control = t
        case "service": if !type.isEmpty, !control.isEmpty { services.append((type, control)) }
        case "URLBase": urlBase = t
        case "friendlyName": if friendlyName == nil { friendlyName = t }
        default: break
        }
        stack.removeLast(); text = ""
    }
    private func local(_ n: String) -> String { n.split(separator: ":").last.map(String.init) ?? n }
}

private final class FlatParser: NSObject, XMLParserDelegate {
    var values: [String: String] = [:]
    private var text = ""
    func parser(_ p: XMLParser, didStartElement e: String, namespaceURI: String?, qualifiedName: String?, attributes: [String: String] = [:]) { text = "" }
    func parser(_ p: XMLParser, foundCharacters s: String) { text += s }
    func parser(_ p: XMLParser, didEndElement e: String, namespaceURI: String?, qualifiedName: String?) {
        let name = e.split(separator: ":").last.map(String.init) ?? e
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if !t.isEmpty { values[name] = t }
        text = ""
    }
}
