// SPDX-License-Identifier: GPL-3.0-or-later
import CoreWLAN
import Foundation

/// Checks that the network itself is honest: the Wi-Fi's encryption, whether DNS answers are being tampered with,
/// and whether anything is impersonating the router on the LAN (ARP spoofing). Read-only.
public enum NetworkIntegrity {

    // MARK: Wi-Fi

    public struct WiFiState: Sendable, Equatable {
        public var ssid: String?
        public var security: String
        public var rank: Int  // 0 open/WEP, 1 WPA/TKIP, 2 WPA2, 3 WPA3
        public var twins: Int  // other access points with our name but weaker security
    }

    /// The Wi-Fi this Mac is on, or nil if it isn't on Wi-Fi.
    public static func wifi() -> WiFiState? {
        guard let iface = CWWiFiClient.shared().interface(), iface.powerOn(), iface.serviceActive() else { return nil }
        let sec = iface.security()
        guard sec != .unknown else { return nil }
        let (name, rank) = describe(sec)
        var twins = 0
        if let ssid = iface.ssid(), let found = try? iface.scanForNetworks(withName: ssid) {
            twins = found.filter { net in
                [CWSecurity.none, .WEP, .dynamicWEP].contains { net.supportsSecurity($0) } && rank >= 2
            }.count
        }
        return WiFiState(ssid: iface.ssid(), security: name, rank: rank, twins: twins)
    }

    static func describe(_ s: CWSecurity) -> (String, Int) {
        switch s {
        case .none: ("open (no password)", 0)
        case .WEP, .dynamicWEP: ("WEP", 0)
        case .wpaPersonal, .wpaPersonalMixed, .wpaEnterprise, .wpaEnterpriseMixed: ("WPA", 1)
        case .wpa2Personal, .personal, .wpa2Enterprise, .enterprise: ("WPA2", 2)
        case .wpa3Personal, .wpa3Enterprise: ("WPA3", 3)
        case .wpa3Transition: ("WPA2/WPA3", 2)
        default: ("unknown", 2)
        }
    }

    public static func wifiFindings(_ w: WiFiState?) -> [Finding] {
        guard let w else { return [] }
        let name = w.ssid.map { "“\($0)”" } ?? "your Wi-Fi"
        var out: [Finding] = []
        switch w.rank {
        case 0:
            out.append(Finding(source: .router, rule: "wifi.weak", severity: .high,
                               title: "\(name) has weak or no encryption (\(w.security))",
                               detail: "Anyone nearby can read traffic on this network or join it. WEP can be cracked in minutes.",
                               fix: "In the router's Wi-Fi settings choose WPA2-Personal (AES) or WPA3, and set a long password.",
                               target: "Wi-Fi"))
        case 1:
            out.append(Finding(source: .router, rule: "wifi.weak", severity: .medium,
                               title: "\(name) uses old WPA encryption",
                               detail: "WPA (TKIP) has known weaknesses and slows the network down.",
                               fix: "Switch the router to WPA2-Personal (AES), or WPA3 if all your devices support it.", target: "Wi-Fi"))
        case 2:
            out.append(Finding(source: .router, rule: "wifi.wpa3", severity: .info,
                               title: "\(name) uses \(w.security); WPA3 is stronger",
                               detail: "WPA2 is fine for most homes. WPA3 resists password-guessing attacks better if your devices support it.",
                               fix: "If the router offers WPA2/WPA3 mixed mode, turn it on.", target: "Wi-Fi"))
        default: break
        }
        if w.twins > 0 {
            out.append(Finding(source: .router, rule: "wifi.eviltwin", severity: .high,
                               title: "An unprotected network is using your Wi-Fi's name",
                               detail: "\(w.twins) access point\(w.twins == 1 ? "" : "s") nearby call\(w.twins == 1 ? "s" : "") itself \(name) but without encryption. That's how \"evil twin\" attacks trick devices into joining.",
                               fix: "Make sure your devices only join the protected network; forget and rejoin it if needed. If it persists, rename your Wi-Fi.",
                               target: "Wi-Fi"))
        }
        return out
    }

    // MARK: DNS

    /// Answers from the system resolver (whatever the router hands out) for a few names.
    static func systemResolve(_ host: String) -> [String] {
        var hints = addrinfo(ai_flags: 0, ai_family: AF_INET, ai_socktype: SOCK_STREAM, ai_protocol: 0, ai_addrlen: 0,
                             ai_canonname: nil, ai_addr: nil, ai_next: nil)
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let first = result else { return [] }
        defer { freeaddrinfo(first) }
        var out: [String] = []
        var p: UnsafeMutablePointer<addrinfo>? = first
        while let ai = p {
            if let sa = ai.pointee.ai_addr, ai.pointee.ai_family == AF_INET {
                var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN))
                out.append(String(cString: buf))
            }
            p = ai.pointee.ai_next
        }
        return Array(Set(out)).sorted()
    }

    /// Private, loopback, link-local or unspecified: never a real answer for a public name.
    static func isBogon(_ ip: String) -> Bool {
        let o = ip.split(separator: ".").compactMap { Int($0) }
        guard o.count == 4 else { return false }
        return o[0] == 10 || o[0] == 127 || o[0] == 0 || (o[0] == 172 && (16...31).contains(o[1]))
            || (o[0] == 192 && o[1] == 168) || (o[0] == 169 && o[1] == 254) || (o[0] == 100 && (64...127).contains(o[1]))
    }

    public struct DNSResult: Sendable, Equatable {
        /// A name that can't exist got an address: the resolver rewrites "not found" answers (ad or captive redirection).
        public var nxdomainRewritten: [String]
        /// Well-known public names answered with private addresses: answers are being forged.
        public var forged: [String: [String]]
    }

    public static func checkDNS() async -> DNSResult {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                let random = (0..<14).map { _ in "abcdefghijklmnopqrstuvwxyz0123456789".randomElement()! }
                let fake = "bandalf-check-\(String(random)).com"
                let rewritten = systemResolve(fake)
                var forged: [String: [String]] = [:]
                for name in ["www.apple.com", "www.google.com", "one.one.one.one", "www.wikipedia.org"] {
                    let ips = systemResolve(name)
                    if !ips.isEmpty, ips.allSatisfy(isBogon) { forged[name] = ips }
                }
                cont.resume(returning: DNSResult(nxdomainRewritten: rewritten, forged: forged))
            }
        }
    }

    public static func dnsFindings(_ r: DNSResult) -> [Finding] {
        var out: [Finding] = []
        if !r.forged.isEmpty {
            out.append(Finding(source: .router, rule: "dns.forged", severity: .high,
                               title: "Your network's DNS is giving fake answers",
                               detail: "Well-known websites (\(r.forged.keys.sorted().joined(separator: ", "))) resolve to private addresses. Something between you and the internet may be redirecting your traffic.",
                               fix: "Check the router's DNS settings and reset them to automatic or a trusted resolver (1.1.1.1, 8.8.8.8, 9.9.9.9). If the router was changed without you, reset it and change its admin password.",
                               target: "DNS", evidence: r.forged.map { "\($0.key) → \($0.value.joined(separator: ", "))" }))
        }
        if !r.nxdomainRewritten.isEmpty {
            out.append(Finding(source: .router, rule: "dns.nxdomain", severity: .low,
                               title: "Your DNS rewrites \"not found\" answers",
                               detail: "A website name that doesn't exist got an address (\(r.nxdomainRewritten.joined(separator: ", "))). Some ISPs do this to show ads; it can break apps and hides typos.",
                               fix: "Use a resolver that doesn't do this (1.1.1.1, 8.8.8.8 or 9.9.9.9) in the router's DNS settings.",
                               target: "DNS", evidence: r.nxdomainRewritten))
        }
        return out
    }

    // MARK: ARP

    /// `arp -an` lines → IPv4 → MAC (incomplete entries dropped).
    public static func parseARP(_ text: String) -> [String: String] {
        var out: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            // ? (192.168.31.1) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]
            guard let open = line.firstIndex(of: "("), let close = line.firstIndex(of: ")"),
                  let atRange = line.range(of: " at ") else { continue }
            let ip = String(line[line.index(after: open)..<close])
            let rest = line[atRange.upperBound...]
            let mac = String(rest.prefix { $0 != " " })
            guard mac.contains(":"), !mac.contains("incomplete") else { continue }
            out[ip] = mac.split(separator: ":").map { $0.count == 1 ? "0\($0)" : String($0) }.joined(separator: ":").lowercased()
        }
        return out
    }

    public static func readARP() -> [String: String] {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/arp")
        p.arguments = ["-an"]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return [:] }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return parseARP(String(decoding: data, as: UTF8.self))
    }

    /// Other addresses claiming the router's hardware address: the classic sign of ARP spoofing (a device
    /// telling the network "I'm the router" to sit in the middle of your traffic).
    public static func impostors(table: [String: String], gateway: String) -> [String] {
        guard let mac = table[gateway] else { return [] }
        return table.filter { $0.key != gateway && $0.value == mac && !$0.value.hasPrefix("ff:ff") }.map(\.key).sorted()
    }

    public static func arpFindings(table: [String: String], gateway: String, knownGatewayMAC: String?) -> [Finding] {
        var out: [Finding] = []
        let fakes = impostors(table: table, gateway: gateway)
        if !fakes.isEmpty {
            out.append(Finding(source: .router, rule: "arp.spoof", severity: .critical,
                               title: "A device is pretending to be your router",
                               detail: "\(fakes.joined(separator: ", ")) share\(fakes.count == 1 ? "s" : "") your router's hardware address. That's how ARP-spoofing attacks put themselves in the middle of your traffic.",
                               fix: "Find that device in Bandalf's device list and disconnect it (or turn it off), then change your Wi-Fi password.",
                               target: gateway, evidence: fakes.map { "\($0) → \(table[$0] ?? "")" }))
        }
        if let known = knownGatewayMAC, let now = table[gateway], known != now {
            out.append(Finding(source: .router, rule: "arp.gatewaychanged", severity: .high,
                               title: "Your router's hardware address changed",
                               detail: "The router at \(gateway) used to be \(known) and is now \(now). That's expected if you replaced or reset the router; if you didn't, something may be impersonating it.",
                               fix: "If you didn't change the router, restart it and check the device list for strangers.",
                               target: gateway, evidence: ["was \(known)", "now \(now)"]))
        }
        return out
    }
}
