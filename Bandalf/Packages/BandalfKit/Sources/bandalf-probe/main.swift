// SPDX-License-Identifier: GPL-3.0-or-later
//
// bandalf-probe — check a router adapter against a real router from the terminal.
//
//   swift run bandalf-probe [--host 192.168.31.1] [--user admin] [--pin <sha256>] [--watch <seconds>]
//   swift run bandalf-probe discover     (Bonjour + SSDP + maker lookup, no router login)
//   swift run bandalf-probe learn        (the router learner with a real model, against a fake router; see Learn.swift)
//
// The password is read from the terminal without echo. It is sent only to the router and never stored or printed.

import BandalfCore
import Darwin
import Discovery
import Foundation
import RouterKit
import SecurityKit

if CommandLine.arguments.dropFirst().first == "detect" {
    let host = CommandLine.arguments.dropFirst(2).first ?? "192.168.31.1"
    let f = await RouterDetect.fingerprint(host: host)
    print("title: \(f.title ?? "-") | server: \(f.server ?? "-") | https: \(f.https) | paths: \(f.paths) | upnp: \(f.upnpManufacturer ?? "-") / \(f.upnpModel ?? "-")")
    print("→ \(RouterDetect.classify(f))")
    exit(0)
}

if CommandLine.arguments.dropFirst().first == "dhcp" {
    switch DHCPProbe.run(seconds: 5) {
    case .success(let offers): print("offers: \(offers)")
    case .failure(let e): print("error: \(e)")
    }
    exit(0)
}

if CommandLine.arguments.dropFirst().first == "integrity" {
    let dns = await NetworkIntegrity.checkDNS(resolver: "192.168.31.1")
    print("DNS: not-found rewritten → \(dns.nxdomainRewritten.isEmpty ? "no" : dns.nxdomainRewritten.joined(separator: ","))  forged → \(dns.forged.isEmpty ? "none" : "\(dns.forged)")")
    if let w = NetworkIntegrity.wifi() { print("Wi-Fi: \(w.security) (rank \(w.rank)), weaker twins: \(w.twins)") } else { print("Wi-Fi: not on Wi-Fi") }
    let table = NetworkIntegrity.readARP(interface: CommandLine.arguments.dropFirst(2).first)
    print("ARP: \(table.count) entries; impostors of 192.168.31.1: \(NetworkIntegrity.impostors(table: table, gateway: "192.168.31.1"))")
    exit(0)
}

if CommandLine.arguments.dropFirst().first == "discover" {
    await discoverCommand()
    exit(0)
}

func discoverCommand() async {
    var t = Date()
    let bonjour = await BonjourScan.run()
    print("Bonjour: \(bonjour.count) hosts in \(String(format: "%.1f", -t.timeIntervalSinceNow))s")
    for (ip, c) in bonjour.sorted(by: { $0.key < $1.key }) { print("  \(ip)  \(c.model ?? "-")  \(c.services.joined(separator: " "))") }
    t = Date()
    let upnp = await SSDPScan.run()
    print("SSDP: \(upnp.count) hosts in \(String(format: "%.1f", -t.timeIntervalSinceNow))s")
    for (ip, d) in upnp.sorted(by: { $0.key < $1.key }) { print("  \(ip)  \(d.manufacturer ?? "-") / \(d.modelName ?? "-")") }
    t = Date()
    let dir = FileManager.default.temporaryDirectory.appending(path: "bandalf-probe")
    let registry = OUIRegistry(cacheDirectory: dir)
    let apple = await registry.vendor(for: DeviceID(mac: "00:1c:b3:00:00:00")!)
    print("Maker lookup: 00:1C:B3 → \(apple ?? "nil") in \(String(format: "%.1f", -t.timeIntervalSinceNow))s")
}

struct Options {
    var host = "192.168.31.1"
    var user = "admin"
    var pin: String?
    var watch: Int?

    init(_ args: [String]) {
        var it = args.dropFirst().makeIterator()
        while let arg = it.next() {
            switch arg {
            case "--host": host = it.next() ?? host
            case "--user": user = it.next() ?? user
            case "--pin": pin = it.next()
            case "--watch": watch = it.next().flatMap(Int.init)
            default:
                print("usage: bandalf-probe [--host IP] [--user NAME] [--pin SHA256] [--watch SECONDS]")
                exit(2)
            }
        }
    }
}

func readSecret(_ prompt: String) -> String {
    var buffer = [CChar](repeating: 0, count: 256)
    guard let p = readpassphrase(prompt, &buffer, buffer.count, 0) else { return "" }
    let value = String(cString: p)
    memset_s(&buffer, buffer.count, 0, buffer.count)
    return value
}

func human(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .decimal)
}

func label(_ c: ClientSnapshot) -> String {
    let name = c.hostname ?? (c.id.isPrivateAddress ? "private-MAC device" : "unknown")
    return "\(name) (\(c.id.mac))"
}

func medium(_ m: LinkMedium) -> String {
    switch m {
    case .wifi(let band): "Wi-Fi \(band ?? "")"
    case .wired: "wired*"
    case .unknown: "?"
    }
}

if CommandLine.arguments.dropFirst().first == "chat" {
    exit(await runChat(Array(CommandLine.arguments.dropFirst(2))))
}

if CommandLine.arguments.dropFirst().first == "sentinel" {
    await runSentinel(Array(CommandLine.arguments.dropFirst(2)))
    exit(0)
}

if CommandLine.arguments.dropFirst().first == "certs" {
    await runCerts(Array(CommandLine.arguments.dropFirst(2)))
    exit(0)
}

if CommandLine.arguments.dropFirst().first == "firmware" {
    await runFirmware(Array(CommandLine.arguments.dropFirst(2)))
    exit(0)
}

if CommandLine.arguments.dropFirst().first == "learn" {
    exit(await runLearn(Array(CommandLine.arguments.dropFirst(2))))
}

if CommandLine.arguments.dropFirst().first == "security" {
    await runSecurity(Array(CommandLine.arguments.dropFirst(2)))
    exit(0)
}

let options = Options(CommandLine.arguments)
let password = readSecret("Router password for \(options.user)@\(options.host): ")
let adapter = JioAirFiberAdapter(host: options.host, username: options.user, pinnedFingerprint: options.pin) { password }

func show(_ snap: RouterSnapshot) {
    print("\nDevices (\(snap.clients.count)):")
    for c in snap.clients {
        let usage = c.reading.map { "↓ \(human($0.counters.download))  ↑ \(human($0.counters.upload)) this session" } ?? "no per-device counter"
        print("  • \(label(c).padding(toLength: 42, withPad: " ", startingAt: 0)) \(c.ipv4 ?? "-")  \(medium(c.medium))  \(usage)")
    }
    if let wan = snap.wan {
        print("Internet (WAN) since router uptime: ↓ \(human(wan.counters.download))  ↑ \(human(wan.counters.upload))")
    }
    print("  * wired = has a DHCP lease but isn't on Wi-Fi (could also be an offline Wi-Fi device)")
}

do {
    let first = try await adapter.snapshot()
    if options.pin == nil, let fp = adapter.certificateFingerprint {
        print("Router certificate SHA-256: \(fp)")
        print("(Re-run with --pin \(fp) — Bandalf will refuse any other certificate.)")
    }
    show(first)

    if let seconds = options.watch {
        print("\nWatching for \(seconds)s… (download something on one device to see who it is)")
        try await Task.sleep(for: .seconds(seconds))
        let second = try await adapter.snapshot()
        let before = Dictionary(uniqueKeysWithValues: first.clients.compactMap { c in c.reading.map { (c.id, $0) } })
        print("\nUsage in the last \(seconds)s:")
        var wifiSum = ByteCounters.zero
        for c in second.clients {
            guard let now = c.reading else { continue }
            let d = UsageMath.delta(from: before[c.id], to: now)
            wifiSum = wifiSum + d
            print("  • \(label(c).padding(toLength: 42, withPad: " ", startingAt: 0)) ↓ \(human(d.download))  ↑ \(human(d.upload))")
        }
        print("  Wi-Fi devices combined:        ↓ \(human(wifiSum.download))  ↑ \(human(wifiSum.upload))")
        if let w0 = first.wan, let w1 = second.wan {
            let wan = UsageMath.delta(from: w0, to: w1)
            print("  Router WAN port counter:       ↓ \(human(wan.download))  ↑ \(human(wan.upload))")
        }
        if let l0 = first.lan, let l1 = second.lan {
            let lan = UsageMath.delta(from: l0, to: l1)
            print("  Router LAN port counter:       ↓ \(human(lan.download))  ↑ \(human(lan.upload))")
            print("    (if LAN ≈ Wi-Fi combined, it's the whole bridge; if it's separate, it's the wired set-top box)")
        }
    }
    await adapter.logout()
} catch {
    print("✗ \(error)")
    await adapter.logout() // don't leave a session holding the router's admin slot
    exit(1)
}
