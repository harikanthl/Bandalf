// SPDX-License-Identifier: GPL-3.0-or-later
//
// A gentle TCP-connect probe of the ports home devices commonly expose. It completes a normal connection and
// closes it (no raw packets, no stealth), only against devices on the user's own LAN. Each risky open port becomes a
// plain-language finding; the open ports also become nuclei targets.

import Foundation
import Network

public struct ServicePort: Sendable, Hashable {
    public let port: UInt16
    public let name: String
    /// nil = not a risk on its own (still useful as a scan target).
    public let risk: (severity: Severity, why: String, fix: String)?

    public static func == (a: ServicePort, b: ServicePort) -> Bool { a.port == b.port }
    public func hash(into h: inout Hasher) { h.combine(port) }
}

public enum PortProbe {
    public static let ports: [ServicePort] = [
        .init(port: 23, name: "Telnet", risk: (.high, "Telnet sends passwords unencrypted and is how most IoT botnets (like Mirai) take over cameras and routers.", "Disable Telnet in the device's settings or update its firmware.")),
        .init(port: 21, name: "FTP", risk: (.medium, "FTP sends files and passwords unencrypted.", "Turn off FTP or switch to SFTP.")),
        .init(port: 445, name: "Windows file sharing (SMB)", risk: (.medium, "Shared folders are reachable by every device on your network.", "Turn off file sharing if you don't use it, and require a password.")),
        .init(port: 139, name: "NetBIOS file sharing", risk: (.medium, "Old Windows file sharing that leaks device names and shares.", "Turn off file sharing if you don't use it.")),
        .init(port: 3389, name: "Remote Desktop (RDP)", risk: (.high, "Remote Desktop is a favourite target for ransomware gangs.", "Turn off Remote Desktop unless you need it, and never expose it to the internet.")),
        .init(port: 5900, name: "Screen sharing (VNC)", risk: (.medium, "Anyone on your network can try to view and control this screen.", "Turn off screen sharing or set a strong password.")),
        .init(port: 554, name: "Camera stream (RTSP)", risk: (.medium, "A camera video stream is reachable; many have no password by default.", "Set a camera password and update its firmware.")),
        .init(port: 1883, name: "MQTT (smart-home messages)", risk: (.medium, "Smart-home messages may be readable or forgeable without a password.", "Enable authentication on the MQTT broker.")),
        .init(port: 7547, name: "TR-069 (ISP remote management)", risk: (.low, "The ISP's remote-management port is open on the LAN side.", "Usually expected on ISP routers; make sure it isn't open to the internet.")),
        .init(port: 22, name: "SSH", risk: (.low, "Remote command-line login is enabled.", "Fine if you use it; otherwise turn it off and use keys instead of passwords.")),
        .init(port: 80, name: "Web page (HTTP)", risk: nil),
        .init(port: 443, name: "Web page (HTTPS)", risk: nil),
        .init(port: 8080, name: "Web page (alt HTTP)", risk: nil),
        .init(port: 8443, name: "Web page (alt HTTPS)", risk: nil),
        .init(port: 8000, name: "Web service", risk: nil),
        .init(port: 8888, name: "Web service", risk: nil),
        .init(port: 5000, name: "Web service / UPnP", risk: nil),
        .init(port: 49152, name: "UPnP device", risk: nil),
        .init(port: 9100, name: "Printer (raw)", risk: nil),
        .init(port: 631, name: "Printer (IPP)", risk: nil),
        .init(port: 8008, name: "Chromecast / Google TV", risk: nil),
        .init(port: 8009, name: "Chromecast / Google TV", risk: nil),
        .init(port: 62078, name: "Apple device sync", risk: nil),
    ]

    public struct HostResult: Sendable, Hashable {
        public let host: String
        public let open: [UInt16]
    }

    /// Findings for risky open ports (pure, tested).
    public static func findings(for results: [HostResult], labels: [String: String] = [:], at time: Date = .now) -> [Finding] {
        results.flatMap { r in
            r.open.compactMap { port -> Finding? in
                guard let svc = ports.first(where: { $0.port == port }), let risk = svc.risk else { return nil }
                let who = labels[r.host].map { "\($0) (\(r.host))" } ?? r.host
                return Finding(source: .portProbe, rule: "open.\(port)", severity: risk.severity,
                               title: "\(svc.name) is open on \(who)", detail: risk.why, fix: risk.fix,
                               target: "\(r.host):\(port)", evidence: ["TCP \(port) accepted a connection"], foundAt: time)
            }
        }
    }

    /// nuclei targets: bare hosts plus host:port for every open web-ish port.
    public static func nucleiTargets(for results: [HostResult]) -> [String] {
        results.flatMap { r in [r.host] + r.open.filter { ![80, 443].contains($0) }.map { "\(r.host):\($0)" } }
    }

    /// Probe hosts with bounded concurrency. Each connect gives up after `timeout`.
    public static func scan(hosts: [String], timeout: Duration = .milliseconds(800), maxConcurrent: Int = 32) async -> [HostResult] {
        let jobs = hosts.flatMap { h in ports.map { (h, $0.port) } }
        var open: [String: [UInt16]] = [:]
        await withTaskGroup(of: (String, UInt16, Bool).self) { group in
            var iterator = jobs.makeIterator()
            func addNext() -> Bool {
                guard let (h, p) = iterator.next() else { return false }
                group.addTask { (h, p, await isOpen(host: h, port: p, timeout: timeout)) }
                return true
            }
            for _ in 0..<maxConcurrent where addNext() {}
            for await (h, p, ok) in group {
                if ok { open[h, default: []].append(p) }
                _ = addNext()
            }
        }
        return hosts.map { HostResult(host: $0, open: (open[$0] ?? []).sorted()) }
    }

    static func isOpen(host: String, port: UInt16, timeout: Duration) async -> Bool {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return false }
        let params = NWParameters.tcp
        params.prohibitedInterfaceTypes = [.cellular]
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        let once = OnceFlag()
        return await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
            let finish: @Sendable (Bool) -> Void = { result in
                guard once.claim() else { return }
                conn.cancel()
                cont.resume(returning: result)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(true)
                case .failed, .cancelled: finish(false)
                case .waiting: finish(false) // refused / unreachable
                default: break
                }
            }
            conn.start(queue: .global(qos: .utility))
            Task {
                try? await Task.sleep(for: timeout)
                finish(false)
            }
        }
    }
}

final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}
