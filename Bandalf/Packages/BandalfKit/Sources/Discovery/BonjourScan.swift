// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Network

/// What a device advertises over Bonjour (mDNS): the services it offers, its name, and often its model.
public struct BonjourClues: Sendable, Hashable {
    public var names: [String] = []
    public var services: [String] = []
    public var model: String?
}

/// Browses common home-device service types for a few seconds and resolves each advertiser to its IPv4 address.
/// Every type listed here must also be in the app's `NSBonjourServices` (macOS local-network privacy).
public enum BonjourScan {
    public static let serviceTypes = [
        "_airplay._tcp", "_raop._tcp", "_googlecast._tcp", "_spotify-connect._tcp", "_hap._tcp", "_matter._tcp",
        "_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_companion-link._tcp", "_apple-mobdev2._tcp",
        "_device-info._tcp", "_smb._tcp", "_ssh._tcp", "_rfb._tcp", "_sonos._tcp", "_amzn-wplay._tcp",
        "_androidtvremote2._tcp", "_hue._tcp", "_homekit._tcp",
    ]

    /// IPv4 address → clues.
    public static func run(browse: TimeInterval = 4) async -> [String: BonjourClues] {
        let found = await browseAll(for: browse)
        var out: [String: BonjourClues] = [:]
        // Resolve a bounded number at a time: each is a short TCP connect.
        var pending = found[...]
        while !pending.isEmpty {
            let batch = pending.prefix(8)
            pending = pending.dropFirst(8)
            await withTaskGroup(of: (String?, Advert).self) { group in
                for advert in batch { group.addTask { (await resolveIPv4(advert.endpoint), advert) } }
                for await (ip, advert) in group {
                    guard let ip else { continue }
                    var clues = out[ip] ?? BonjourClues()
                    if !clues.services.contains(advert.type) { clues.services.append(advert.type) }
                    if !advert.name.isEmpty, !clues.names.contains(advert.name) { clues.names.append(advert.name) }
                    if clues.model == nil { clues.model = advert.model }
                    out[ip] = clues
                }
            }
        }
        return out
    }

    struct Advert: Sendable {
        let endpoint: NWEndpoint
        let name: String
        let type: String
        let model: String?
    }

    /// TXT keys that carry a model, by the services that use them.
    static func model(from txt: [String: String]) -> String? {
        for key in ["model", "md", "rpMd", "am", "ty", "product", "mdl"] {
            if let v = txt[key]?.trimmingCharacters(in: CharacterSet(charactersIn: "() ").union(.whitespaces)), !v.isEmpty {
                return String(v.prefix(60))
            }
        }
        return nil
    }

    private final class Collector: @unchecked Sendable {
        private let lock = NSLock()
        private var adverts: [String: Advert] = [:]
        func add(_ a: Advert) {
            lock.lock(); defer { lock.unlock() }
            adverts["\(a.type)|\(a.name)"] = a
        }
        var all: [Advert] { lock.lock(); defer { lock.unlock() }; return Array(adverts.values) }
    }

    private static func browseAll(for seconds: TimeInterval) async -> [Advert] {
        let collector = Collector()
        let queue = DispatchQueue(label: "bandalf.bonjour")
        let browsers = serviceTypes.map { type -> NWBrowser in
            let browser = NWBrowser(for: .bonjourWithTXTRecord(type: type, domain: "local."), using: .tcp)
            browser.browseResultsChangedHandler = { results, _ in
                for result in results {
                    guard case let .service(name, _, _, _) = result.endpoint else { continue }
                    var txt: [String: String] = [:]
                    if case let .bonjour(record) = result.metadata { txt = record.dictionary }
                    collector.add(Advert(endpoint: result.endpoint, name: name, type: type, model: model(from: txt)))
                }
            }
            browser.start(queue: queue)
            return browser
        }
        try? await Task.sleep(for: .seconds(seconds))
        browsers.forEach { $0.cancel() }
        return collector.all
    }

    /// Connect briefly over IPv4 and read the address the service resolved to.
    private static func resolveIPv4(_ endpoint: NWEndpoint) async -> String? {
        let params = NWParameters.tcp
        (params.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options)?.version = .v4
        let connection = NWConnection(to: endpoint, using: params)
        return await withCheckedContinuation { (cont: CheckedContinuation<String?, Never>) in
            let once = Once()
            let finish: @Sendable (String?) -> Void = { ip in
                guard once.claim() else { return }
                connection.cancel()
                cont.resume(returning: ip)
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if case let .hostPort(host, _)? = connection.currentPath?.remoteEndpoint, case let .ipv4(addr) = host {
                        finish("\(addr)".split(separator: "%").first.map(String.init))
                    } else {
                        finish(nil)
                    }
                case .failed, .cancelled: finish(nil)
                default: break
                }
            }
            connection.start(queue: .global(qos: .utility))
            DispatchQueue.global().asyncAfter(deadline: .now() + 2.5) { finish(nil) }
        }
    }

    private final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        func claim() -> Bool { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
    }
}
