// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import CryptoKit
import Foundation
import RouterKit
import Security
import SystemConfiguration

/// Router connection + plan settings (no secrets — the password lives in the Keychain).
struct RouterConfig: Codable, Equatable {
    /// Which adapter. Configs from before multi-router support are Jio AirFiber.
    var kind: RouterKind = .jioAirFiber
    /// For `.recipe`: the saved recipe's name (RecipeStore).
    var recipeName: String?
    var host: String = Gateway.current() ?? "192.168.31.1"
    var username: String = "admin"
    /// SHA-256 of the router's certificate, confirmed by the user at setup.
    var pinnedFingerprint: String?
    var cycleStartDay: Int = 1
    /// Plan cap in decimal GB (1000 = 1 TB). 0 = unlimited.
    var capGB: Double = 1000

    var cycle: BillingCycle {
        BillingCycle(startDay: cycleStartDay, capBytes: capGB > 0 ? UInt64(capGB * 1_000_000_000) : nil)
    }

    var isConfigured: Bool {
        guard !host.isEmpty else { return false }
        if kind == .upnp { return UserDefaults.standard.bool(forKey: "routerConfig.upnpConfirmed") }
        // Jio is always HTTPS and must be pinned; others pin only when they use HTTPS.
        if kind == .jioAirFiber && pinnedFingerprint == nil { return false }
        return Keychain.routerPassword(host: host, username: username) != nil || needsNoPassword
    }

    private var needsNoPassword: Bool { kind == .recipe && RecipeStore.load(recipeName ?? "")?.login == nil }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        kind = try c.decodeIfPresent(RouterKind.self, forKey: .kind) ?? .jioAirFiber
        recipeName = try c.decodeIfPresent(String.self, forKey: .recipeName)
        host = try c.decodeIfPresent(String.self, forKey: .host) ?? (Gateway.current() ?? "192.168.31.1")
        username = try c.decodeIfPresent(String.self, forKey: .username) ?? "admin"
        pinnedFingerprint = try c.decodeIfPresent(String.self, forKey: .pinnedFingerprint)
        cycleStartDay = try c.decodeIfPresent(Int.self, forKey: .cycleStartDay) ?? 1
        capGB = try c.decodeIfPresent(Double.self, forKey: .capGB) ?? 1000
    }

    private static let key = "routerConfig.v1"

    static func load() -> RouterConfig {
        guard let data = UserDefaults.standard.data(forKey: key),
              let config = try? JSONDecoder().decode(RouterConfig.self, from: data) else { return RouterConfig() }
        return config
    }

    func save() {
        if let data = try? JSONEncoder().encode(self) { UserDefaults.standard.set(data, forKey: Self.key) }
    }
}

/// Router admin password in the login Keychain. Never written anywhere else, never logged.
nonisolated enum Keychain {
    private static let service = "com.harikanthlingutla.Bandalf.router"

    static func routerPassword(host: String, username: String) -> String? {
        var query = base(host: host, username: username)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    @discardableResult
    static func setRouterPassword(_ password: String, host: String, username: String) -> Bool {
        let query = base(host: host, username: username)
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = Data(password.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecAttrLabel as String] = "Bandalf — router admin (\(host))"
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    /// App secrets (the assistant server's passcode), under their own service name.
    private static let secretService = "com.harikanthlingutla.Bandalf.secrets"

    static func secret(_ account: String) -> String? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: secretService,
                                    kSecAttrAccount as String: account, kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data,
              let value = String(data: data, encoding: .utf8), !value.isEmpty else { return nil }
        return value
    }

    static func deleteSecret(_ account: String) {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: secretService,
                                    kSecAttrAccount as String: account]
        SecItemDelete(query as CFDictionary)
    }

    @discardableResult
    static func setSecret(_ value: String, for account: String) -> Bool {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: secretService,
                                    kSecAttrAccount as String: account]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = Data(value.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecAttrLabel as String] = "Bandalf — \(account)"
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    private static func base(host: String, username: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "\(username)@\(host)",
        ]
    }
}

/// The default gateway (your router's address), from the system's network state.
nonisolated enum Gateway {
    static func current() -> String? {
        guard let store = SCDynamicStoreCreate(nil, "Bandalf" as CFString, nil, nil),
              let dict = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any]
        else { return nil }
        return dict["Router"] as? String
    }
}

/// The ledger on disk: ~/Library/Application Support/Bandalf/ledger.json (atomic writes).
struct LedgerStore {
    private let url: URL = {
        let dir = URL.applicationSupportDirectory.appending(path: "Bandalf", directoryHint: .isDirectory)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appending(path: "ledger.json")
    }()

    func load() -> UsageLedger {
        guard let data = try? Data(contentsOf: url),
              let ledger = try? JSONDecoder().decode(UsageLedger.self, from: data) else { return UsageLedger() }
        return ledger
    }

    func save(_ ledger: UsageLedger) {
        guard let data = try? JSONEncoder().encode(ledger) else { return }
        try? data.write(to: url, options: [.atomic])
    }
}

/// Router recipes an AI agent taught Bandalf, one JSON file each in Application Support/Bandalf/routers.
enum RecipeStore {
    static var folder: URL { URL.applicationSupportDirectory.appending(path: "Bandalf/routers", directoryHint: .isDirectory) }

    static func all() -> [RouterRecipe] {
        let files = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []
        return files.filter { $0.pathExtension == "json" }.compactMap { try? JSONDecoder().decode(RouterRecipe.self, from: Data(contentsOf: $0)) }
            .sorted { $0.name < $1.name }
    }

    static func load(_ name: String) -> RouterRecipe? { all().first { $0.name == name } }

    static func save(_ recipe: RouterRecipe) throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        // Saving under a name replaces that recipe (and only that one): remove any file holding the same name first.
        for f in (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? [] where f.pathExtension == "json" {
            if let r = try? JSONDecoder().decode(RouterRecipe.self, from: Data(contentsOf: f)), r.name == recipe.name { try? FileManager.default.removeItem(at: f) }
        }
        try enc.encode(recipe).write(to: folder.appending(path: fileName(recipe.name)), options: .atomic)
    }

    /// A readable slug plus a hash of the exact name, so "A B" and "a-b" never share a file (and no path tricks).
    static func fileName(_ name: String) -> String {
        let slug = String(name.lowercased().map { $0.isLetter || $0.isNumber ? $0 : "-" }.prefix(40))
        let hash = SHA256.hash(data: Data(name.utf8)).prefix(4).map { String(format: "%02x", $0) }.joined()
        return "\(slug)-\(hash).json"
    }
}

/// The community catalog of router recipes (`recipes/` in the Bandalf repo on GitHub). The index is signed with the
/// catalog's Ed25519 key (public half below) and carries each recipe file's SHA-256, so what reviewers merged is what
/// runs. A recipe is also checked (`RouterRecipe.problems`) and the person agrees before Bandalf switches to it.
enum RecipeCatalog {
    static let base = URL(string: "https://raw.githubusercontent.com/harikanthl/Bandalf/main/recipes/")!
    /// Ed25519 public key (raw, base64url) of the catalog's signing key.
    static let publicKey = "XKcM4gspftVpCpLL4bVoFzrawCNRmWc8xcuyWlyFpMQ"

    struct Entry: Codable, Sendable {
        let name: String
        let file: String
        let sha256: String
        let match: RouterRecipe.Match?
    }
    private struct Index: Codable { let recipes: [Entry] }

    enum CatalogError: LocalizedError {
        case badSignature, badHash(String), unusable(String)
        var errorDescription: String? {
            switch self {
            case .badSignature: "The recipe catalog's signature didn't check out, so Bandalf didn't use it."
            case .badHash(let f): "\(f) doesn't match the signed catalog, so Bandalf didn't use it."
            case .unusable(let why): "The recipe can't be used: \(why)"
            }
        }
    }

    /// The verified index.
    static func index() async throws -> [Entry] {
        async let indexData = fetch(base.appending(path: "index.json"))
        async let sigData = fetch(base.appending(path: "index.sig"))
        let (data, sigText) = try await (indexData, sigData)
        guard let sig = Data(base64Encoded: String(decoding: sigText, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)),
              let raw = Self.b64url(publicKey), let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw),
              key.isValidSignature(sig, for: data) else { throw CatalogError.badSignature }
        return try JSONDecoder().decode(Index.self, from: data).recipes
    }

    /// The catalog entry matching this router, if any (nothing is downloaded or installed).
    static func match(for f: RouterDetect.Fingerprint) async -> Entry? {
        guard let entries = try? await index(),
              let name = RouterDetect.matchRecipe(f, candidates: entries.compactMap { e in e.match.map { (e.name, $0) } }) else { return nil }
        return entries.first { $0.name == name }
    }

    /// Downloads one recipe, checks it against the signed hash and the read-only rules, and saves it.
    static func install(_ entry: Entry) async throws -> RouterRecipe {
        guard !entry.file.contains("/"), !entry.file.contains("..") else { throw CatalogError.badHash(entry.file) }
        let data = try await fetch(base.appending(path: entry.file))
        let hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        guard hash == entry.sha256.lowercased() else { throw CatalogError.badHash(entry.file) }
        let recipe = try JSONDecoder().decode(RouterRecipe.self, from: data)
        guard recipe.name == entry.name, recipe.problems.isEmpty else { throw CatalogError.unusable(recipe.problems.joined(separator: "; ")) }
        try RecipeStore.save(recipe)
        return recipe
    }

    private static func fetch(_ url: URL) async throws -> Data {
        var r = URLRequest(url: url, timeoutInterval: 15)
        r.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, response) = try await URLSession.shared.data(for: r)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
        return data
    }

    private static func b64url(_ s: String) -> Data? {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)
    }

    /// GitHub's "create a file" page with this recipe filled in, ready for a pull request.
    static func shareURL(_ recipe: RouterRecipe) -> URL? {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? enc.encode(recipe), let json = String(data: data, encoding: .utf8) else { return nil }
        let file = String(recipe.name.lowercased().map { $0.isLetter || $0.isNumber ? $0 : "-" }) + ".json"
        var c = URLComponents(string: "https://github.com/harikanthl/Bandalf/new/main/recipes")!
        c.queryItems = [URLQueryItem(name: "filename", value: file), URLQueryItem(name: "value", value: json + "\n")]
        return c.url
    }
}

/// The interface carrying the default route ("en0", "en1"), from SystemConfiguration.
nonisolated enum NetInfo {
    static func primaryInterface() -> String? {
        guard let store = SCDynamicStoreCreate(nil, "Bandalf" as CFString, nil, nil),
              let global = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any] else { return nil }
        return global["PrimaryInterface"] as? String
    }
}
