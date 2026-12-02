// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation
import Security
import SystemConfiguration

/// Router connection + plan settings (no secrets — the password lives in the Keychain).
struct RouterConfig: Codable, Equatable {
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

    var isConfigured: Bool { pinnedFingerprint != nil && Keychain.routerPassword(host: host, username: username) != nil }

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
