// SPDX-License-Identifier: GPL-3.0-or-later
import CryptoKit
import Foundation

/// Is the router's admin password weak, a known default, or in a public breach?
///
/// The breach check is Have I Been Pwned's Pwned Passwords range API (free, no key): only the first 5 characters of
/// the password's SHA-1 leave the Mac, the answer is every breached suffix with that prefix (padded with fakes), and
/// the match happens here. Neither the password nor its full hash is ever sent anywhere.
public enum PasswordAudit {
    static let rangeURL = "https://api.pwnedpasswords.com/range/"

    /// Factory and lazy passwords seen on home routers (vendor manuals, public default-credential lists).
    static let commonDefaults: Set<String> = [
        "admin", "password", "1234", "12345", "123456", "12345678", "123456789", "1234567890", "admin123", "admin@123",
        "password1", "root", "toor", "user", "guest", "default", "changeme", "letmein", "qwerty", "welcome",
        "jiocentrum", "jiofiber", "jio@123", "airtel", "airtel@123", "netgear1", "motorola", "highspeed", "zte", "huawei",
        "tplink", "asus", "linksys", "dlink", "superuser", "support", "telus", "comcast", "xfinity", "spectrum",
    ]

    public static func sha1Hex(_ s: String) -> String {
        Insecure.SHA1.hash(data: Data(s.utf8)).map { String(format: "%02X", $0) }.joined()
    }

    /// Times a suffix appears in a range response (`SUFFIX:COUNT` lines; padding entries have count 0).
    static func count(in body: String, suffix: String) -> Int {
        for line in body.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: ":")
            if parts.count == 2, parts[0].uppercased() == suffix.uppercased() { return Int(parts[1].trimmingCharacters(in: .whitespaces)) ?? 0 }
        }
        return 0
    }

    /// How many times this password appears in known breaches (0 = not found).
    public static func pwnedCount(_ password: String) async throws -> Int {
        let hash = sha1Hex(password)
        var request = URLRequest(url: URL(string: rangeURL + hash.prefix(5))!, timeoutInterval: 15)
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.setValue("Bandalf (open-source home network app)", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await URLSession.shared.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
        return count(in: String(decoding: data, as: UTF8.self), suffix: String(hash.dropFirst(5)))
    }

    /// Why a password is weak, in plain words; nil if it looks fine.
    public static func weakness(_ password: String, username: String) -> String? {
        let lower = password.lowercased()
        if commonDefaults.contains(lower) { return "it's a common factory or default password" }
        if lower == username.lowercased() { return "it's the same as the user name" }
        if password.count < 10 { return "it's only \(password.count) characters long" }
        if password.allSatisfy(\.isNumber) { return "it's only digits" }
        if Set(lower).count <= 3 { return "it repeats the same few characters" }
        return nil
    }

    public static func findings(password: String, username: String, routerHost: String, pwned: Int?) -> [Finding] {
        var out: [Finding] = []
        if let pwned, pwned > 0 {
            out.append(Finding(
                source: .router, rule: "router.password.pwned", severity: .high,
                title: "Your router's admin password is in public breach lists",
                detail: "This exact password has appeared \(pwned.formatted()) time\(pwned == 1 ? "" : "s") in leaked password lists, so attackers try it first. Anyone who reaches your router's login page could get in.",
                fix: "Change the router's admin password to a long, unique one (a password manager can make one), then update it in Bandalf's Settings.",
                target: routerHost, references: ["https://haveibeenpwned.com/Passwords"]))
        }
        if let why = weakness(password, username: username) {
            out.append(Finding(
                source: .router, rule: "router.password.weak", severity: pwned ?? 0 > 0 ? .medium : .high,
                title: "Your router's admin password is easy to guess",
                detail: "The password that controls your whole network is weak: \(why). Malware on any device in your home, or a visitor, could take over the router.",
                fix: "Use at least 12 characters that aren't a word or a pattern, ideally from a password manager.",
                target: routerHost))
        }
        return out
    }
}
