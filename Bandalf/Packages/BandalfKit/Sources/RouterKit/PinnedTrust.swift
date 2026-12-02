// SPDX-License-Identifier: GPL-3.0-or-later
import CryptoKit
import Foundation
import Security
import Synchronization

/// Home routers serve self-signed HTTPS certificates. We trust exactly one certificate per router, by its
/// SHA-256 fingerprint (trust on first use, confirmed by the user). If it ever changes, we refuse to talk to it,
/// because that is what an attacker impersonating the router would look like.
public final class PinnedTrustDelegate: NSObject, URLSessionDelegate, Sendable {
    /// Hex SHA-256 of the leaf certificate we accept. nil = learn mode (accept and report, used only for first setup).
    public let pinnedFingerprint: String?
    private let observed = Mutex<String?>(nil)

    public init(pinnedFingerprint: String?) {
        self.pinnedFingerprint = pinnedFingerprint?.lowercased()
    }

    /// The fingerprint seen on the last handshake.
    public var lastSeenFingerprint: String? { observed.withLock { $0 } }

    public func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge
    ) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust,
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first
        else { return (.performDefaultHandling, nil) }

        let fingerprint = Self.fingerprint(of: leaf)
        observed.withLock { $0 = fingerprint }

        if let pinnedFingerprint, pinnedFingerprint != fingerprint {
            return (.cancelAuthenticationChallenge, nil)
        }
        return (.useCredential, URLCredential(trust: trust))
    }

    static func fingerprint(of cert: SecCertificate) -> String {
        let der = SecCertificateCopyData(cert) as Data
        return SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    }
}
