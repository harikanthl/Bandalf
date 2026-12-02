// SPDX-License-Identifier: GPL-3.0-or-later
//
// TLS certificates on the home network: an admin page (router, NAS, printer, camera) whose certificate has expired
// or is about to. Home devices usually use self-signed certificates, which is normal and not reported; expiry is
// still worth knowing, because an expired one trains people to click through warnings and some apps stop working.
// The handshake only reads the certificate: nothing is sent after it, and the connection is closed.

import Foundation
import Network
import Security

public enum CertificateExpiry {
    public struct Observation: Sendable, Hashable {
        public let host: String
        public let port: UInt16
        public let notAfter: Date
        public let subject: String?
    }

    /// TLS ports among the probed ones.
    public static let tlsPorts: Set<UInt16> = [443, 8443, 5001, 9443]

    /// Reads the certificate a TLS service presents (any certificate is accepted for the reading; trust isn't judged).
    public static func observe(host: String, port: UInt16, timeout: Duration = .seconds(5)) async -> Observation? {
        let tls = NWProtocolTLS.Options()
        let found = CertBox()
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trust, complete in
            let t = sec_trust_copy_ref(trust).takeRetainedValue()
            if let chain = SecTrustCopyCertificateChain(t) as? [SecCertificate], let leaf = chain.first {
                found.set(leaf)
            }
            complete(true)
        }, DispatchQueue.global(qos: .utility))
        let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        guard let p = NWEndpoint.Port(rawValue: port) else { return nil }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: p, using: params)
        let ready: Bool = await withCheckedContinuation { cont in
            let once = OnceFlag()
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready: if once.claim() { cont.resume(returning: true) }
                case .failed, .cancelled: if once.claim() { cont.resume(returning: false) }
                case .waiting: if once.claim() { cont.resume(returning: false) }
                default: break
                }
            }
            connection.start(queue: .global(qos: .utility))
            Task {
                try? await Task.sleep(for: timeout)
                if once.claim() { cont.resume(returning: false) }
            }
        }
        connection.cancel()
        _ = ready
        guard let leaf = found.value, let notAfter = notAfter(leaf) else { return nil }
        return Observation(host: host, port: port, notAfter: notAfter, subject: SecCertificateCopySubjectSummary(leaf) as String?)
    }

    static func notAfter(_ cert: SecCertificate) -> Date? {
        let key = kSecOIDX509V1ValidityNotAfter
        guard let values = SecCertificateCopyValues(cert, [key] as CFArray, nil) as? [CFString: Any],
              let entry = values[key] as? [CFString: Any], let n = entry[kSecPropertyKeyValue] as? NSNumber else { return nil }
        // Seconds since 2001-01-01 (CFAbsoluteTime).
        return Date(timeIntervalSinceReferenceDate: n.doubleValue)
    }

    /// Expired: medium. Within 30 days: low. Otherwise nothing.
    public static func findings(_ observations: [Observation], labels: [String: String] = [:], now: Date = .now) -> [Finding] {
        observations.compactMap { o in
            let days = Int((o.notAfter.timeIntervalSince(now) / 86_400).rounded(.down))
            let who = labels[o.host].map { "\($0) (\(o.host))" } ?? o.host
            let date = o.notAfter.formatted(date: .abbreviated, time: .omitted)
            let evidence = ["Port \(o.port), certificate \(o.subject.map { "“\(UntrustedName.short($0))”" } ?? "") valid until \(date)"]
            if days < 0 {
                return Finding(source: .certificate, rule: "tls.expired", severity: .medium,
                               title: "The certificate on \(who) has expired",
                               detail: "Its admin page's security certificate ran out on \(date). Browsers will warn every time, which makes a real warning (someone intercepting the page) easy to miss, and some apps refuse to connect.",
                               fix: "Update the device's firmware, or renew the certificate in its settings (often under HTTPS or Security).",
                               target: "\(o.host):\(o.port)", evidence: evidence, foundAt: now)
            }
            if days <= 30 {
                return Finding(source: .certificate, rule: "tls.expiring", severity: .low,
                               title: "The certificate on \(who) expires in \(days) day\(days == 1 ? "" : "s")",
                               detail: "Its admin page's security certificate runs out on \(date).",
                               fix: "Check for a firmware update, or renew the certificate in the device's settings before then.",
                               target: "\(o.host):\(o.port)", evidence: evidence, foundAt: now)
            }
            return nil
        }
    }
}

/// Certificate subjects come from the device: shortened and screened like any device-supplied name.
enum UntrustedName {
    static func short(_ s: String) -> String { String(s.prefix(80)).replacingOccurrences(of: "\n", with: " ") }
}

private final class CertBox: @unchecked Sendable {
    private let lock = NSLock()
    private var cert: SecCertificate?
    func set(_ c: SecCertificate) { lock.withLock { if cert == nil { cert = c } } }
    var value: SecCertificate? { lock.withLock { cert } }
}
