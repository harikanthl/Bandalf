# 13 — Post-quantum cryptography (PQC) for Bandalf

Researched 2026-12-02 with web search plus `gh api` checks of each repo. No code was cloned or run. Where only secondary sources exist, the text says so.

## 1. The "report this week": real, and it is Anthropic's

**On Nov 30, 2026, Anthropic released four theoretical papers on lattice cryptography plus a Lean 4 formalization.** Anthropic says unreleased Claude models helped produce the results.
- Lead paper: *"Galactic quasi-polynomial quantum algorithms for integral and module lattices."*
- Repo: https://github.com/anthropics/formal-math/tree/main/lattices (verified: Apache-2.0, pushed 2026-12-01, ~1.6k stars)
- Announcement: https://x.com/AnthropicAI/status/2127538548119339339
- I did not find a dedicated post on anthropic.com or red.anthropic.com. The earlier related post is "Discovering cryptographic weaknesses with Claude" (July 2026, a HAWK attack): https://www.anthropic.com/research/discovering-cryptographic-weaknesses

**The cryptographers' side is the new Cryptography Incident Review Group (CIRG).** Its "Initial Assessment" is dated Nov 30 (https://cirg.org/statements/1/). Anthropic shared the findings with CIRG members on Nov 16. CIRG's summary:
- **What the attack is.** A *quantum* attack on Ring-LWE and Module-LWE with running time n^O(log n) for a fixed rank k.
- **Who it does not threaten.** It needs "galactic" amounts of computation, so it does not threaten ML-KEM or ML-DSA as deployed. Those schemes fix n=256 and grow security through the rank k, so the asymptotic speedup does not apply directly.
- **What it does not improve.** There is no classical speedup and no attack on unstructured lattices.
- **What it does change.** Anthropic says the results lower its "long-term confidence in structured lattices."

**Recommendations from Anthropic and CIRG:**
- Keep migrating to PQC.
- Use the highest security level available.
- Use hybrids that mix different mathematical foundations.
- Build crypto-agile systems.
- NIST should standardize more diverse schemes.

Coverage: CNBC https://www.cnbc.com/2026/12/01/anthropic-ai-math-security-shortcut.html · Fortune https://fortune.com/2026/12/01/elon-musk-rsa-encryption-rumor-anthropic-claude-post-quantum-lattice-cryptography/

CIRG also mentions separate "slightly subexponential classical attacks on structured lattices" that rely on OpenAI's claimed October 2026 refutation of the Exponential Time Hypothesis, which is still under review.

**What this means for Bandalf:** hybrid only (never pure ML-KEM or ML-DSA), the highest parameter set that is practical, and an algorithm ID on every artifact. The sibling project's X-Wing (ML-KEM-768 + X25519) is still a sound choice, because its X25519 half keeps classical security. For data that must stay secret for a long time, consider ML-KEM-1024.

## 2. Standards status (early Dec 2026)

| Item | Status |
|---|---|
| FIPS 203 ML-KEM, 204 ML-DSA, 205 SLH-DSA | Final since Aug 2024 |
| FIPS 206 FN-DSA (Falcon) | **Not final.** No public draft confirmed as of Oct 2026 (secondary sources: https://neuraparse.com/blog/post-quantum-cryptography-standards-2026/) |
| HQC (code-based backup KEM) | Selected Mar 2025 (NIST IR 8545). **No draft FIPS yet**; final expected 2027. CIRG's call for "diverse" schemes makes HQC more relevant (https://pqaudit.org/algorithms/hqc/) |
| NIST IR 8547 | **Final, Oct 27, 2026** (https://csrc.nist.gov/pubs/ir/8547/final). Secondary summaries say RSA and ECC (including EdDSA) are deprecated after 2030 and disallowed after 2035, and that the final version also deprecates 128-bit strengths in 2030. I did not check the PDF's tables myself (https://utimaco.com/news/blog-posts/nist-ir-8547-final-your-post-quantum-clock-now-official) |
| CNSA 2.0 | Support/prefer, then exclusive use: software and firmware signing 2025/2030; browsers, servers and cloud 2025/2033; networking equipment 2026/2030; operating systems 2027/2033; everything done by 2035 (https://www.entrust.com/resources/learn/what-is-cnsa-2-0) |
| Hybrid TLS | **RFC 10024** (Aug 2026, Proposed Standard). X25519MLKEM768 (0x11EC) is "Recommended"; SecP256r1MLKEM768 and SecP384r1MLKEM1024 are also defined (https://datatracker.ietf.org/doc/rfc10024/) |
| X-Wing KEM | Still an individual, Informational Internet-Draft. draft-connolly-cfrg-xwing-kem-11 is dated Sep 23, 2026; **not an RFC** (https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) |
| SSH | OpenSSH 9.9 added mlkem768x25519-sha256 and 10.0 (Apr 2025) made it the default. 10.1 warns on non-PQ key exchange (https://www.openssh.org/pq.html) |

Implementation flaw found this year: **CVE-2026-28815**, an X-Wing HPKE over-read in swift-crypto 4.0.0–4.3.0, fixed in 4.3.1 (https://www.cantina.security/blog/swift-crypto-cve-2026-28815). Pin a patched version.

## 3. Apple platforms

- **CryptoKit (iOS 26 / macOS 26).** Adds `MLKEM768`/`MLKEM1024`, `MLDSA65`/`MLDSA87`, `XWingMLKEM768X25519`, and HPKE suite `.XWingMLKEM768X25519_SHA256_AES_GCM_256`. The Secure Enclave has ML-KEM and ML-DSA variants. Apple says its ML-KEM implementation is formally verified. Apple recommends hybrid signatures built from ML-DSA plus a classical scheme, and AES-256. Source: WWDC25 session 314, "Get ahead with quantum-secure cryptography", https://developer.apple.com/videos/play/wwdc2025/314/. The parameter variants come from third-party guides; check them in the SDK.
- **TLS on by default.** On iOS/macOS 26, URLSession and Network.framework include X25519MLKEM768 in the ClientHello. If the server doesn't support it, the connection falls back to a classical group. Secure Transport does not support it. Sources: https://support.apple.com/guide/security/tls-security-sec100a75d12/web and https://support.apple.com/en-us/122756, which also notes that **some legacy servers choke on the larger ClientHello**. That matters for old router firmware.
- **iMessage PQ3** has shipped since iOS 17.4.
- **swift-crypto** (Apache-2.0, verified) mirrors these APIs on Linux from 4.0 onward; 5.0 (Sep 2026) adds single-use KEM keys. https://github.com/apple/swift-crypto/releases

## 4. Libraries (licences verified via `gh api` unless noted)

| Library | Licence | Notes |
|---|---|---|
| liboqs | MIT (GitHub reports NOASSERTION; MIT from memory, not re-checked) | Active (pushed Dec 2). Broad algorithm coverage, research-grade; oqs-provider is MIT |
| PQClean | — | **Archived** (Aug 2026). Do not adopt |
| mlkem-native / mldsa-native | Apache-2.0 OR ISC OR MIT | Formally verified C. Best non-Apple choice, e.g. for the Pi |
| cloudflare/circl | BSD-3 | Go. Has ML-KEM, ML-DSA and X-Wing |
| Workers runtime | — | Outbound `fetch()` uses X25519MLKEM768 automatically when the origin supports it (https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/). There is an open bug report of 525 errors with non-PQ origins (https://github.com/cloudflare/workerd/issues/7042) |
| rustls / aws-lc | Apache/ISC/MIT mixes | X25519MLKEM768 by default |
| Rosenpass | Apache-2.0 | Adds a PQ pre-shared key to WireGuard |
| Tailscale | BSD-3 | **Not PQ** for WireGuard tunnels, per its docs (https://tailscale.com/kb/1460/post-quantum-cryptography). Only the experimental tailcat project has a `--hybrid` mode |

## 5. Scanning and assessment tools

- **testssl.sh** (GPL-2.0, which is GPL-3.0-compatible). 3.2.x lists offered KEMs, including X25519MLKEM768. Its overall grade does not reward PQ support. https://github.com/itornaza/pqc-lab
- **sslyze** (AGPL-3.0). 7.0 adds `--supported_groups`, which needs OpenSSL 4. PR #737 fixes scanning of PQ-only servers. https://github.com/nabla-c0d3/sslyze/pull/737
- **pqcscan** (Anvil Secure, BSD-2, last pushed Sep 2026). Purpose-built scanner for PQ support in both TLS and SSH, with JSON output. https://github.com/anvilsecure/pqcscan
- **nmap `ssh2-enum-algos`.** Lists the server's key-exchange algorithms. Nmap uses the NPSL licence, already covered in 04/11.
- **CBOM.** CycloneDX CBOM and IBM sonar-cryptography (both Apache-2.0). Enterprise-oriented.
- **Caution:** a 2026 paper (https://arxiv.org/pdf/2605.02978) found that scanners miss some PQ handshakes. Confirm any negative result with a direct probe.

## 6. Top PQC features Bandalf can build now (ranked)

**1. SSH quantum-readiness check (S).**
- *What the user gets:* "Your NAS's SSH is safe against record-now-decrypt-later attacks / still uses classical-only key exchange."
- *How:* the scanner already finds port 22. A pure-Swift NWConnection reads the server banner, then its unencrypted SSH_MSG_KEXINIT. Look for `mlkem768x25519-sha256` or `sntrup761x25519-sha512`. No crypto library and no login needed. Store the result in SQLite as a finding.
- *Why now:* OpenSSH 10.0 made this the default in 2025, so "no" means outdated firmware. This is the most reliable, least hyped check.

**2. TLS quantum-readiness check for routers, NAS and web UIs (M).**
- *What the user gets:* a "Quantum-safe connection: yes / no / breaks with modern clients" badge per admin page.
- *How:* a raw TLS 1.3 ClientHello prober in Swift. It offers only group 0x11EC with an X25519MLKEM768 key share, then parses the ServerHello or HelloRetryRequest for the selected group, or an alert. It never completes the handshake. Also flag servers that **reset on a large ClientHello**, which is Apple's documented legacy bug: such devices can break under macOS/iOS 26. The pqcscan output format can serve as a reference.
- *Why now:* RFC 10024 (Aug 2026) and Apple's default since 26. **Be honest in the UI:** most consumer routers will say "no", and for LAN-only admin traffic the risk is low. Make it informational, plus a "check for firmware" nudge.

**3. Quantum-safe Mac↔iPhone pairing link (M).**
- *What the user gets:* a sync link that a recorded-today Wi-Fi or relay capture can't decrypt later.
- *How:* the QR code carries the Mac's `XWingMLKEM768X25519` public key and a fingerprint. Sessions use CryptoKit HPKE `.XWingMLKEM768X25519_SHA256_AES_GCM_256`, the same KEM as the sibling project's sealed envelope. Rotate keys and put a version byte in the header. If CloudKit is chosen, seal records with the same HPKE before upload. Apple documents no PQ guarantee for CloudKit itself.
- *Why now:* this is exactly Apple's WWDC25 guidance for custom protocols. The data (device inventories, vulnerabilities) stays sensitive for years.

**4. End-to-end encrypted relay through Cloudflare Workers (M).**
- *What the user gets:* cloud AI assistants reach the Mac without Cloudflare, or a later quantum attacker, being able to read the traffic.
- *How:* both hops are already hybrid by default: URLSession on macOS 26 to Cloudflare's edge, and Worker `fetch()` to origins. Then add Mac-held X-Wing HPKE end-to-end, so the Worker forwards opaque blobs. The remote client authenticates with a token bound to the paired key. This uses circl or WebCrypto-free JavaScript on the Worker only if it must decrypt, and it shouldn't.
- *Why now:* harvest-now-decrypt-later is the main PQ threat, and the relay is the one internet-exposed channel.

**5. Hybrid-signed audit log (M).**
- *What the user gets:* tamper-evident records of what AI agents did, which stay verifiable for years.
- *How:* a hash-chained SQLite log. Each checkpoint is signed with Ed25519 plus ML-DSA-65, and both must verify; ML-DSA-87 is an option if size is not a problem. Keys live in the Secure Enclave where supported. Sign batches rather than individual rows: ML-DSA-65 signatures are about 3.3 KB.
- *Why now:* IR 8547 deprecates EdDSA after 2030, and Anthropic and CIRG advise hybrids over pure lattice schemes.

**6. Quantum-safe encrypted backups and export (S).**
- *What the user gets:* backup files a future quantum computer can't open.
- *How:* AES-256-GCM for the data. Wrap the data key with X-Wing to a recovery key, or use ML-KEM-1024 plus X25519 for the long-retention tier. Put an algorithm ID in the header.
- *Why now:* this follows Apple's "double symmetric key sizes" advice and CIRG's "highest level" advice.

**7. VPN and remote-access posture card (S).**
- *What the user gets:* "Your Tailscale/WireGuard tunnel is not post-quantum; here's what that means."
- *How:* detect WireGuard (UDP 51820) and Tailscale from existing scans and osquery. Explain that plain WireGuard and Tailscale are classical, and suggest Rosenpass or a WireGuard pre-shared key as hardening. Cite Tailscale's own PQ page.
- *Why now:* users assume VPN means future-proof. It is cheap, honest education.

**8. Sentinel (Raspberry Pi) channel hardening (M).**
- *What the user gets:* the Pi sensor's reports and commands are quantum-safe.
- *How:* use OpenSSH 10 or later for management, and enforce `KexAlgorithms mlkem768x25519-sha256`. For the data channel, run swift-crypto on Linux, or mlkem-native plus X25519, to speak the same X-Wing HPKE as feature 3.
- *Why now:* it is one protocol everywhere, and future rotation is easier.

**9. Crypto-agile licence keys (S, low urgency).**
- Keep Ed25519. ML-DSA signatures (about 3.3 KB) would make keys impractical to paste. Add a version and algorithm field now, so a hybrid ML-DSA licence file can follow before 2030.
- Being honest: forging an open-source app's licence with a quantum computer is not a real threat model.

**10. CBOM export (L, mostly hype for home users).**
- A CycloneDX CBOM built from features 1, 2 and 7. Useful for small businesses; for most homes, the per-device badges deliver the value. Defer it.

**Skip:**
- PQ certificates for router pinning. Self-signed pins don't depend on the algorithm, and no consumer device serves ML-DSA certificates.
- "Quantum-proof" marketing copy. Anthropic's result is exactly why to say "hybrid, upgradeable" rather than "unbreakable".
