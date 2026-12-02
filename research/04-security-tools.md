# Home-network security layer: open-source tools & licenses (research agent, 2026-12-01)

Constraint: Mac Developer ID unsandboxed (+ optional helper); iOS App Store viewer; own code closed.

## Critical licensing finding: nmap
NPSL 0.95 §3 makes our app a derivative work if it reads nmap data files, is designed to execute nmap and parse results, bundles/downloads it, or uses a helper to do so. **Bundling-as-separate-program does NOT work.** Only clean path: paid Nmap OEM license. Don't use nmap-service-probes, nmap-os-db, nmap-mac-prefixes, nmap-vulners. Full text: nmap-npsl-license.txt.

## Reuse (permissive)
| Area | Pieces |
|---|---|
| Port/service ID | own Swift TCP-connect scanner (top ~200 home ports) · rapid7/recog (BSD-2, banner/mDNS/UPnP/DHCP regex data) · praetorian-inc/fingerprintx (Apache-2.0, archived — port probes) · projectdiscovery/naabu (MIT, optional Mac) · jtesta/ssh-audit data (MIT) |
| Vulns | nuclei (MIT) binary on Mac + curated nuclei-templates (MIT; exclude intrusive/dos/fuzz) · NVD API 2.0 via our backend (key not shareable) · cisagov/kev-data (CC0) · routersploit check() fingerprints as ideas only, no exploit code |
| Default creds | DefaultCreds-cheat-sheet (MIT) · SecLists Default-Credentials (MIT) · nuclei default-logins. Rule: warn by model; with consent, ONE attempt per known default pair on the detected gateway only. No brute force. |
| Exposure | miniupnpc/libnatpmp (BSD-3) port-mapping audit · own backend self-scan restricted to caller's source IP / verified IPv6 /64 · NDP table for global IPv6 devices |
| LAN attacks | ARP table gateway-MAC watch (no root) · rogue DHCP via helper + libpcap (BSD) · DNS hijack: system resolver vs DoH canaries · CoreWLAN Wi-Fi posture/evil twin (Location permission; WPS not exposed) · zeek/arpwatch ideas |
| DNS shield | own NEDNSProxyProvider · StevenBlack hosts (MIT, check extensions) · Phishing.Database (MIT) · abuse.ch Feodo/SSLBL (CC0) · Hagezi (GPL-3) runtime download only |
| TLS/IoT/breach | own SecTrust checks · Mozilla TLS policy data (MPL-2.0) · IoTSeeker ideas (BSD-3) · HIBP Pwned Passwords range API (free, k-anonymity) · HIBP email breach (paid key on backend, CC BY 4.0 attribution) |

## Avoid / paid only
nmap (OEM) · sslyze (AGPL) · JA4+ (non-commercial) · many-passwords (GPL) · netbiosX (no license) · OpenVAS (heavy, GPL/AGPL) · Shodan InternetDB (non-commercial; enterprise license) · Vulners (paid) · URLhaus/ThreatFox (Spamhaus subscription) · PhishTank (closed) · bettercap (lab test harness only)

## Tools we can build now (ranked value × feasibility)
1. Router default-password + model check (+ HIBP password check)
2. Open-ports-on-my-devices report with plain-language cards
3. UPnP port-forward audit + one-tap removal
4. "Am I exposed?" IPv4 + IPv6 (own backend self-scan)
5. Router firmware CVE alert (CPE → NVD, KEV = actively exploited)
6. Wi-Fi posture + evil-twin watch
7. MITM/ARP-spoof + DNS-hijack alerts
8. Rogue DHCP detector
9. Known-vuln scan of LAN devices (nuclei, non-intrusive subset)
10. Device TLS/SSH hygiene
11. Malware/phishing DNS shield
12. Family email breach check

## Unverified
arpwatch license · OSV data licenses · PhishTank/OISD commercial terms · Greenbone feed terms · Vulners/HIBP pricing · IEEE OUI reuse terms · WPS via CoreWLAN IEs · vulnx API terms
