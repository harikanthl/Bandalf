# Reusing the big open-source security tools (checked via gh api, 2026-12-02)

**Principle:** we give lay users the power of professional security tools, every one of them wrapped so that it:
- runs with one tap and safe defaults,
- explains its results in plain language (with an AI explainer),
- offers a one-tap fix that needs approval,
- never targets anything except the user's own devices and network.

An **Expert mode** shows the raw output.

**Licence mechanics** (our app is GPL-3.0-or-later):
- MIT, BSD, Apache and LGPL code can be linked in.
- GPL-3 code can be linked in.
- **GPL-2.0-only** projects (Suricata, ClamAV, OpenVAS) **run as separate programs, never linked.**
- AGPL code stays in separate processes or in the AGPL backend.
- None of it goes into the iOS viewer.

## The physics constraint

Packet-level tools (IDS, deep packet inspection) can only analyse traffic they can **see**. A Mac on Wi-Fi sees only its own traffic. Whole-home packet visibility therefore needs a **Sentinel**:
- a Raspberry Pi, an old laptop, or a Docker container on a NAS, or OpenWrt on the router;
- it sits in the traffic path as the network's **DNS server** (zero network rewiring: set the router's DNS to the Sentinel);
- or as the gateway or on a mirrored switch port, for full packet capture.

## Tier A: runs inside the Mac app (no extra hardware)

| Tool | ★ | Licence | Gives lay users |
|---|---|---|---|
| projectdiscovery/nuclei | 33k | MIT | Known-vulnerability scan of every home device (non-intrusive templates) |
| osquery/osquery | 24k | Apache-2.0 / GPL-2 dual | Mac security health: FileVault, firewall, SIP, auto-updates, sharing services, login items. "Your Mac: 9/10" |
| objective-see LuLu | 14k | GPL-3 | Outbound firewall for the Mac: "Unknown app is calling a server in…, allow?" (code reusable now) |
| objective-see KnockKnock / BlockBlock | ~0.9k | GPL-3 | What auto-starts on the Mac (persistence), with alerts when something new installs itself |
| VirusTotal/yara | 10k | BSD-3 | Scan downloads and suspicious files with community malware rules (rule licences vary) |
| Cisco-Talos/clamav | 7.8k | GPL-2.0 (separate binary) | Classic antivirus scan of downloads |
| northpolesec/santa | 0.9k | Apache-2.0 | Advanced: allow only trusted apps to run |
| ntop/nDPI | 4.7k | LGPL-3 | Which apps and services this Mac's traffic belongs to (Netflix, Zoom, …) |
| crowdsecurity/crowdsec | 16k | MIT | Community-crowdsourced IP reputation: "this device talks to known-bad IPs" (check the CTI API terms) |
| stamparm/maltrail | 8.7k | MIT | Aggregated malicious domain, IP and URL trails for detection (each feed has its own terms) |
| AdguardTeam/AdGuardHome | 39k | GPL-3 | DNS filter engine. On the Mac it protects the Mac; on a Sentinel, the whole home |
| tailscale / wireguard-go | 40k / 4.6k | BSD-3 / MIT | **Private, end-to-end encrypted** remote access from the phone to the home hub. Replaces the unencrypted relay for private data |
| aquasecurity/trivy, google/osv-scanner | 40k / 12k | Apache-2.0 | Outdated or vulnerable software on the Mac (Homebrew packages, apps) |
| nmap | — | NPSL (GPL-2 + extra terms, **not GPL-3 compatible**) | Only as a **separate, optional NPSL-licensed plugin repo** that talks to the app over MCP. Needs a careful licence review |

## Tier B: "Sentinel" whole-home sensor (optional, ~₹5k Raspberry Pi or any Docker host), managed from the Mac app

| Tool | ★ | Licence | Gives lay users |
|---|---|---|---|
| AdGuard Home | 39k | GPL-3 | Whole-home malware, phishing and tracker blocking, plus **per-device "who talks to what" DNS logs** |
| OISF/suricata (+ ET Open rules) | 7k | GPL-2.0 | Intrusion detection: "Your camera is contacting a botnet server" |
| zeek/zeek | 8.3k | BSD-3 | Connection logs and anomaly scripts (feeds the AI's investigations) |
| ntop/ntopng + nDPI | 8.4k | GPL-3 | Per-device, per-app traffic. Fills the per-device-usage gap on routers without counters |
| crowdsec agent | 16k | MIT | Blocks attackers seen across the community |
| maltrail sensor | 8.7k | MIT | Malicious traffic detection |
| greenbone/openvas | 5k | GPL-2/AGPL | Deep vulnerability assessment (Expert mode) |
| arkime | 7.6k | Apache-2.0 | Full packet capture and search (Expert mode, heavy) |

The Sentinel also unlocks per-device usage for **any** router, by measuring traffic itself instead of relying on router counters.

## Out of scope for a lay-user defensive app

bettercap (MITM/offensive) · masscan (internet-scale scanning) · amass (external recon) · trufflehog (developer secrets) · kismet (needs monitor-mode Wi-Fi, which Macs can't do) · wazuh (enterprise SIEM; maybe later for "family of Macs")

## Unverified / to check

- zeek, osquery, pi-hole, kismet, sigma, wazuh and bettercap licences: GitHub reports NOASSERTION, so read their LICENSE files.
- ET Open rules licence.
- CrowdSec CTI API terms.
- Maltrail per-feed terms.
- YARA community rule-set licences.
