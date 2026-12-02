> **Historical (December 2026).** This plan predates the code. For how Bandalf works now, and what is left to do, read [docs/AGENT_GUIDE.md](../docs/AGENT_GUIDE.md). Where the two disagree, the guide is right. What changed since this plan:
> - **Open source:** GPL-3.0-or-later, public repo. The "closed source" licensing limits in §2 no longer apply.
> - **Name:** the app is Bandalf (§8.6).
> - **Bots:** AI assistants reach Bandalf over MCP, locally and through the relay in `relay/`. Messenger bots were dropped.
> - **Routers:** first-run auto-detection, six more adapters, and AI-learned router recipes with a signed community catalog (`recipes/`).
> - **Build order:** Phases 1 to 4 are built. The iPhone app, notarized releases and the Mac DNS extension come last.

# datatracker: product and build plan

_Synthesised 2026-12-02 from research/01–07. Working name: "datatracker"._

## 1. What we're building

This is a home-network app that works with **the router people already own**, with no extra hardware. It offers four things:

1. **Who's using my data.** Per-device usage by day, week, month and **billing cycle** against an ISP cap (1000 GB on Jio, 1.2 TB on Xfinity, and so on), with a forecast and alerts.
2. **What's on my network.** Every device, identified and named, with new and unknown device alerts.
3. **Is my network safe.** A defensive audit built from open-source white-hat tools and data, explained in plain language.
4. **Talk to it.** AI chat over all of the above, an MCP server for Claude Desktop, Claude Code and other agents, background agents (digests, investigations), and bots. Changes always need the user's approval.

**Why we win.** No product today gives per-device usage against a billing cycle without either a box (Firewalla, Fingbox, which is now discontinued) or single-brand hardware (eero, Deco, ASUS). ISP apps show account totals only. No public client exists for Jio AirFiber. Ours is the first. (03, 01)

## 2. Hard constraints (from research)

- **iOS can't collect.** It has no ARP access, no MAC addresses and no background polling. The **Mac is the hub**, and iOS is a viewer.
- **Per-device bytes must come from router APIs.** A Mac capturing packets only sees its own traffic. So **the adapter layer is the product.**
- **Per-device counters are rare.** UniFi, OpenWrt (nlbwmon), MikroTik (with setup), possibly ASUS Merlin, and **Jio AirFiber (verified)** have them. TP-Link and Deco give rates, which we integrate over time. Fritz, Netgear and UPnP give WAN totals only, so for those we show "devices: list only, usage: household total".
- **Licensing (our code is closed):**
  - **nmap can't be used in any form**: not its code, its data files, or shipping or calling it. The only route is a paid OEM license.
  - GPL, AGPL and LGPL code is reference-only.
  - Shodan InternetDB, Vulners and URLhaus need paid commercial terms.
  - See 04 and 02 for the complete lists.
- **Distribution:** the Mac app ships as Developer ID + notarized, unsandboxed, with an optional SMAppService helper. iOS goes through the App Store.

## 3. Architecture

```
                         ┌───────────────── Mac app (menu bar hub) ─────────────────┐
Router(s) ◀─adapters──── │ RouterKit ─┐                                             │
LAN ◀──scan/mDNS/SSDP─── │ Discovery ─┼─▶ NetStore (GRDB) ─▶ Accounting/Rollups     │
                         │ SecurityKit┘        │                                    │
                         │                     ▼                                    │
                         │   ToolRegistry  (every capability = one tool,            │
                         │                  readOnly / confirm flags)               │
                         │     │        │           │            │                 │
                         │  In-app   AgentServer  Background   Shortcuts            │
                         │  chat     (MCP, local   agents       (App Intents)       │
                         │ (OperatorLLM) HTTP)     (digest…)                        │
                         │     └──── confirm → AgentApprovals / push approval ───┘  │
                         │  Privileged helper (phase 3): pcap, rogue-DHCP, SYN      │
                         └───────────┬──────────────────────────┬───────────────────┘
                                     │ CloudKit (private DB)    │ HTTPS
                              iPhone viewer app          Cloudflare Worker backend
                              (+ widgets, Watch later)   (licence, Anthropic proxy opt.,
                                                          NVD cache, self-scan probe,
                                                          bot webhooks, APNs relay)
Claude Desktop / Claude Code / Cursor ──MCP──▶ AgentServer
Telegram / Slack / Discord bots ──webhook──▶ Worker ──relay──▶ Mac (read tools; writes need device approval)
```

### Swift packages (in this repo)

| Package | Contents | Source |
|---|---|---|
| `NetCore` | Device, Sample, Period models; GRDB store; counter-reset accounting; 5m→h→d→month rollups; billing cycle; forecast | New. The idea comes from nlbwmon (ISC) and vnStat (ideas only) |
| `RouterKit` | `RouterAdapter` protocol + `Capabilities` (listClients, perDeviceBytes, wanBytes, pause, reboot, wifi, guest, portForwards) | New. Contract follows the Home Assistant style |
| `RouterKit/JioAirFiber` | JSON-RPC `/WCGI`; methods already captured; login still pending | Our own reverse engineering |
| `RouterKit/UPnP` | WAN bytes and port mappings for any router | miniupnpc (BSD-3) |
| `Discovery` | ARP via sysctl, ping sweep, NWBrowser Bonjour, SSDP, NetBIOS/LLMNR, OUI from the IEEE CSV, private-MAC flag, device-type rules | New. References: network_cmds arp.c, SwiftyPing (MIT), recog (BSD-2) |
| `SecurityKit` | Checks listed in §5 | New, plus permissive data |
| `OperatorLLM` | Claude client (raw URLSession + SSE), AgentLoop, Keychain | **Copied from Operator** (zero dependencies) |
| `Agents` | ToolRegistry, AgentServer (MCP), AgentApprovals, ChatModel, Skills | **Lifted from ezRecord** (05) |
| `Shield` | Secret/PII redaction and prompt-injection flags on device names and tool output | **Ported from Toprelay** Go (06) |
| `AuditLog` | Hash-chained, signed log of agent actions and approvals | **Ported from Toprelay** calllog |
| `UI` | Design tokens, Sparkline, StatusDot, RiskChip, ApprovalCard, MarkdownText | **OperatorUI** (07) |

### Reuse map: our own projects

| Need | Take from |
|---|---|
| Claude client + tool loop | Operator `Packages/OperatorLLM` (also already in ezRecord) |
| MCP server inside the app, tool registry, approvals, chat model, Claude Code plugin, one-click install, MCP client setup snippets, nightly agents | ezRecord `Agents/*`, `ezrecord-plugins` repo |
| Menu bar scaffold | Toprelay `TopRelay/` (macOS 14, clean) + ezRecord `App/MenuBar.swift` |
| Release: DMG, notarize, Sparkle, R2 | ezRecord `scripts/release.sh`, `Updates/Updater.swift` (+ Operator's provisioning-profile note for keychain groups) |
| Licensing | ezRecord offline Ed25519 keys (Stripe Payment Links), **or** Operator's Stripe subscription with entitlement polling |
| Push approvals, Live Activity, Watch | Operator `Push/*`, `OperatorApprovalsActivity`, `Relay/src/core/apns.ts` |
| Worker: keys, rate limits, OAuth, relay | Toprelay `worker/src/{keys,gcra,oauth,relay}.ts` + Operator `Relay/` |
| Webhook ingress for bots | Operator `AutomationCenter.swift:332+` |
| Bot channel security spec | Toprelay `docs/research/agent-harnesses-2026-11.md` §5 |
| App↔helper IPC, bundled-binary packaging | Toprelay `SocketHTTP.swift`, `Engine.swift`, `build-engine.sh` |
| Onboarding / permissions UI | ezRecord `Onboarding/OnboardingView.swift` |
| Marketing site + llms.txt + launch video | ezRecord `site/`, `videos/` |

**Rename everything:** bundle IDs, app group, keychain access group, MCP port (not 7879), Sparkle feed and key, licence keypair, Keychain service names, `X-TopRelay-*` headers. Keep the shared team ID and notary profile.

## 4. AI, MCP, agents and bots

- **Tools first.** Every feature is a ToolRegistry tool:
  - Read-only: `list_devices`, `get_usage`, `quota_status`, `forecast`, `run_audit`, `explain_finding`, `router_status`.
  - Need confirmation: `pause_device`, `reboot_router`, `set_wifi_password`, `toggle_guest`, `remove_port_mapping`.
  - Start with a **core toolset plus `find_tool`** (ezRecord learned that about 300 tools cost about 95k tokens).
- **In-app chat** uses OperatorLLM. Default model `claude-opus-5-5`. Handle `stop_reason: refusal` and turn on server-side fallbacks, because security questions can trip the cyber classifier. The user brings their own key (Keychain) in v1; the Worker proxy comes with paid plans.
- **MCP:** the running app is the server, over local HTTP on 127.0.0.1 with a passcode. A Claude Code plugin offers skills such as `setup`, `network-report`, `security-audit` and `quota-check`.
- **Background agents:**
  - Daily digest.
  - Usage spike investigation.
  - Weekly security audit.
  - Quota guardian, which acts only under rules the user sets explicitly.
- **Privacy:** a "mask identifiers" setting hashes MACs and hostnames before anything leaves the Mac. Device names are untrusted input, so Shield checks them before they reach the model.
- **Bots** (open decision, §8): the channel layer lives in the Worker, Telegram first (free, big in India), then Slack and Discord. WhatsApp's Business API costs per conversation.
  - Rules: numeric sender IDs, DMs only, pairing codes that expire, read tools only from chat, writes need approval on a paired device.
  - "Chat hub for the user's own bots" means adding an MCP/webhook client side so external agents show up as chat participants.

### On-device AI security (see 09-ai-security.md)

- **Guards:**
  - Qwen3Guard-0.6B (Apache-2.0, Mac, on-device) checks tool outputs and replies.
  - Tiny prompt-injection classifiers (Horizon-Labs, patronus, protectai v2; Apache-2.0, Core ML) screen device names, hostnames and router strings. This is a second line of defence; quoting untrusted strings and requiring confirmation remain the first.
- **Phishing:** urlbert-tiny-v4 (3.7M params, Apache-2.0) labels links as suspicious; it never blocks automatically.
- **Optional offline "explain this finding":** Cisco Foundation-Sec-8B as a Q4 GGUF (~5 GB, Llama 3.1 licence terms), downloaded on request and never bundled.
- **CI:** Snyk agent-scan and Cisco mcp-scanner run on our MCP server in CI.
- **Traffic anomalies:** our own per-device baselines (EWMA / robust z-score); no good open model exists.
- **Archived, don't adopt:** llm-guard, CAI.

### Memory and reports (see 12-reuse-ezpdf.md)

- **Agent memory:** ezPDF MemoryNote plus a `subject` (device MAC) field.
- **Decision log:** ezPDF DocumentEvent.
- **Reports:** ezPDF's HTML→PDF engine (WebSession, PageLayout, Paginator) plus block templates, with Swift Charts embedded and CSV/XLSX export.
- **Delivery:** monthly usage report and weekly security audit, by share sheet or email.

## 4b. Notch "island" (requested 2026-12-02, see 08-notch-ui.md)

- **Compact:** two small sections either side of the notch. Left: live ↓/↑ speed sparkline. Right: quota ring (% of cap, coloured by forecast).
- **Expanded on hover:** today's and this cycle's usage meters, top 3 devices, forecast date, health score, router status.
- **Event pop-outs:**
  - New device (Trust / Block).
  - Usage spike.
  - ISP outage or recovery.
  - AI or MCP approval requests (Approve / Deny, the CodeIsland pattern).
  - Speed test progress.
- **Fallback** on Macs without a notch or on external displays: a top-centre pill (ezRecord PillView pattern).
- **Behaviour:** hides in full screen, respects Reduce Motion.
- **Build:** use DynamicNotchKit (MIT) as the base. Lift window and hover mechanics from NotchDrop, coucou and CodeIsland (MIT). Boring.notch and Atoll are GPL, so take ideas only.
- **Timing:** ships in Phase 1 as the headline visual.

## 4c. Big open-source security tools for lay users (see 11-giant-tools.md)

- **The goal (user, 2026-12-02):** maximum power by reusing the major open-source security tools, made usable by lay users. That is the point of being open source.
- **Tier A (Mac app, no extra hardware):**
  - nuclei
  - osquery
  - LuLu, KnockKnock and BlockBlock (GPL-3)
  - YARA, plus ClamAV as a separate binary
  - nDPI
  - CrowdSec and Maltrail feeds
  - AdGuard Home engine
  - Tailscale/WireGuard for private remote access
  - trivy / osv-scanner
- **Tier B ("Sentinel"):** an optional Raspberry Pi or Docker sensor running AdGuard Home, Suricata, Zeek, ntopng, CrowdSec, Maltrail and (in Expert mode) OpenVAS/Arkime. It gives whole-home packet visibility and per-device usage on any router.
- **nmap:** a separate optional NPSL-licensed plugin over MCP.
- **Every tool is wrapped:** one tap, safe defaults, plain language plus an AI explainer, a fix that needs approval, own network only. Expert mode shows raw output.

## 5. Security features (ranked, all defensive, own network only)

1. Router default-password check and model identification, plus the HIBP Pwned Passwords check (k-anonymity).
2. Open ports on my devices, with plain-language cards (our own TCP connect scanner + recog data).
3. UPnP port-forward audit with one-tap removal.
4. "Am I exposed?" for IPv4 **and IPv6**. Jio gives every device a global address, and the router shows "Firewall Policy: Allow Always". This is the first thing to investigate.
5. Router firmware CVE alerts: CPE → NVD through our backend; CISA KEV (CC0) entries flagged as "actively exploited".
6. Wi-Fi posture (WPA2/WPA3) and evil-twin watch (CoreWLAN).
7. ARP-spoof and DNS-hijack alerts.
8. Rogue DHCP detector (helper).
9. Non-intrusive known-vulnerability scan (nuclei MIT binary + curated templates).
10. TLS and SSH hygiene on devices.
11. Malware and phishing DNS shield (our own `NEDNSProxyProvider`, MIT/CC0 lists fetched at runtime).
12. Family email breach check (HIBP key held on the backend).

## 6. Roadmap

**Phase 0: scaffold (days)**
- Create the Xcode project and local packages.
- Copy OperatorLLM; lift ToolRegistry, AgentServer, Approvals and Keychain; set up the menu bar shell; adapt release.sh.

**Phase 1: v1 "Jio household" (first shippable)**
- Jio AirFiber adapter (**blocked on the login capture**).
- UPnP fallback adapter.
- LAN discovery and device naming.
- Usage accounting: reset handling, billing cycle (cap and start day), forecast, 80% and 100% alerts.
- Menu bar panel and dashboard window (Swift Charts).
- New-device alerts.
- AI chat (bring your own key).
- MCP server and Claude Code plugin.
- Notarized DMG with Sparkle.

**Phase 2: safety + phone**
- Security pack (items 1–7 in §5).
- iOS viewer over CloudKit, with widgets.
- Daily digest agent.
- Telegram bot.
- Licensing.

**Phase 3: more routers + admin**
- Adapters in order of reach: ASUS (asusrouter, Apache-2.0), TP-Link Deco (MIT), Airtel Nokia (MIT), Netgear (pynetgear, MIT), Fritz/TR-064 (fritzconnection, MIT), UniFi (aiounifi, MIT), OpenWrt (nlbwmon, ISC), MikroTik (REST), Sagemcom (MIT).
- Admin actions with approvals.
- Privileged helper (rogue DHCP, pcap).
- Exposure self-scan backend.
- nuclei scan.

**Phase 4: polish + scale**
- DNS shield.
- Push approvals, Live Activity and Watch.
- Slack and Discord bots, plus the bot hub.
- Per-app usage on the Mac (nettop / NStat).
- Speed and outage monitoring (ndt7 or networkQuality).

## 7. Data model notes

- Store the raw counter per (device, interface or session) with its timestamp. Usage per interval = delta. If the new value is lower than the previous one, treat it as a reset (Jio resets on reconnect; `timeConnected` confirms it) and count the new value.
- Wired devices on Jio = WAN total minus the Wi-Fi sum, shown as "Other / wired".
- Device identity is the MAC. Private (rotating) MACs are flagged, and the user can merge them.
- Periods are keyed by billing-cycle start day (the nlbwmon pattern).

## 8. Open decisions (need the user)

1. ~~Bots~~ **Decided 2026-12-02:** "bots" means AI assistants such as Claude, ChatGPT/OpenAI and Grok, reaching our assistant **over MCP**. There are two paths:
   - **Local:** Claude Desktop, Claude Code and Cursor connect to AgentServer on 127.0.0.1 (the ezRecord pattern).
   - **Cloud:** claude.ai, ChatGPT and Grok can't reach localhost. They need a **remote MCP URL with OAuth**, which is what Toprelay does: a Cloudflare Worker + Durable Object relay to the Mac, plus an OAuth provider (`worker/src/oauth.ts`, `spike/oauth`).
     - Remote callers get read tools by default. Writes need approval on the Mac or phone.
     - The relay terminates TLS in the Worker, so this must be disclosed.

   Messenger bots (Telegram and similar) move to later or are dropped.
2. ~~Open or closed source~~ **Decided 2026-12-02: open source.**
   - **Proposed licences:**
     - Mac app and core packages: GPL-3.0-or-later.
     - Backend Worker: AGPL-3.0.
     - iOS viewer: kept free of third-party GPL code, so it can still ship on the App Store.
   - **CLA or DCO:** ask contributors to sign a CLA if we want to keep App Store distribution and dual licensing open.
   - **Now reusable:** boring.notch, Atoll, vnStat (check GPL-2.0-only vs -or-later), NetAlertX, the TP-Link Archer crypto library, Hagezi (can be bundled), LibreSpeed (LGPL), huawei-lte-api, testssl.sh, arp-scan.
   - **Still restricted:**
     - nmap: NPSL is not plain GPL; needs a separate review.
     - Non-commercial-only data: JA4+, Shodan InternetDB, and paid feeds such as URLhaus and Vulners.
3. **Minimum macOS:** the reused packages target macOS 26. Going down to 14 or 15 widens reach but means checking for 26-only APIs (FoundationModels).
4. **Business model:** one-time licence keys (ezRecord) or subscription (Operator). Also: bring-your-own-key only, or a hosted AI plan through the Worker?
5. **Sync:** CloudKit (simple) or Operator's encrypted QR-paired link (more private, about 4k lines). Recommendation: CloudKit first.
6. **Name and bundle ID.**

## 9. Immediate blockers

- ~~Jio login capture~~ **Done 2026-12-02.** The flow is `preLogin {}` → `login {username, password}` (plaintext over HTTPS) → `{token: 32 hex}` → `Authorization: Bearer <token>`, followed by `postLogin` and `getSessionStatus`. On an auth error, the adapter logs in again.
- **Xcode project:** not yet created in the repo.
