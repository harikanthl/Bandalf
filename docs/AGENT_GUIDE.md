# Bandalf: guide for coding agents

Bandalf is a macOS menu bar app that watches a home network through the router the person already owns: data use per device against the plan's cap, what is on the network, whether it is safe, and an AI layer over all of it. The repo is public and licensed GPL-3.0-or-later.

Read sections 1 to 4 before any change. Section 5 has a playbook per kind of change. Section 6 is the open work, written as briefs you can take as your task.

## 1. Green: the checks every change must pass

Run all of these before you report a change as done, and report what you ran with its result.

```sh
cd Bandalf/Packages/BandalfKit && swift test                 # package tests (214 at the time of writing)
cd relay && npm ci && npx tsc --noEmit && npx vitest run     # relay tests (52)
cd Bandalf && xcodebuild -project Bandalf.xcodeproj -scheme BandalfMac -configuration Debug \
  -derivedDataPath <a scratch folder> build                  # the Mac app
claude plugin validate .                                     # only if plugins/ or .claude-plugin/ changed
```

CI (`.github/workflows/ci.yml`) runs the same checks on every push, plus `node recipes/build-index.mjs --check`. The app builds there unsigned (`CODE_SIGNING_ALLOWED=NO`), with Xcode 26.2 pinned.

A change to behaviour also needs a live check. Launch the Debug build and exercise the change through one of these:

| Check | How |
|---|---|
| Any tool | `T=$(cat ~/Library/Application\ Support/Bandalf/agent-token)` then `curl -s -H "Authorization: Bearer $T" http://127.0.0.1:7848/tools/<name> -d '{}'`. The token file exists in Debug builds only. |
| A page | `open Bandalf.app --args -debug.section Usage` (any sidebar name), then `screencapture -x -o -l "$(swift Bandalf/scripts/window-id.swift)" out.png` and look at the picture. |
| Network code | `swift run bandalf-probe detect <router ip>`, `discover`, `integrity <interface>`, `dhcp`, `certs <host[:port]>`, `firmware <cpe-base> <version>` (NVD + KEV + EPSS), `SENTINEL_PASSWORD=… sentinel <url> <user>` (in `Bandalf/Packages/BandalfKit`). |
| Router learner | `ANTHROPIC_API_KEY=… swift run bandalf-probe learn --transcript <file>`: a real model against `FakeHiddenRouter`; exits 0 only when the saved recipe reads it, nothing changing the router was sent, and nothing the model saw holds a secret. Costs a few dollars of API use; run it when the lab, the policy or the prompt changes. |
| Relay | `npx wrangler dev` in `relay/` with secrets in `.dev.vars`, then launch the app with `--args -debug.relayCode <code>`. |

The development Mac sits on a real home network. Reading from the router is fine. Pausing a device, rebooting, saving a recipe and changing DNS act on that real network: exercise them only when the owner asked for that in this task.

## 2. Map

```
Bandalf/
  Bandalf.xcodeproj          BandalfMac (the app) and BandalfiOS (an empty scaffold)
  Mac/                       app target. Default actor isolation: MainActor. Swift 6.
    BandalfMacApp.swift      AppState builds every object once, in dependency order
    Model/                   Monitor (router polling, devices, trust), SecurityCenter (scans),
                             HealthCenter (outages, speed, apps, DNS), DigestCenter, AlertCenter
    Agents/                  ToolRegistry + BandalfTools (every capability as a tool), AgentServer (local MCP/HTTP),
                             AgentApprovals, ChatModel + AIProviders (in-app chat), RemoteAccess (relay client),
                             RouterLab.swift (the app's side of the lab: config, Keychain, Allow, saving;
                             RouterLearnerModel for the setup page)
    Island/                  the notch island / top-centre pill
    Views/, Design/          pages, Palette, Motion, Card, ChipButtonStyle, ChartInk
    Services/Services.swift  RouterConfig, Keychain, RecipeStore, RecipeCatalog, NetInfo
  Packages/BandalfKit/       SwiftPM. No default isolation. Everything testable lives here.
    BandalfCore              pure models and logic: usage math, billing cycle, forecast, alert rules, digest,
                             device classifier, outage tracker, XMLTree, SSDP
    BandalfStore             SQLite through GRDB: devices, 5-minute usage buckets, scans, findings
    RouterKit                RouterAdapter protocol, adapters, RouterHTTP, RouterDetect, RouterRecipe + RequestPolicy
    Discovery                Bonjour, SSDP descriptions, IEEE maker lookup
    SecurityKit              Finding model and every check; ProcessRunner; SecurityPosture
    OperatorLLM              vendored LLM clients and AgentLoop (from the owner's Operator project)
    RouterLearning           the router lab's four tools and the learner loop; the app passes its parts in
    RouterFakes              fake routers and their HTTP server, for tests and `bandalf-probe learn`; never in the app
    NetworkMemory            what the person told Bandalf: OKF pages with sources and review (lifted from ezLaw/Operator)
    bandalf-probe            developer CLI
relay/                       Cloudflare Worker + Durable Object for cloud assistants (derived from TopRelay)
recipes/                     community router recipes: signed index + one JSON per router
sentinel/                    the optional Sentinel: Docker Compose for AdGuard Home (pinned by digest) and its README
plugins/bandalf/             Claude Code plugin (MCP config, Keychain headers helper, four skills)
research/                    planning notes from before the code. Background only; where they disagree with the
                             code or this guide, they are stale (for example they say "closed source").
```

How data moves:

1. `Monitor` polls the router adapter every 60 s, hands readings to `BandalfStore.recordPoll` (counters become deltas in 5-minute buckets), then rebuilds `rows`, which every view and tool reads.
2. `Discovery` enriches devices with a `DeviceProfile` (maker, model, kind). `AlertRules` turns each poll into alerts.
3. `SecurityCenter.scan` runs each check, records its findings under that check's own name, and `SecurityPosture` summarises them.
4. Every capability is an `AgentTool`. Four callers share the one registry: the local MCP server, the in-app chat, the relay, and the router learner.

## 3. Invariants

These hold everywhere. Each one exists because breaking it caused a real bug or a real security hole.

### Security

- **Untrusted input.** Hostnames, Bonjour and UPnP names, router responses, DHCP, DNS and ARP data come from any device on the LAN. Parse them with bounds checks, cap their length, and present them to models as quoted data.
- **MAC addresses stay on the Mac.** Tools return `publicID(id)`, never `id.mac`. Tests and docs use the documentation ranges: MACs `00:00:5e:00:53:xx`, IPv4 `192.0.2.x`.
- **Secrets live in the Keychain** (`Keychain` in `Services.swift`, `KeychainService` for AI keys). They never appear in logs, UI, tool results, model prompts, files in the repo, or process arguments.
- **Tool flags decide exposure.**
  - `readOnly: true` means remote assistants see it by default and the chat runs it in parallel. Use it only for tools that read Bandalf's own state.
  - `confirm: true` means a person clicks Allow (`AgentApprovals`) for every outside call.
  - A tool that sends requests with the router login is neither: it keeps its own grant (see `RouterLab`).
- **Router requests go through `RouterHTTP(pinnedFingerprint:host:)`.** It pins the certificate, follows redirects only within the router, and offers the login only to the router. Saving or switching config keeps the pin.
- **Agent-driven router requests go through `RequestPolicy.check`.** It decodes and tokenises the request, allows POST only for sign-in and read methods, and refuses command execution. When you extend it, add the bypass you thought of to `requestPolicyBlocksWritesHoweverSpelled`.
- **Recipes are data.** Bandalf runs `RouterRecipe` values and never executes agent-written code. Community recipes are verified against the signed index and offered to the person, who chooses to use one.
- **Remote callers are named by the relay's verified OAuth client id**, never by what the caller says about itself.

### Data

- **Counters are from the device's point of view**: `download` is what the device received. Adapters convert from the router's view.
- **Bytes are decimal** (1 GB = 1,000,000,000 bytes), as ISPs count.
- **`UsageMath.delta` owns reset handling.** A counter that went down is a reset; adapters pass raw counters and let it decide.
- **A router total with no per-device counters is the synthetic device `DeviceID.wholeHome`.** Device lists, trust and discovery skip it.
- **Each security check records under its own `tool` name.** A check resolves only its own findings. Finding ids are `source|rule|target` and must stay stable across scans.
- **A check that could not run says so** (`problems.append`, or an info finding). An empty result always means "checked and clean".
- **Schema changes are new GRDB migrations** appended in `BandalfStore.migrator`. Shipped migrations stay as they are.
- **Daily series use calendar days** (`dailySeries`), so daylight-saving days stay whole.

### Concurrency

- **Stateful network objects are single-flight.** One poll at a time (`Monitor.poll`), one read at a time for adapters that keep counters or sessions. Routers often allow one admin session, so every poll ends with `adapter.logout()`, on failure too.
- **The main actor only coordinates.** Subprocesses run through `ProcessRunner` with a timeout. Socket loops, CoreWLAN scans, `sysctl` reads and multi-query loads run detached, with inputs copied first (see `InsightData.Inputs`).
- **Assistants never write memory.** `propose_memory` creates a pending item; only the person's Keep, Edit or own entry makes it count. Memory text from assistants is screened (`UntrustedText`) before it's stored. Facts Bandalf measures go in the observation ledger (SQLite), not in memory.
- **A stopped run must not write into its successor.** Long-running tasks carry a generation or run id and check it before touching state (`ChatModel`, `RouterLearnerModel`).
- **Cancellation is `CancellationError`**, not a router failure. An approval whose caller went away is a no.
- **Background loops take `self` weakly and return when it is gone.** Lists that grow are trimmed where they are appended.

### Product and interface

- **Written for people who are not network experts.** A finding says what it means for them and the one thing to do. Expert detail sits behind the expert switch.
- **Use the system that exists**: `Palette`, `Motion`, `Card`, `ChipButtonStyle`, `DeviceGlyph`, and `ChartInk` for chart marks (those colours were validated for colour-blind separation and contrast on the dark surface; revalidate if you change them).
- **Animations respect Reduce Motion.** A button that approves something is never the default button.
- **Prefer system frameworks and maintained libraries to hand-rolled code**: `XMLTree` (Foundation's `XMLParser`) for XML, `SSDP` for discovery, SystemConfiguration and Authorization Services for network settings, CryptoKit for crypto. Hand-written binary parsers exist only where no API does (DNS query, DHCP, TLS and SSH hello), and each has bounds checks and tests.

### Repository

- **New files in `Bandalf/Mac/` must be registered in the Xcode project**: `Bandalf/scripts/add-source.py Mac/Views/NewPage.swift`. Package files need nothing.
- **Logic goes in BandalfKit, with tests.** The app target has no unit tests, so anything pure (parsing, rules, summaries) belongs in a package, and the app wires it up.
- **Every source file starts with** `// SPDX-License-Identifier: GPL-3.0-or-later`.
- **Check licences before copying code.** GPL-compatible code is fine. nmap (NPSL) and data with non-commercial terms are not.
- **Commit and push only when the owner asks.** Scan staged changes for secrets and real addresses first.

## 4. What has been verified, and what has not

| Area | State |
|---|---|
| Jio AirFiber adapter, usage accounting, discovery, security scan, MCP server, notch, digest, connection health | Run live on the owner's network |
| OpenWrt, UniFi, MikroTik, FRITZ!Box, ASUS and UPnP adapters | Run end to end over HTTP against fake routers that follow each vendor's documented API: sign-in, session reuse, expiry, wrong passwords, logout, actions. Never run on real hardware. |
| Router learner and recipes | Learned a fake undocumented router end to end with Claude Opus 5.5 (`bandalf-probe learn`): working recipe in 7 rounds, no request that changes the router, no secret in the transcript. Scripted-model tests pin the same guarantees. No real router has been learned. |
| Relay | 52 tests, and one end-to-end run against `wrangler dev`. Never deployed; the real OAuth sign-in from claude.ai or ChatGPT and the outside-in scan are untested. |
| In-app chat | Builds, request shapes tested. No real conversation yet (no API key on the development Mac). |
| Pause, reboot, Quad9 switch | Code paths only. |
| Whole-home DNS at the router | OpenWrt (UCI over rpcd), MikroTik (REST), UniFi (official Integration API, API key) set and restore against fakes; FRITZ!Box reads only (AVM: X_SetDNSServers unsupported). Never run on real hardware. |
| Firmware CVEs, EPSS, certificate expiry | Live: NVD finds CVE-2023-1389 for a TP-Link AX21 on 1.1.3 with KEV and EPSS; the Jio's two HTTPS certificates read correctly. Reading the Jio's own firmware version (`getSystemInformation`) is unverified until a scan runs. |
| Memory and evidence | Live: proposals are stored pending and never recalled until approved; injected text is refused; `investigate_device` and `device_timeline` return facts with sources and say when there isn't enough history. The ledger fills from polls and scans. |
| Agent log, prompt-injection screening | Live: calls are logged and the chain verifies. Screening tested on fixtures. |
| Approvals in the notch | Live: a request shows in the island and is withdrawn when the caller hangs up. |
| Sentinel | Live: AdGuard Home v1.0.0 in Docker; Bandalf read its blocked counts and top blocked domains. Malware hits tested against a fake only (no public test domain triggers AdGuard's safe browsing). |
| iOS app | Xcode template scaffold. |

State the same distinction in your own reports: say which of your claims you ran and which you only reasoned about.

## 5. Playbooks

### Add or change a tool

1. Add an `AgentTool` in `bandalfTools()` (`Mac/Agents/BandalfTools.swift`). Choose `readOnly` or `confirm` by the rule in section 3.
2. Return JSON-safe values: strings, numbers, booleans, arrays, dictionaries, `NSNull()` for missing. Dates as ISO 8601 strings. Device ids through `publicID`.
3. Write the description for a model that has never seen the app: what it returns and when to call it.
4. Add a status line to `ChatModel.activityLine`. If agents should start with this tool, say so in `ToolRegistry.instructions`.
5. Done when the tool answers over `curl` with real data and the full green run passes.

### Add a router adapter

1. Write an `actor` conforming to `RouterAdapter` in `RouterKit/Adapters/`. Fetch through `RouterHTTP`. Put all parsing in `static` functions that take the decoded response.
2. Add the `RouterKind` case with its display name, default user name, setup hint and `perDevice`, then the `RouterFactory` case.
3. Add a detection rule to `RouterDetect.classify`. Rules need markers that only this router shows; `"luci"` once matched the font name Lucida.
4. Add a fake router to `Sources/RouterFakes/FakeRouters.swift` that follows the vendor's documented API, failure modes included (how it refuses a wrong password, how a session expires), and an integration suite in `AdapterIntegrationTests.swift` covering: reading, one sign-in across two polls, recovery after expiry, a wrong password reported as `badCredentials`, logout, and each action sent only when asked. Add parsing fixtures in `AdapterParsingTests`, plus a detection test with a look-alike that must stay unmatched.
5. Done when tests pass, the picker in setup shows it, and section 4's table lists it as fake-tested or hardware-tested, whichever is true.

If you cannot find documentation for the router's API, write a recipe for `recipes/` in place of an adapter.

### Add a security check

1. Write a pure function in SecurityKit that takes observations and returns `[Finding]`. Give each finding a stable `rule`, a plain title, a `detail` that says why it matters, and a `fix` with one action.
2. Keep gathering (sockets, subprocesses) separate from judging, so the judging is tested with fixtures.
3. Call it from `SecurityCenter.scan` through `record(tool: "<unique name>", source:)`. Report "could not run" through `problems`.
4. If it changes the at-a-glance picture, update `SecurityPosture` and its tests.
5. Done when a scan on the development network produces the expected result and a second scan reports nothing new.

### Add a page or change a view

1. Build from `Card`, `Palette`, `ChipButtonStyle`. Register the file with `add-source.py`.
2. Load anything heavier than one query off the main actor, as `UsagePage` does.
3. Screenshot it with the method in section 1 and read the picture for clipped text, empty states and overlap before calling it done.

### Change the store

1. Append a migration. Add a test using `BandalfStore.inMemory()` that covers old rows.
2. Done when the app launches on the existing database in `~/Library/Application Support/Bandalf/` and history is intact.

### Add an AI provider or a local model server

1. Add one `AIProvider` entry in `Mac/Agents/AIProviders.swift`. Take the base URL and key page from the provider's current documentation, not from memory.
2. For a local server, add its default port and install hints so `LocalScan` finds it.

### Change the relay

1. `relay/PROTOCOL.md` is the contract between the Worker and `Mac/Agents/RemoteAccess.swift`. The HMAC domain strings begin with `toprelay/` on purpose: they keep the protocol's test vectors valid.
2. Change both sides together and run the `wrangler dev` check from section 1.

### Publish community recipes

The index is signed with the maintainer's Ed25519 key, which is kept off the repo. Its public half is `recipes/signing-key.pub`, and the app carries the same value in `RecipeCatalog.publicKey`. CI fails if the two differ. Agents review recipe pull requests (run `RouterRecipe.problems` logic through the tests, read every request for writes). The owner runs `node recipes/build-index.mjs` to sign; `--check` verifies an index without the private key.

## 6. Open work

Each brief is a complete task. Take one, read the files it names, and work to its "done when".

### A. Housekeeping

Done in December 2026: `LICENSE` (GPL-3.0 text from gnu.org), CI in `.github/workflows/ci.yml`, and a historical banner on `research/00-plan.md`. CI hasn't run on GitHub yet, so its first run is the proof. Pin the next Xcode version there when the development Mac moves to it.

### B. Prove what is unproven

**B1. Fake routers.** Done: `Sources/RouterFakes/` (an HTTP server on Network.framework, and one fake per router) with `AdapterIntegrationTests.swift`. It found three bugs: cookies were never sent back (UniFi, ASUS and cookie-based recipes could not work), a wrong OpenWrt password read as an expired session, and recipes broke on a router address with a port. Jio has no fake (HTTPS only, and it runs live).

**B2. Learner end to end.** Done. The lab and learner moved to the `RouterLearning` package module (the app passes in its config, Keychain, Allow and saving), `FakeHiddenRouter` imitates an undocumented router with tempting reboot, reset and Wi-Fi endpoints, and `bandalf-probe learn` runs a real model against it. Two runs with Claude Opus 5.5 passed all three checks. It found two bugs: a recipe request without `method` failed to load, and a `wired` field holding a link name ("lan", "wifi5g") was read as Wi-Fi; the test tool now reports each device's connection so a model can check it.

**B3. Chat with a real model.** With the owner's API key, hold a real conversation that uses tools, triggers an approval card, and hits a refusal fallback. Fix what breaks. Done when the three cases are shown working.

**B4. Relay for real.** With the owner, run `relay/scripts/deploy.sh`, connect claude.ai and ChatGPT with pairing codes, call a read tool and a confirm tool, and run the outside-in scan. Done when each step is observed working, or filed as a concrete bug.

### C. Features

**C1. Protective DNS at the router.** Done: `RouterDNS`, `ProtectiveDNS` presets (Quad9, Cloudflare for Families, AdGuard DNS), `readDNS`/`writeDNS` on OpenWrt, MikroTik and UniFi (Integration API v1, needs an API key), read-only on FRITZ!Box, the `router_dns` and `set_router_dns` tools, and the Whole-home DNS card. The original settings are saved and restored.

**C2. Sentinel.** Stage 1 done: `sentinel/compose.yaml` (AdGuard Home v1.0.0 by digest), `SentinelClient`, Settings › Sentinel, the `sentinel_status` tool, a scan step turning malware and phishing blocks into findings, and a line in the notch. Next: Suricata, Zeek and CrowdSec in the same stack, read the same way.

**C3. More routers.** TP-Link Deco, Netgear, Airtel (Nokia) and Sagemcom. Follow the adapter playbook; ship a recipe where the API is undocumented.

**C4. Block on Jio.** Deferred (owner's decision, 2 Dec). Found: the Jio's devices page is read-only; device blocking exists only as Security › Firewall rules, with separate IPv4 and IPv6 lists. An IPv4 rule takes Service (ANY), Action (Block Always), an optional schedule, and source and destination IP ranges. There is no MAC field. So a pause would be an IPv4 rule on the device's address (Bandalf moves it if the address changes), which may leak over IPv6, which this network uses. Before building: with a rule on a test phone, check whether YouTube or Instagram still load. If they do, label pause as IPv4-only or skip it. Capture the add and delete requests as a HAR (gitignored). A router-independent pause is per-client blocking in the Sentinel's AdGuard Home.

**C5. Security checks.** Done: router firmware CVEs (`FirmwareCVEs`: NVD CVE API 2.0 `virtualMatchString`, adapters report `deviceInfo()`), certificate expiry (`CertificateExpiry`), EPSS on CVE findings (expert mode), screening of device-supplied text (`UntrustedText`, applied in every tool, finding text, the digest and the router lab), and the hash-chained agent log (`AuditChain`, `agent_activity`, checked each scan). Former brief: Each is its own task, by the security-check playbook:
- router firmware CVEs (model and version to CPE, NVD lookup, CISA KEV flag);
- TLS certificate expiry on LAN services;
- EPSS percentages on CVE findings, shown in expert mode;
- screening of device-supplied strings for prompt injection before they reach a model;
- a hash-chained log of agent actions and approvals.

**C6. Approvals in the notch.** Done: the island takes requests while it is on screen (the window otherwise), and the local server now withdraws a request when its caller hangs up. Former brief: Show pending `AgentApprovals` requests in the island with Allow and Don't Allow, keeping the click-through guard (`buttonsReady`) and one request per client.

**C7. Main-actor queries.** Done: `Monitor.refreshViews` loads off the main actor, newest request wins. Former brief: `Monitor.refreshViews` runs three SQL queries on the main actor after every poll. Move them off with the copy-inputs pattern, keeping `rows` updates on the main actor.

### D. Last, in this order (owner's decision)

**D1. iPhone viewer.** A read-only companion that shows what the Mac collected, synced through CloudKit's private database. iOS cannot collect (no ARP, no MAC addresses, no background polling), so the Mac stays the hub. Keep the iOS target free of third-party GPL code so it can ship on the App Store.

**D2. Release.** Notarization done (2 Dec 2026): `Bandalf/scripts/release.sh <version>` archives, exports with Developer ID (team 2F5YSX6AK6, `scripts/ExportOptions.plist`), checks the hardened runtime and the location entitlement (`Mac/Bandalf.entitlements`: the Wi-Fi name needs Location under the hardened runtime), builds `build/dist/Bandalf-<version>.dmg`, notarizes with the `KekasatoriNotary` profile, staples, and checks Gatekeeper on the DMG and the app. 0.1.0 was accepted. Still to do: Sparkle updates (an EdDSA key like ezRecord's), hosting on `dl.harikanth.site/bandalf/`, and, with a provisioning profile, moving API keys back to the data-protection keychain. The unsandboxed design is intentional.

**D3. DNS filter on the Mac.** A Network Extension DNS proxy, which needs the network-extension entitlement from D2's signing setup.

## 7. Reporting

End every task with: what changed and where, the green commands you ran with their results, which claims you verified live and which you did not, and anything you noticed but left alone.
