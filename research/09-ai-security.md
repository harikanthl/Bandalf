# 09 — Open-source AI × security components for Bandalf (mid-2025 → Nov 2026)

Researched 2026-12-02. Repo stats come from `gh api`, and weight licenses from Hugging Face API tags (checked today). **Licensing context:** the Mac app/core is planned as GPL-3.0-or-later, with AGPL possible for the backend. Apache-2.0, MIT and BSD code is GPL-3-compatible. Apache-2.0 is **not** compatible with GPL-2.0-only, which matters only if we pull in a GPL-2-only dependency. The iOS viewer should contain no third-party GPL code (App Store terms conflict with GPL), so keep it to Apache/MIT/BSD dependencies. "UNVERIFIED" means I could not confirm it from a primary source.

## Top picks to integrate now

1. **Qwen3Guard-Stream/Gen-0.6B** ([HF](https://huggingface.co/Qwen/Qwen3Guard-Gen-0.6B), weights Apache-2.0, ~0.6–0.75B params, Stream card updated Sep 2026). A small open guard model that runs on a Mac through MLX or llama.cpp. **Use:** score tool outputs and LLM replies before they reach Claude or the user. On-device Mac.
2. **Prompt-injection classifier over untrusted strings** (device names, mDNS/DHCP hostnames, router UI text, UPnP descriptions). Candidates are Apache-2.0 encoders of about 140M params: [Horizon-Labs/prompt-injection-guard-small](https://huggingface.co/Horizon-Labs/prompt-injection-guard-small) (Sep 2026) and [patronus-studio/wolf-defender-prompt-injection-small](https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-small) (Apr 2026), with [protectai/deberta-v3-base-prompt-injection-v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) (184M, Apache-2.0) as the mature baseline. **Use:** convert to Core ML/ONNX and flag or quarantine suspicious names before they enter the prompt. These must sit alongside structural defenses (see Cautions), not replace them. On-device Mac.
3. **Snyk agent-scan** (formerly Invariant mcp-scan, [repo](https://github.com/snyk/agent-scan), Apache-2.0, 3.3k★, pushed 2026-12-01) **and Cisco mcp-scanner** ([repo](https://github.com/cisco-ai-defense/mcp-scanner), Apache-2.0, 1.1k★, active). **Use:** run in CI against our own MCP server to catch tool-description poisoning, toxic flows and over-broad tools. Cisco's YARA engine works offline; its LLM and AI Defense engines are optional. Dev/CI only, not shipped.
4. **Cisco Foundation-Sec-8B family** ([HF org](https://huggingface.co/fdtn-ai)). Base [Foundation-Sec-8B](https://huggingface.co/fdtn-ai/Foundation-Sec-8B) is tagged Apache-2.0. [1.1-8B-Instruct](https://huggingface.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct) (Nov 2025, 64k context) and [8B-Reasoning](https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Reasoning) (Jan 2026) are tagged "other" and built on Llama 3.1, so the **Llama 3.1 Community License applies (inferred)**. Official Q4_K_M GGUFs are about 5 GB. **Use:** an optional "offline mode" that explains nuclei/CVE findings and UPnP or IPv6 exposure in plain language when the user opts out of the cloud. Runs on 16 GB+ Apple Silicon. On-device Mac as an optional download.
5. **NVIDIA NeMo Guardrails** ([repo](https://github.com/NVIDIA-NeMo/Guardrails), Apache-2.0 per LICENSE file, 7.6k★, pushed today) **or** Meta **LlamaFirewall** (in [PurpleLlama](https://github.com/meta-llama/PurpleLlama), active Nov 2026). These are design references for an *AlignmentCheck* step (does this tool call match the user's intent?) and rails around action tools. Both are Python, so we would port the patterns into Swift rather than embed them. Backend or design reference.
6. **IoT Inspector client** ([repo](https://github.com/nyu-mlab/iot-inspector-client), Apache-2.0, pushed Oct 2026) and **Rapid7 Recog** ([repo](https://github.com/rapid7/recog), BSD-2-Clause, pushed Nov 2026). **Use:** Recog's XML fingerprints for mDNS/SSDP/HTTP banners give device identification without ML. IoT Inspector's device-identification approach, including the LLM vendor inference in [arXiv 2510.13817](https://arxiv.org/abs/2510.13817), can be ported. On-device Mac.
7. **Tiny URL/domain classifiers.** [CrabInHoney/urlbert-tiny-v4-phishing-classifier](https://huggingface.co/CrabInHoney/urlbert-tiny-v4-phishing-classifier) has 3.7M params, Apache-2.0, updated Jan 2026. **Use:** score unknown domains that our DNS-blocklist layer does not already cover, as a second signal ("suspicious"), never an automatic block. On-device Mac or iOS (Core ML).
8. **CISA KEV + abuse.ch Feodo/SSLBL.** KEV is US government data; Feodo/SSLBL are CC0 per secondary sources. **Use:** cross-check nuclei CVE hits against KEV to raise priority ("actively exploited"). Backend or Mac.

## 1. Security-specialised open-weight LLMs

| Model | Size | Weights license | Mac on-device | Tasks / our use | Status |
|---|---|---|---|---|---|
| Foundation-Sec-8B (Cisco) | 8B; GGUF Q4 ~5 GB | Apache-2.0 (HF tag) but Llama 3.1 base: treat as Llama terms too | Yes (llama.cpp/MLX, 16 GB) | Base model, not chat. Skip; use the instruct variant | Apr 2025 |
| Foundation-Sec-1.1-8B-Instruct | 8B, 64k ctx | "other": Llama 3.1 Community (inferred) | Yes | Plain-language CVE/finding explanations, log triage | Nov 2025 |
| Foundation-Sec-8B-Reasoning | 8B | "other": Llama 3.1 (inferred) | Yes, slower (reasoning tokens) | Multi-step triage; weaker fit for a menu-bar app | Jan 2026 ([arXiv 2601.21051](https://arxiv.org/abs/2601.21051)) |
| Cisco Antares-350M / 1B | 0.35B / 1B | UNVERIFIED | Yes | Vulnerability *localization in code*. Not relevant | Jul 2026 |
| Trend Micro Llama-Primus-Merged/Reasoning | 8B | MIT tag + Llama 3.1 terms | Yes | Cyber Q&A; benchmark gains are self-reported | Mar 2025, no 2026 update |
| Llama Guard 4 | 12B | Llama 4 Community (gated) | Marginal (about 7 GB at Q4) | Content-safety classification; Qwen3Guard is smaller | Apr 2025, no successor found |
| Qwen3Guard Gen/Stream 0.6B (also 4B/8B) | 0.6B | **Apache-2.0** | Yes, easily | Guard on input and output; Stream variant scores token by token | Updated Sep 2026 |
| IBM Granite Guardian 3.3 | 8B | Apache-2.0 | Yes | Harm, groundedness and function-call hallucination checks | Sep 2025 |
| gpt-oss-safeguard-20b | 21B MoE | Apache-2.0 | Possible on 32 GB+ Macs | Policy-following classifier where you write the policy. Overkill | 2025, card Jan 2026 |
| ShieldGemma 2 | 4B | Gemma terms (use restrictions) | Yes | Image safety. Not relevant | 2025 |

## 2. Small on-device classifiers and datasets

| Item | Size / runtime | License | Our use | Feasibility |
|---|---|---|---|---|
| urlbert-tiny-v4 phishing / v3 malicious-URL (CrabInHoney) | 3.7M, BERT | Apache-2.0 | Second-opinion domain/URL score | Mac + iOS Core ML |
| Project-Bastion/url-phishing-classifier | 82M DistilRoBERTa | Apache-2.0 | Same; brand new (Nov 29 2026, 40 downloads), so unproven | Evaluate only |
| cavalcant/unified-dns-classifier | ONNX, size n/a | MIT | Phishing + DGA from DNS. 0 downloads, created Nov 28 2026. UNVERIFIED quality | Evaluate only |
| DomURLs_BERT | 110M | **No license tag**. Do not use | DGA | Skip |
| Recog fingerprints | XML rules | BSD-2-Clause | Device type and vendor from banners | Mac |
| IoT Inspector client | Python | Apache-2.0 | Device identification logic and hostname heuristics to port | Mac (port) |
| IoTDevID | Python ML | MIT, last push 2022 | Reference only | Skip |
| UNSW-IoTraffic dataset | pcaps/flows, 27 device types | CC BY 4.0 | Train our own DHCP/DNS/SSDP fingerprint model | Training only |
| CIC IoT 2022/2023 datasets | csv/pcap | UNVERIFIED (custom "cite us" terms) | Training only after legal check | Caution |
| Per-device traffic anomalies | n/a | n/a | No compelling 2026 open model found. Use simple per-device seasonal baselines (EWMA/robust z-score, or Isolation Forest in Swift) | Build ourselves |

## 3. Prompt-injection and tool-use guardrails

| Tool | License | Status | Our use |
|---|---|---|---|
| Snyk agent-scan (ex-mcp-scan) | Apache-2.0 | Active, 3.3k★ | CI scan of our MCP server and installed configs |
| Cisco mcp-scanner / skill-scanner / DefenseClaw | Apache-2.0 (all three LICENSE files) | Very active | CI scan with the offline YARA engine. DefenseClaw (0.9k★) is UNVERIFIED for scope |
| Meta PurpleLlama (LlamaFirewall, Prompt Guard 2 22M/86M) | Repo license = Llama 3.2 Community. PG2 weights "other" (Llama 4), gated | Active, no 2026 successor | AlignmentCheck pattern. PG2-22M is usable but carries Llama terms; prefer Apache alternatives |
| NeMo Guardrails | Apache-2.0 | Active | Backend rails or design reference |
| Guardrails AI | Apache-2.0 | Active | Output schema validation on the backend |
| Invariant (policy language) | Apache-2.0 | Last push Jan 2026, absorbed into Snyk | Reference only |
| ProtectAI llm-guard | MIT | **Archived Jul 2026** | Do not adopt. The deberta-v2 model remains usable |
| qualifire prompt-injection-sentinel | "other", gated | n/a | Skip (license unclear) |
| OWASP Top 10 for Agentic Apps 2026 / OWASP MCP Top 10 (beta) | CC BY-SA | Dec 2025 | Threat-model checklist for our MCP tools |

## 4. Defensive AI agents and frameworks

| Item | License | Verdict |
|---|---|---|
| CAI (aliasrobotics) | MIT components + **proprietary "research purposes only"** additions; **archived Aug 2026**; mostly offensive/pentest | **Out of scope / skip** |
| Google CodeMender | Not open source (Gemini Enterprise product) | Skip |
| Google OSV-Scanner | Apache-2.0, 11.7k★ | Backend use: map detected firmware/software versions to OSV vulns |
| Google Timesketch | Apache-2.0 | Enterprise forensic timelines. Skip |
| Google ADK (python) | Apache-2.0 | Not needed; we already have Claude + MCP |
| Maltrail | MIT code, 8.7k★ | Its trail lists aggregate third-party sources with their own terms. Reference for heuristics only |

## 5. Threat-intel feeds and blocklists

| Feed | Commercial use | Note |
|---|---|---|
| CISA KEV | Yes (US gov) | Best for CVE prioritization |
| abuse.ch Feodo Tracker, SSLBL | CC0 per secondary sources (verify) | Botnet C2 IP/cert matching against router connection tables |
| abuse.ch URLhaus / ThreatFox / MalwareBazaar | **Free for non-profit only** per 2026 roundups. Commercial use needs a paid plan (verify) | Flag before shipping a paid tier |
| OpenPhish free, AlienVault OTX free | Personal/research only | Skip for paid builds |
| HaGeZi DNS blocklists | GPL-3.0 | Now compatible with our GPL Mac app. Keep out of the iOS binary (fetch at runtime) |
| xfeeds "clean" tier | MIT aggregator, 1★ | Useful index of commercially-licensed feeds. Immature |

No genuinely new commercially licensed 2026 feed was found.

## Cautions

- **Llama-derived weights** (Foundation-Sec instruct/reasoning, Primus, Prompt Guard 2, Llama Guard 4) carry acceptable-use policies, "Built with Llama" naming/attribution and a 700M-MAU clause. They can be used commercially but are not open source. Ship them as **optional downloads**, not bundled inside the GPL binary, and show their license text. Gemma terms are similar. The Foundation-Sec-8B base "Apache-2.0" tag conflicts with its Llama 3.1 lineage, so apply Llama terms to be safe.
- **Prefer Apache/MIT weights** (Qwen3Guard, Granite Guardian, ProtectAI/Horizon/Patronus classifiers, urlbert-tiny) for anything bundled, and especially anything on iOS.
- **The iOS viewer cannot include third-party GPL code or GPL data files.** That includes HaGeZi lists compiled into the app; fetch them at runtime. Our own code can be licensed however we choose, since we hold the copyright.
- **Size:** 8B models need about 5–6 GB RAM at Q4 and add latency. Keep them opt-in. Sub-200M classifiers are the realistic always-on option.
- **False positives:** the URL/DGA classifiers are hobbyist or brand-new with self-reported metrics. Use them only to *raise* a "suspicious" label, never to auto-block, and benchmark them on our own DNS logs first. Prompt-injection detectors are known to over-fit their test sets ([arXiv 2610.03448](https://arxiv.org/abs/2610.03448)) and can be evaded ([arXiv 2504.11168](https://arxiv.org/abs/2504.11168)).
- **Structural defenses come before classifiers:** wrap device names and router strings as quoted data, cap their length and strip control/Unicode-tag characters (U+E0000 block). Require user confirmation for any MCP action tool (block device, change DNS, router writes). Give the LLM no tool that can exfiltrate data, such as arbitrary HTTP.
- **Out of scope:** CAI and similar offensive or pentest agents, and any intrusive nuclei templates.
- **UNVERIFIED:** Antares license; DefenseClaw scope; CIC dataset terms; abuse.ch commercial terms (secondary sources only); quality of cavalcant/unified-dns-classifier.
