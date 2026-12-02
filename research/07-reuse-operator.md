# Reuse from Operator (survey, 2026-12-01)

Root: ~/Projects/Operator. Packages target macOS/iOS/watchOS 26, Swift 6, MainActor default. No LICENSE file (user-owned). Carry the Hermes and yc-software/qm MIT notices if we copy AgentLoop or the memory code.

## Components (ranked)
| # | Path | Use in datatracker |
|---|---|---|
| 1 | Packages/OperatorLLM (AnthropicMessagesClient, AgentLoop, LLMClient, LLMTools, LLMModelCatalog, LLMProvider + AnthropicWireTests) | **Claude client + tool loop.** Raw URLSession + SSE, tool_use/tool_result, cache breakpoints, bounded loop with grace call. Zero-dep SPM package, copied whole. Same package ezRecord already uses. |
| 2 | OperatorLLM/KeychainService.swift, Security/KeychainStore.swift | Keychain (rename the service and access group) |
| 3 | Push/PushRegistrar.swift, OperatorNotificationService, Intents/ApprovalIntents.swift, Security/BiometricAttestor.swift | iOS/Watch Approve/Reject push actions + Face ID attestation |
| 4 | OperatorApprovalsActivity, State/ApprovalActivityCenter.swift | Approvals Live Activity |
| 5 | Relay/ (Workers + DO: apns.ts, queue.ts, device-registry.ts, pairing-agent.ts) | APNs push backend + zero-knowledge store-and-forward relay |
| 6 | Packages/OperatorNetworking + OperatorProtocol | QR pairing, Bonjour, QUIC/TLS with pinning, sealed envelopes. Heavy (~4.3k LOC); use only if we choose LAN sync over CloudKit |
| 7 | OperatorCompanion/OperatorCompanionApp.swift, ContentView.swift, SettingsPanelView (SMAppService.mainApp) | Menu bar + login item patterns |
| 8 | Scripts/notarize-companion.sh, docs/NOTARIZE.md | Notarization/DMG; embeds the Developer ID provisioning profile needed for keychain-access-groups. No Sparkle (ezRecord has it) |
| 9 | website/site/src/lib/billing.ts, api/{checkout,portal,stripe-webhook,entitlement}.ts, EntitlementStore.swift, docs/BILLING.md | Stripe subscription + entitlement polling (alternative to ezRecord's offline license keys) |
| 10 | Packages/OperatorUI, docs/DESIGN_SYSTEM.md | Design system: Sparkline, StatusDot, RiskChip, ApprovalCard, MarkdownText, GlassCard |
| 11 | OperatorCore PolicyEngine, RiskClassifier, ApprovalGrant/Floor/Guardian | Approval policy model ("allow for this session", risk floors) |
| 12 | Sync/PhoneSideWatchBridge, Watch app, OperatorWatchWidgets | Watch + complications |
| 13 | OperatorAdapters/MCPBridgeCore (MCPWire) | NDJSON JSON-RPC framing; approval-gated stdio proxy idea. **Not an MCP server**; ezRecord's AgentServer is the one to use |
| 14 | OperatorCore/CoreLog.swift | os.Logger wrapper |

## Bots
- No Telegram/WhatsApp/Discord/iMessage code, and no outbound Slack.
- Reusable pieces:
  - `OperatorCompanion/AutomationPollingSources.swift:272` SlackWatcher: an inbound polling template.
  - `OperatorCompanion/AutomationCenter.swift:332+`: an authenticated, rate-limited webhook ingress (30 requests/min, 256 KB cap, 404 for unknown IDs). Fits Telegram webhooks.
  - `OperatorCore/Bots/*` (BotEscalationGate, thread compaction, ToolResultPruner) and `docs/BOTS.md`. These are in-app chat personas, not messenger bots, but the patterns fit long chats.

## Missing, must build
Anthropic key-proxy worker · Sparkle (take from ezRecord) · StoreKit (iOS) · CloudKit · SMAppService privileged daemon · LAN scanning · router polling · messenger bots

## Gotchas
- Hard-coded values to rename:
  - Bundle IDs.
  - App group `group.com.harikanthlingutla.operator`.
  - Keychain access group `com.harikanthlingutla.operator.shared`, which appears in many files.
  - The APNS_TOPIC value in `Relay/wrangler.jsonc`.
- Local gitignored secrets exist (notarize-env.sh, provisioning profile, terraform state). Don't copy them.
- The Live Activity attributes and ComplicationSummary are deliberately duplicated and must stay byte-identical.
- Strip the references to Operator docs from code headers when copying.
