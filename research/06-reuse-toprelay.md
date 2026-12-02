# Reuse from Toprelay (survey, 2026-12-01)

TopRelay exposes local MCP/HTTP apps to cloud AI bots (claude.ai, ChatGPT) via a Cloudflare Worker + Durable Object in the user's own CF account. Go daemon (`agent/`), Swift package (`TopRelayKit/`), SwiftUI menu bar app (`TopRelay/`). License Apache-2.0 (user's own).

Not in TopRelay: Claude client / agent loop / chat UI (planned), iOS app or pairing, Keychain Swift wrapper, notifications, notarization scripts, **chat-bot integrations (Telegram/WhatsApp/Slack/Discord) — none**. Those live mostly in Operator (OperatorLLM, OperatorNetworking).

## Components (ranked)
| # | Path | Use in datatracker |
|---|---|---|
| 1 | TopRelay/TopRelay/{TopRelayApp, App/AppModel, Views/MenuBarView, MainWindow, Design/Components}.swift | Menu bar scaffold (Swift 6, macOS 14, LSUIElement, unsandboxed, hardened runtime) |
| 2 | Engine/Engine.swift, scripts/build-engine.sh | Bundled helper binary pattern (+ universal build, codesign for notarization) — e.g. nuclei |
| 3 | TopRelayKit SocketHTTP.swift | HTTP over Unix socket: app ↔ privileged helper IPC |
| 4 | agent/internal/mcpproxy, stdiobridge | MCP JSON-RPC/SSE design reference; tool allow/deny |
| 5 | agent/internal/pins | Tool-definition hashing (rug-pull guard) |
| 6 | agent/internal/shield, redact | Secret & prompt-injection regexes → port to Swift; scrub data before sending to Claude, scan device names |
| 7 | agent/internal/calllog (+keys) | Tamper-evident hash-chained audit log of agent actions/approvals → port to CryptoKit |
| 8 | docs/verifiers/Verify.swift | HMAC request signing (app↔helper, app↔worker) |
| 10 | worker/src/{keys,gcra,oauth,relay}.ts | Backend worker: bearer keys, GCRA rate limit, OAuth provider, WS relay DO → Anthropic key proxy + licensing + bot webhooks |
| 12 | agent/internal/daemon | launchd install reference |
| 13 | .github/workflows/ci.yml | CI structure |
| 14 | docs/research/{apple-networking-2026-11, agent-harnesses-2026-11, algorithms-for-linking-2026-10}.md, docs/protocol.md | SMAppService/XPC/Bonjour/App Attest research; agent loop/approval design; Noise/CPace pairing |

## Bot security spec to adopt (agent-harnesses-2026-11.md §5)
Numeric sender IDs, exact match, empty = deny · DMs only · pairing codes expire in 1 h with lockout · channel messages can only run read tools; writes need approval on a paired device · Ed25519-signed commands from paired devices · tool output wrapped in boundary markers.

## Gotchas
- Rewrite: the hard-coded Go module path, keyring service name, config dir, `X-TopRelay-*` headers and HMAC domain string. Team ID and bundle ID are in pbxproj.
- The engine is Go. Port components 5–8 to Swift unless we accept a Go toolchain in the build.
- The relay terminates TLS in the Worker, so it is not end-to-end encrypted. Don't use it as-is for private network data; use Noise pairing or CloudKit.
- Operator has no LICENSE file. Carry the Hermes and yc-software/qm MIT notices if we copy AgentLoop or the memory code.
