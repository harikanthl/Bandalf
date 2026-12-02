# Reuse from ezRecord (survey, 2026-12-01)

Root: ~/Projects/ezRecord/ezRecord (Swift 6, macOS 26, MainActor-default, SwiftPM package per subsystem). Plugin repo: ~/Projects/ezrecord-plugins.

## Pattern to copy (the core architecture for datatracker's AI layer)
```
Claude Code ── plugin (.mcp.json → http 127.0.0.1:<port>/mcp, Bearer passcode) ─┐
Claude Desktop ── npx mcp-remote http://127.0.0.1:<port>/mcp/<passcode> ──────────┤
Codex / Cursor / bots ── MCP or POST /tools/<name> ────────────────────────────────┤
In-app chat (OperatorLLM AgentLoop / Foundation Models) ───────────────────────────┤
Nightly agent (built-in or `pi` via MCP) ──────────────────────────────────────────┤
                                                                                   ▼
        AgentServer (NWListener inside running app) → ToolRegistry → AgentTools+*.swift
        confirm tools → AgentApprovals window / chat card
```
The app IS the MCP server (local HTTP, no stdio, no extra process). Every capability is written once as a ToolRegistry tool and used by UI, chat, MCP, HTTP and Shortcuts. The plugin is thin: .mcp.json + sensitive passcode + skills; long recipes live in-app as BuiltInSkills served by `read_skill`.

## Components (ranked)
| # | Path | Use in datatracker |
|---|---|---|
| 1 | Agents/AgentServer.swift | MCP server (Streamable HTTP, 127.0.0.1 only, rejects browser Origin, passcode, remote token for tunnels) |
| 2 | Agents/ToolRegistry.swift, CoreTools.swift | Tool registry with readOnly/confirm/remote flags, toolsets, find_tool, `fromOutside` tracking |
| 3 | Agents/AgentApprovals.swift | Allow/Don't Allow for confirm tools (2-min timeout = deny) |
| 4 | Packages/OperatorLLM | Multi-provider LLM client + streaming AgentLoop (Anthropic, OpenAI, Gemini, OpenRouter, Ollama, Apple on-device) + KeychainService |
| 5 | Agents/ChatModel.swift (+Steering, Attachments) | In-app chat with confirm cards, tool output treated as data |
| 6 | ~/Projects/ezrecord-plugins | Plugin/marketplace template + skills |
| 7 | Agents/ClaudeCodeConnect.swift | One-click plugin install via user's `claude` CLI (passcode via stdin) |
| 8 | Settings/AgentsSettingsView.swift | Setup snippets for ~17 MCP clients |
| 9 | Memory/CreatorBrain.swift, PiRunner.swift, BuiltInSkills, SkillLibrary | Nightly background agents |
| 10 | Agents/Keychain.swift | Keychain wrapper with cache |
| 11 | scripts/release.sh, ExportOptions.plist, docs/release.md, Updates/Updater.swift | Developer ID export, DMG, notarize, Sparkle 2 appcast, R2 upload |
| 12 | License/License.swift, PurchaseView.swift | Offline Ed25519 license keys via Stripe Payment Links (server lives in harikanth.site functions) |
| 13 | App/MenuBar.swift, AppModel.swift | Menu bar scaffolding |
| 14 | Onboarding/OnboardingView.swift | Permission onboarding pattern |
| 15 | Packages/RemoteLink, Companion/ | QR pairing + QUIC Mac↔iPhone link, iOS companion app |
| 16 | site/, marketing/, mascot/, videos/ | Astro site on Workers, agents page + llms.txt, launch video |
| 17 | Intents/ | App Intents / Shortcuts over the same tools |

## Gotchas
- Replace everything ezRecord-specific: bundle IDs, Sparkle feed URL and public key, R2 paths, license endpoints and public key (needs a new keypair), Keychain account names, MCP port 7879 (pick a different port), marketplace name in ClaudeCodeConnect.
- The team ID, signing identity and notary profile can be shared.
- Secrets live in the Keychain and in server env vars. Debug builds write the agent token to Application Support in plaintext.
- release.sh builds arm64 only; Sparkle helpers must be re-signed.
- Conventions: synchronized groups (don't edit pbxproj), Swift 6 with warnings as errors.
- About 300 tools is about 95k tokens, so plan a core toolset plus find_tool from day one.
