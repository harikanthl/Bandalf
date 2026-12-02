# Reuse from ezPDF (survey, 2026-12-02)

Root: ~/Projects/ezPDF (user-owned, no LICENSE file; can relicense as GPL-3.0). Core: Packages/EzPDFCore (macOS 26, Swift 5 mode, so expect Swift 6 fixes). Dependencies are system frameworks only.

| # | Path | Use in Bandalf |
|---|---|---|
| 1 | Operations/EzPDF+Memory.swift (top), MCP/MCPTools.swift `memory` tool, App/Views/HistoryAndMemory.swift | **Agent memory**: JSON notes {id,text,createdAt,source}, deduped, 200 notes × 300 chars, `memorySummary(limit:1500)` injected into the prompt, a get/remember/forget tool, and a no-secrets rule. **Add a `subject` (device MAC) field.** |
| 2 | Same file (bottom): DocumentEvent log, @TaskLocal actor | **Decision/audit log** (JSONL, 2k-line cap) recording which agent or person did what. Pairs with the Toprelay hash-chain idea |
| 3 | Packages/OperatorLLM | Same Claude client + AgentLoop + on-device models. ⚠ Rename the Keychain service `ai.harikanth.ezpdf.apikeys`, or Bandalf would read ezPDF's keys |
| 4 | Convert/{WebSession,PageLayout,Paginator,PagePreset}.swift | **HTML → paginated vector PDF** (offscreen WKWebView, smart page breaks, outline, Letter/A4/Phone) for the monthly usage report and weekly security audit |
| 5 | Templates/{Templates,TemplateRenderer}.swift | Block-based templates → HTML → PDF. Add `.chart(svg)`, `.statTiles` and `.findings` blocks; drop the form fields |
| 6 | Convert/Markdown.swift | Turns the LLM-written narrative into report HTML |
| 7 | Export/{Spreadsheet,ZipWriter}.swift | CSV/XLSX usage export |
| 8 | MCP/{LocalServer,MCPHandler,MCPTools}.swift | Another loopback MCP server: DNS-rebinding host check, Origin refusal, token, `X-…-Token` header for TopRelay, read-only/destructive hints. Compare with ezRecord's AgentServer and pick one |
| 9 | KindleSender (compose email), ReaderView (share) | "Email me the monthly report" |
| 10 | App/Views/Design.swift | Motion tokens (same philosophy as ours) |
| 11 | Decisions/DecisionClient, CommandRouter, AIExtractor.summarize | Cheap structured judgments: classify device type, flag anomalies, on-device summary |

**Not in ezPDF (build ourselves):** charts (use Swift Charts → ImageRenderer → PDF/PNG, marked `.ez-atomic`), a scheduler (NSBackgroundActivityScheduler), and memory compaction.

**Report pipeline:**
1. A scheduled agent gathers stats.
2. AgentLoop writes the narrative, with memorySummary in the prompt.
3. A ReportTemplate is assembled: stat tiles, device table, findings, charts, narrative.
4. WebSession + PageLayout render the PDF, then share or email it.
5. The same HTML is reused in the app and on iOS, and CSV/XLSX export comes from Spreadsheet.

Render on the Mac and sync the PDF to iOS.
