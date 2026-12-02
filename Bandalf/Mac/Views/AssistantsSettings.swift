// SPDX-License-Identifier: GPL-3.0-or-later
import AppKit
import SwiftUI

/// Settings › AI assistants: turn the MCP server on or off, copy the setup for each kind of assistant, see what they did.
struct AssistantsCard: View {
    @Environment(AgentServer.self) private var server
    @State private var copied: String?
    @State private var confirmNewPasscode = false

    private struct Client: Identifiable {
        let id: String
        let name: String
        let hint: String
        let snippet: () -> String
    }

    private var clients: [Client] {
        [
            Client(id: "claude-plugin", name: "Claude Code plugin", hint: "Adds Bandalf's tools and /bandalf: skills. Reads the passcode from your Keychain.") {
                "claude plugin marketplace add harikanthl/Bandalf && claude plugin install bandalf@bandalf"
            },
            Client(id: "claude-code", name: "Claude Code (tools only)", hint: "Run this in Terminal.") {
                "claude mcp add --transport http bandalf \(AgentServer.mcpURL)"
            },
            Client(id: "claude-desktop", name: "Claude Desktop", hint: "Add to claude_desktop_config.json (needs Node).") {
                """
                {"mcpServers": {"bandalf": {"command": "npx", "args": ["-y", "mcp-remote", "\(AgentServer.mcpURL)"]}}}
                """
            },
            Client(id: "codex", name: "OpenAI Codex CLI", hint: "Run this in Terminal.") {
                "codex mcp add bandalf --url \(AgentServer.mcpURL)"
            },
            Client(id: "gemini", name: "Google Gemini CLI", hint: "Run this in Terminal.") {
                "gemini mcp add --transport http bandalf \(AgentServer.mcpURL)"
            },
            Client(id: "vscode", name: "VS Code (Copilot)", hint: "Run this in Terminal.") {
                #"code --add-mcp '{"name":"bandalf","type":"http","url":"\#(AgentServer.mcpURL)"}'"#
            },
            Client(id: "cursor", name: "Cursor", hint: "Add to ~/.cursor/mcp.json.") {
                #"{"mcpServers": {"bandalf": {"url": "\#(AgentServer.mcpURL)"}}}"#
            },
            Client(id: "windsurf", name: "Windsurf", hint: "Add to ~/.codeium/windsurf/mcp_config.json.") {
                #"{"mcpServers": {"bandalf": {"serverUrl": "\#(AgentServer.mcpURL)"}}}"#
            },
            Client(id: "lmstudio", name: "LM Studio (local models)", hint: "Add in LM Studio › Program › Edit mcp.json.") {
                #"{"mcpServers": {"bandalf": {"url": "\#(AgentServer.mcpURL)"}}}"#
            },
            Client(id: "opencode", name: "OpenCode", hint: "Add to opencode.json.") {
                #"{"mcp": {"bandalf": {"type": "remote", "url": "\#(AgentServer.mcpURL)"}}}"#
            },
            Client(id: "other", name: "Any other MCP client", hint: "Zed, Cline, Continue, Goose, Jan… anything that takes an HTTP MCP address.") {
                AgentServer.mcpURL
            },
            Client(id: "bots", name: "Function-calling bots", hint: "OpenAI-style tool list; call POST /tools/<name>.") {
                "curl -H 'Authorization: Bearer \(AgentServer.token)' \(AgentServer.baseURL)/tools/openai"
            },
        ]
    }

    var body: some View {
        @Bindable var server = server
        Card(title: "AI assistants") {
            Toggle(isOn: $server.isEnabled) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Let AI assistants on this Mac use Bandalf").foregroundStyle(Palette.ink)
                    Text("Claude, ChatGPT and others can read your usage and security findings over MCP. Scans and renames ask you first.")
                        .font(.caption).foregroundStyle(Palette.inkMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .toggleStyle(.switch)

            HStack(spacing: 8) {
                Circle().fill(statusColor).frame(width: 7, height: 7)
                Text(statusText).font(.caption).foregroundStyle(Palette.inkMuted)
                    .lineLimit(2).fixedSize(horizontal: false, vertical: true)
            }

            if server.isEnabled {
                VStack(spacing: 8) {
                    ForEach(clients) { client in
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(client.name).font(.callout.weight(.medium)).foregroundStyle(Palette.ink).lineLimit(1)
                                Text(client.hint).font(.caption).foregroundStyle(Palette.inkFaint)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer(minLength: 8)
                            Button(copied == client.id ? "Copied" : "Copy") { copy(client) }
                                .buttonStyle(ChipButtonStyle(prominent: copied == client.id))
                        }
                        .padding(.vertical, 2)
                    }
                }

                Text("The address includes a passcode, so only assistants you set up can connect. Treat it like a password.")
                    .font(.caption).foregroundStyle(Palette.inkFaint)
                    .fixedSize(horizontal: false, vertical: true)
                Button("New passcode…") { confirmNewPasscode = true }
                    .buttonStyle(ChipButtonStyle())
                    .confirmationDialog("Make a new passcode?", isPresented: $confirmNewPasscode) {
                        Button("New passcode", role: .destructive) { AgentServer.newToken() }
                    } message: {
                        Text("Assistants set up with the old address stop working until you copy the new one into them.")
                    }

                if !server.activity.isEmpty {
                    Divider().overlay(Palette.hairline)
                    Text("RECENT").font(.caption2.weight(.semibold)).tracking(1).foregroundStyle(Palette.inkFaint)
                    ForEach(server.activity.prefix(6)) { a in
                        HStack(spacing: 8) {
                            Image(systemName: a.ok ? "checkmark.circle" : "xmark.circle")
                                .foregroundStyle(a.ok ? Palette.elven : Palette.ember)
                            Text(a.tool).font(.caption.monospaced()).foregroundStyle(Palette.ink).lineLimit(1).fixedSize()
                            Text(a.client).font(.caption).foregroundStyle(Palette.inkFaint).lineLimit(1).truncationMode(.tail)
                            Spacer(minLength: 4)
                            Text(a.date, style: .relative).font(.caption).foregroundStyle(Palette.inkFaint).lineLimit(1).fixedSize()
                        }
                    }
                }
            }
        }
    }

    private var statusColor: Color {
        if !server.isEnabled { return Palette.inkFaint }
        return server.isRunning ? Palette.elven : Palette.ember
    }

    private var statusText: String {
        if !server.isEnabled { return "Off" }
        if let error = server.error { return error }
        return server.isRunning ? "Listening on this Mac only (127.0.0.1:\(AgentServer.port))" : "Starting…"
    }

    private func copy(_ client: Client) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(client.snippet(), forType: .string)
        withAnimation(Motion.outFast) { copied = client.id }
        Task {
            try? await Task.sleep(for: .seconds(2))
            if copied == client.id { withAnimation(Motion.outFast) { copied = nil } }
        }
    }
}
