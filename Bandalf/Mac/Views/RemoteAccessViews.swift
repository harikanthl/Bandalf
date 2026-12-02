// SPDX-License-Identifier: GPL-3.0-or-later
import AppKit
import SwiftUI

/// Settings › Remote access: claude.ai, ChatGPT, Grok and other cloud assistants, through your own relay.
struct RemoteAccessCard: View {
    @Environment(RemoteAccess.self) private var remote
    @State private var code = ""
    @State private var error: String?
    @State private var copied = false
    @State private var revoked: Int?

    var body: some View {
        @Bindable var remote = remote
        Card(title: "Remote access (claude.ai, ChatGPT, Grok…)") {
            Text("Cloud assistants can't reach this Mac directly. Your own relay on Cloudflare (free tier) passes their requests to Bandalf over one connection this Mac opens. They sign in with a one-time code from here.")
                .font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)

            if !remote.isSetUp {
                VStack(alignment: .leading, spacing: 6) {
                    Text("1. In Terminal, from the Bandalf repo: `relay/scripts/deploy.sh` (needs a free Cloudflare account; it asks you to log in).")
                    Text("2. Paste the connection code it prints:")
                }
                .font(.callout).foregroundStyle(Palette.ink).textSelection(.enabled)
                HStack {
                    SecureField("bandalf-relay:…", text: $code).textFieldStyle(.roundedBorder)
                    Button("Connect") {
                        error = remote.importConnectionCode(code)
                        if error == nil { code = ""; remote.enabled = true }
                    }
                    .buttonStyle(ChipButtonStyle(prominent: true)).disabled(code.isEmpty)
                }
            } else {
                Toggle(isOn: $remote.enabled) {
                    HStack(spacing: 8) {
                        Circle().fill(dotColor).frame(width: 8, height: 8)
                        Text(stateText).foregroundStyle(Palette.ink)
                    }
                }
                .toggleStyle(.switch)

                LabeledContent("Assistant address") {
                    HStack {
                        Text(remote.mcpURL).font(.callout.monospaced()).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                        Button(copied ? "Copied" : "Copy") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(remote.mcpURL, forType: .string)
                            copied = true
                        }
                        .buttonStyle(ChipButtonStyle())
                    }
                }
                Text("Add it as a custom connector: claude.ai › Settings › Connectors · ChatGPT › Settings › Connectors (developer mode) · Grok and others that take a remote MCP URL. When it asks to sign in, use a code from below.")
                    .font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 12) {
                    if let p = remote.pairing, p.expires > .now {
                        Text(p.code).font(.title3.monospaced().weight(.semibold)).foregroundStyle(Palette.ink).textSelection(.enabled)
                        TimelineView(.periodic(from: .now, by: 1)) { ctx in
                            let left = max(0, Int(p.expires.timeIntervalSince(ctx.date)))
                            Text("works once, for \(left / 60):\(String(format: "%02d", left % 60))").font(.caption).foregroundStyle(Palette.inkFaint)
                        }
                    }
                    Spacer()
                    Button("Connect an assistant") { Task { error = await remote.makePairingCode() } }
                        .buttonStyle(ChipButtonStyle(prominent: true)).disabled(remote.state != .connected)
                }

                Toggle(isOn: $remote.allowActions) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Let them ask for scans and renames").foregroundStyle(Palette.ink)
                        Text("Off: remote assistants can only read. On: they can ask, and each request waits for Allow on this Mac.")
                            .font(.caption).foregroundStyle(Palette.inkMuted)
                    }
                }
                .toggleStyle(.switch)

                if !remote.activity.isEmpty {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Recent").font(.caption.weight(.semibold)).foregroundStyle(Palette.inkMuted)
                        ForEach(remote.activity.prefix(5)) { a in
                            Text("\(a.date.formatted(date: .omitted, time: .shortened)) · \(a.client) · \(a.summary)")
                                .font(.caption.monospaced()).foregroundStyle(Palette.inkFaint)
                        }
                    }
                }
                HStack {
                    Text("Today: \(remote.status.requestsToday) requests").font(.caption).foregroundStyle(Palette.inkFaint)
                    Spacer()
                    Button("Sign out all assistants") { Task { revoked = await remote.revokeAll() } }.buttonStyle(ChipButtonStyle())
                    Button("Forget relay") { remote.forget() }.buttonStyle(ChipButtonStyle())
                }
                if let revoked { Text("Signed out \(revoked) assistant\(revoked == 1 ? "" : "s").").font(.caption).foregroundStyle(Palette.inkMuted) }
                Text("Privacy: requests are decrypted inside your own Cloudflare Worker on their way to this Mac, so they're readable in your Cloudflare account (not by Bandalf's authors). MAC addresses are never sent.")
                    .font(.caption).foregroundStyle(Palette.inkFaint).fixedSize(horizontal: false, vertical: true)
            }
            if let error { Text(error).font(.caption).foregroundStyle(Palette.mordor) }
        }
        .task { await remote.refreshStatus() }
    }

    private var dotColor: Color {
        switch remote.state {
        case .connected: Palette.elven
        case .connecting: Palette.ember
        case .failed: Palette.mordor
        default: Palette.inkFaint
        }
    }

    private var stateText: String {
        switch remote.state {
        case .off: "Off"
        case .notSetUp: "Not set up"
        case .connecting: "Connecting to your relay…"
        case .connected: "Connected: assistants can reach Bandalf"
        case .failed(let why): why
        }
    }
}
