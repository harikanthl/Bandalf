// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import SwiftUI

/// Overview: this morning's digest (or a preview built from current data before the first one is sent).
struct DigestCard: View {
    @Environment(DigestCenter.self) private var digest
    @Environment(Monitor.self) private var monitor
    @State private var preview: Digest?

    var body: some View {
        let today = digest.latest.flatMap { Calendar.current.isDateInToday($0.day) ? $0 : nil }
        if let d = today ?? preview {
            Card(title: today == nil ? "Today so far" : "This morning") {
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: d.needsAttention ? "exclamationmark.circle.fill" : "sun.max.fill")
                        .foregroundStyle(d.needsAttention ? Palette.ember : Palette.elven)
                        .font(.title3)
                    VStack(alignment: .leading, spacing: 6) {
                        Text(d.title).font(.headline).foregroundStyle(Palette.ink)
                        if let prose = d.prose {
                            Text(prose).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
                        } else {
                            ForEach(d.points, id: \.self) { p in
                                Text(p).font(.callout).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                }
            }
            .task(id: monitor.lastUpdate) { if today == nil { preview = digest.build() } }
        } else {
            Color.clear.frame(height: 0).task(id: monitor.lastUpdate) { if monitor.lastUpdate != nil { preview = digest.build() } }
        }
    }
}

/// Settings › Daily digest.
struct DigestSettingsCard: View {
    @Environment(DigestCenter.self) private var digest
    @Environment(ChatModel.self) private var chat

    var body: some View {
        @Bindable var digest = digest
        Card(title: "Daily digest") {
            Toggle(isOn: $digest.enabled) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Send a morning summary").foregroundStyle(Palette.ink)
                    Text("Yesterday's data, your plan, new devices and security, as one notification.")
                        .font(.caption).foregroundStyle(Palette.inkMuted)
                }
            }
            .toggleStyle(.switch)
            HStack {
                Picker("At", selection: $digest.hour) {
                    ForEach(5..<13) { h in Text(hourLabel(h)).tag(h) }
                }
                .frame(width: 160)
                .disabled(!digest.enabled)
                Spacer()
                Button(digest.isBuilding ? "Sending…" : "Send now") { Task { await digest.send() } }
                    .buttonStyle(ChipButtonStyle()).disabled(digest.isBuilding)
            }
            Toggle(isOn: $digest.aiProse) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Write it with AI").foregroundStyle(Palette.ink)
                    Text(chat.isReady
                         ? "Uses \(chat.provider.name)\(chat.provider.family == .local ? " on this Mac" : "") (Ask Bandalf's model) to turn the points into a few sentences."
                         : "Pick a model in Ask Bandalf first.")
                        .font(.caption).foregroundStyle(Palette.inkMuted)
                }
            }
            .toggleStyle(.switch)
            .disabled(!chat.isReady)
        }
    }
}
