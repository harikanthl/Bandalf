// SPDX-License-Identifier: GPL-3.0-or-later
import NetworkMemory
import SwiftUI

/// What Bandalf remembers: suggestions waiting for the person, and the memories assistants may use. Each shows
/// where it came from. The files themselves are OKF Markdown pages in a folder the person can open.
struct MemoryPage: View {
    @Environment(MemoryCenter.self) private var memory
    @Environment(Monitor.self) private var monitor
    @State private var newText = ""
    @State private var newKind: MemoryKind = .fact
    @State private var newDevice: String = "home"
    @State private var editing: UUID?
    @State private var editText = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .firstTextBaseline) {
                    Text("Memory").font(.largeTitle.weight(.semibold)).foregroundStyle(Palette.ink)
                    Spacer()
                    if let folder = memory.folder {
                        Button("Show files") { NSWorkspace.shared.activateFileViewerSelecting([folder]) }.buttonStyle(ChipButtonStyle())
                    }
                }
                Text("What Bandalf and the assistants you connect know beyond what they measure: facts about your devices, how you want things, and what fixed what. Assistants can only suggest memories; nothing is used until you approve it.")
                    .font(.callout).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
                if let e = memory.lastError { Text(e).font(.caption).foregroundStyle(Palette.ember) }

                if !memory.pending.isEmpty {
                    Card(title: "Suggestions waiting for you (\(memory.pending.count))") {
                        ForEach(memory.pending) { m in
                            row(m) {
                                Button("Don't keep") { memory.reject(m.id) }.buttonStyle(ChipButtonStyle())
                                Button("Keep") { memory.approve(m.id) }.buttonStyle(ChipButtonStyle(prominent: true))
                            }
                        }
                    }
                }

                Card(title: "Add a memory") {
                    TextField("e.g. The PS5 is my son's, and downloads at night are game updates", text: $newText, axis: .vertical)
                        .textFieldStyle(.roundedBorder).lineLimit(1...3)
                    HStack {
                        Picker("Kind", selection: $newKind) {
                            Text("Fact").tag(MemoryKind.fact)
                            Text("Preference").tag(MemoryKind.preference)
                            Text("What fixed what").tag(MemoryKind.lesson)
                        }
                        .labelsHidden().frame(maxWidth: 170)
                        Picker("About", selection: $newDevice) {
                            Text("The whole home").tag("home")
                            ForEach(monitor.rows) { r in Text(r.name).tag(r.id.mac) }
                        }
                        .labelsHidden().frame(maxWidth: 240)
                        Spacer()
                        Button("Remember") {
                            let scope: MemoryScope = newDevice == "home" ? .home : monitor.rows.first { $0.id.mac == newDevice }.map { .device($0.id) } ?? .home
                            if (try? memory.add(newText, kind: newKind, scope: scope, author: .person,
                                                provenance: MemoryProvenance(source: "Entered on the Memory page"))) != nil {
                                newText = ""
                            }
                        }
                        .buttonStyle(ChipButtonStyle(prominent: true))
                        .disabled(newText.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                }

                Card(title: "Remembered (\(memory.active.count))") {
                    if memory.active.isEmpty {
                        Text("Nothing yet. Add a memory above, or tell Ask Bandalf something about a device.")
                            .font(.callout).foregroundStyle(Palette.inkMuted)
                    }
                    ForEach(memory.active) { m in
                        if editing == m.id {
                            HStack {
                                TextField("Memory", text: $editText, axis: .vertical).textFieldStyle(.roundedBorder)
                                Button("Cancel") { editing = nil }.buttonStyle(ChipButtonStyle())
                                Button("Save") { memory.edit(m.id, text: editText, kind: m.kind); editing = nil }
                                    .buttonStyle(ChipButtonStyle(prominent: true))
                            }
                        } else {
                            row(m) {
                                Button("Edit") { editing = m.id; editText = m.text }.buttonStyle(ChipButtonStyle())
                                Button("No longer true") { memory.retire(m.id) }.buttonStyle(ChipButtonStyle())
                            }
                        }
                    }
                }
            }
            .padding(28)
        }
        .onAppear { memory.reload() }
    }

    private func about(_ m: MemoryItem) -> String {
        guard let id = m.scope.deviceID else { return "Home" }
        return monitor.rows.first { $0.id == id }?.name ?? "A device not seen lately"
    }

    private func kindLabel(_ k: MemoryKind) -> String {
        switch k { case .fact: "Fact"; case .preference: "Preference"; case .lesson: "What fixed what" }
    }

    @ViewBuilder
    private func row(_ m: MemoryItem, @ViewBuilder actions: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(m.text).font(.callout).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            HStack(spacing: 6) {
                Text("\(kindLabel(m.kind)) · \(about(m)) · \(m.createdAt.formatted(date: .abbreviated, time: .omitted))")
                Text("·")
                Text(m.provenance.source).lineLimit(1)
            }
            .font(.caption).foregroundStyle(Palette.inkFaint)
            HStack { Spacer(); actions() }
        }
        .padding(.vertical, 4)
    }
}
