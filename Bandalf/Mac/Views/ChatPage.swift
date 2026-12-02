// SPDX-License-Identifier: GPL-3.0-or-later
import OperatorLLM
import SwiftUI

/// "Ask Bandalf": chat with an AI model that can read this network through Bandalf's tools.
struct ChatPage: View {
    @Environment(ChatModel.self) private var chat
    @State private var draft = ""
    @State private var showSettings = false
    @FocusState private var focused: Bool

    private let suggestions = [
        "How much of my plan have I used?",
        "Which device used the most data this week?",
        "Is my network safe?",
        "Will I run out before the cycle ends?",
    ]

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider().overlay(Palette.hairline)
            if chat.isReady {
                conversation
                composer
            } else {
                ScrollView { ChatSetupCard().padding(24).frame(maxWidth: 560) }
                    .frame(maxWidth: .infinity)
            }
        }
    }

    private var header: some View {
        HStack(spacing: 10) {
            Mascot.badge.image(height: 28)
            VStack(alignment: .leading, spacing: 1) {
                Text("Ask Bandalf").font(.headline).foregroundStyle(Palette.ink)
                Text(chat.isReady ? "\(chat.provider.displayName) · \(chat.model)" : "Bring your own AI key")
                    .font(.caption).foregroundStyle(Palette.inkMuted).lineLimit(1)
            }
            Spacer()
            if !chat.items.isEmpty {
                Button("New chat") { chat.newChat() }.buttonStyle(ChipButtonStyle())
            }
            Button { showSettings.toggle() } label: { Image(systemName: "gearshape") }
                .buttonStyle(ChipButtonStyle())
                .help("AI provider, model and key")
                .popover(isPresented: $showSettings, arrowEdge: .bottom) {
                    ChatSetupCard().padding(16).frame(width: 420).preferredColorScheme(.dark)
                }
        }
        .padding(.horizontal, 24).padding(.vertical, 14)
    }

    private var conversation: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 14) {
                    if chat.items.isEmpty { emptyState }
                    ForEach(chat.items) { item in
                        ChatRow(item: item).id(item.id)
                    }
                    if chat.isRunning, !(chat.items.last.map(isStreamingText) ?? false) {
                        ThinkingDots().id("dots")
                    }
                    Color.clear.frame(height: 1).id("end")
                }
                .padding(24)
                .frame(maxWidth: 760)
                .frame(maxWidth: .infinity)
            }
            .onChange(of: chat.items.count) { proxy.scrollTo("end", anchor: .bottom) }
            .onChange(of: lastText) { proxy.scrollTo("end", anchor: .bottom) }
        }
    }

    private var lastText: Int {
        if case .assistant(_, let text)? = chat.items.last { return text.count }
        return 0
    }

    private func isStreamingText(_ item: ChatModel.Item) -> Bool {
        if case .assistant = item { return true }
        if case .approval(let a) = item { return a.state == .waiting }
        return false
    }

    private var emptyState: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Ask about your data, your devices or your network's safety. Bandalf looks it up and explains it.")
                .foregroundStyle(Palette.inkMuted)
            FlowRow(spacing: 8) {
                ForEach(suggestions, id: \.self) { s in
                    Button(s) { chat.send(s) }.buttonStyle(ChipButtonStyle())
                }
            }
            Text("Your question and Bandalf's answers to the tools go to \(chat.provider.displayName). MAC addresses never do.")
                .font(.caption).foregroundStyle(Palette.inkFaint)
        }
        .padding(.top, 8)
    }

    private var composer: some View {
        HStack(alignment: .bottom, spacing: 10) {
            TextField("Ask anything about your network…", text: $draft, axis: .vertical)
                .textFieldStyle(.plain)
                .lineLimit(1...6)
                .focused($focused)
                .onSubmit(submit)
                .padding(.horizontal, 14).padding(.vertical, 10)
                .background(RoundedRectangle(cornerRadius: 14).fill(Palette.card))
                .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(focused ? Palette.aether.opacity(0.5) : Palette.hairline))
                .animation(Motion.hover, value: focused)
            if chat.isRunning {
                Button("Stop") { chat.stop() }.buttonStyle(ChipButtonStyle())
                    .keyboardShortcut(".", modifiers: .command)
            } else {
                Button("Send", action: submit).buttonStyle(ChipButtonStyle(prominent: true))
                    .disabled(draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(.horizontal, 24).padding(.vertical, 14)
        .frame(maxWidth: 808)
        .frame(maxWidth: .infinity)
        .onAppear { focused = true }
    }

    private func submit() {
        guard !chat.isRunning else { return }
        chat.send(draft)
        draft = ""
    }
}

// MARK: - Rows

private struct ChatRow: View {
    @Environment(ChatModel.self) private var chat
    let item: ChatModel.Item

    var body: some View {
        switch item {
        case .user(_, let text):
            HStack {
                Spacer(minLength: 80)
                Text(text).textSelection(.enabled)
                    .foregroundStyle(Palette.ink)
                    .padding(.horizontal, 14).padding(.vertical, 10)
                    .background(RoundedRectangle(cornerRadius: 16).fill(Palette.aether.opacity(0.22)))
            }
        case .assistant(_, let text):
            HStack(alignment: .top, spacing: 10) {
                Mascot.badge.image(height: 24)
                MarkdownText(text)
                Spacer(minLength: 40)
            }
        case .activity(_, let line):
            Label(line, systemImage: "wand.and.sparkles")
                .font(.caption).foregroundStyle(Palette.inkMuted)
                .padding(.leading, 34)
                .transition(.opacity)
        case .notice(_, let line):
            Text(line).font(.callout).foregroundStyle(Palette.ember)
                .padding(.leading, 34)
        case .approval(let a):
            ApprovalCard(approval: a) { chat.answer(a.id, allow: $0) }
                .padding(.leading, 34)
        }
    }
}

private struct ApprovalCard: View {
    let approval: ChatModel.Approval
    let answer: (Bool) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Bandalf wants to: \(approval.title)").font(.callout.weight(.semibold)).foregroundStyle(Palette.ink)
            if approval.detail != "No details." {
                Text(approval.detail).font(.caption.monospaced()).foregroundStyle(Palette.inkMuted).textSelection(.enabled)
            }
            switch approval.state {
            case .waiting:
                HStack {
                    // No default button: Return must never say yes for the person.
                    Button("Don’t Allow") { answer(false) }.buttonStyle(ChipButtonStyle())
                    Button("Allow") { answer(true) }.buttonStyle(ChipButtonStyle(prominent: true))
                }
            case .allowed:
                Label("Allowed", systemImage: "checkmark").font(.caption).foregroundStyle(Palette.elven)
            case .refused:
                Label("Not allowed", systemImage: "xmark").font(.caption).foregroundStyle(Palette.inkFaint)
            }
        }
        .padding(14)
        .frame(maxWidth: 460, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14).fill(Palette.card))
        .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(approval.state == .waiting ? Palette.ember.opacity(0.6) : Palette.hairline))
    }
}

/// Paragraphs and bullet lines with inline markdown (bold, italics, code, links). Enough for chat answers without a
/// markdown dependency.
private struct MarkdownText: View {
    let text: String
    init(_ text: String) { self.text = text }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(Array(blocks.enumerated()), id: \.offset) { _, block in
                if block.bullet {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text("•").foregroundStyle(Palette.inkMuted)
                        inline(block.text)
                    }
                } else if block.heading {
                    inline(block.text).font(.headline)
                } else {
                    inline(block.text)
                }
            }
        }
        .foregroundStyle(Palette.ink)
        .textSelection(.enabled)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private struct Block { var text: String; var bullet = false; var heading = false }

    private var blocks: [Block] {
        text.split(separator: "\n", omittingEmptySubsequences: true).map { raw in
            let line = raw.trimmingCharacters(in: .whitespaces)
            for marker in ["- ", "* ", "• "] where line.hasPrefix(marker) {
                return Block(text: String(line.dropFirst(marker.count)), bullet: true)
            }
            if line.hasPrefix("#") {
                return Block(text: line.drop(while: { $0 == "#" }).trimmingCharacters(in: .whitespaces), heading: true)
            }
            return Block(text: line)
        }
    }

    private func inline(_ s: String) -> Text {
        let options = AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
        return Text((try? AttributedString(markdown: s, options: options)) ?? AttributedString(s))
    }
}

private struct ThinkingDots: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var body: some View {
        HStack(spacing: 10) {
            Mascot.badge.image(height: 24)
            TimelineView(.periodic(from: .now, by: 0.35)) { context in
                let step = Int(context.date.timeIntervalSinceReferenceDate / 0.35) % 3
                HStack(spacing: 4) {
                    ForEach(0..<3) { i in
                        Circle().fill(Palette.aether)
                            .frame(width: 6, height: 6)
                            .opacity(reduceMotion ? 0.6 : (i == step ? 1 : 0.3))
                    }
                }
            }
        }
        .accessibilityLabel("Bandalf is thinking")
    }
}

/// Wraps children onto new lines (suggestion chips).
private struct FlowRow: Layout {
    var spacing: CGFloat = 8

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? .infinity
        var x: CGFloat = 0, y: CGFloat = 0, row: CGFloat = 0, widest: CGFloat = 0
        for view in subviews {
            let size = view.sizeThatFits(.unspecified)
            if x > 0, x + size.width > width { y += row + spacing; x = 0; row = 0 }
            x += size.width + spacing
            row = max(row, size.height)
            widest = max(widest, x - spacing)
        }
        return CGSize(width: min(widest, width), height: y + row)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, row: CGFloat = 0
        for view in subviews {
            let size = view.sizeThatFits(.unspecified)
            if x > bounds.minX, x + size.width > bounds.maxX { y += row + spacing; x = bounds.minX; row = 0 }
            view.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            x += size.width + spacing
            row = max(row, size.height)
        }
    }
}

// MARK: - Setup

/// Provider, model and key. The key goes straight to the Keychain and is never shown again.
struct ChatSetupCard: View {
    @Environment(ChatModel.self) private var chat
    @State private var key = ""
    @State private var error: String?

    var body: some View {
        @Bindable var chat = chat
        Card(title: "AI for Ask Bandalf") {
            Text("Bandalf uses your own key with the AI provider you choose. It's stored in your Mac's Keychain.")
                .font(.callout).foregroundStyle(Palette.inkMuted)
                .fixedSize(horizontal: false, vertical: true)
            Picker("Provider", selection: $chat.provider) {
                ForEach(ChatModel.providers) { Text($0.displayName).tag($0) }
            }
            HStack {
                TextField("Model", text: $chat.model).textFieldStyle(.roundedBorder)
                Menu("Suggestions") {
                    ForEach(chat.provider.modelSuggestions, id: \.id) { s in
                        Button(s.label) { chat.model = s.id }
                    }
                }
                .fixedSize()
                .disabled(chat.provider.modelSuggestions.isEmpty)
            }
            if chat.provider == .custom {
                TextField("Base URL (OpenAI-compatible, e.g. http://localhost:11434/v1)", text: $chat.customBaseURL)
                    .textFieldStyle(.roundedBorder)
            }
            if chat.provider.requiresAPIKey {
                if chat.hasKey {
                    HStack {
                        Label("Key saved in Keychain", systemImage: "key.fill").foregroundStyle(Palette.elven)
                        Spacer()
                        Button("Remove key") { chat.removeKey() }.buttonStyle(ChipButtonStyle())
                    }
                } else {
                    HStack {
                        SecureField(chat.provider.keyHint, text: $key).textFieldStyle(.roundedBorder)
                            .onSubmit(save)
                        Button("Save", action: save).buttonStyle(ChipButtonStyle(prominent: true))
                            .disabled(key.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                    if let url = chat.provider.getKeyURL.flatMap(URL.init(string:)) {
                        Link("Get a key from \(chat.provider.displayName) ↗", destination: url).font(.caption)
                    }
                }
            }
            if let error { Text(error).font(.caption).foregroundStyle(Palette.mordor) }
        }
    }

    private func save() {
        error = chat.setKey(key)
        if error == nil { key = "" }
    }
}
