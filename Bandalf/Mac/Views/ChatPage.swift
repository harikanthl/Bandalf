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
                ScrollView { ChatSetupCard().padding(24).frame(maxWidth: 620) }
                    .frame(maxWidth: .infinity)
            }
        }
    }

    private var header: some View {
        HStack(spacing: 10) {
            Mascot.badge.image(height: 28)
            VStack(alignment: .leading, spacing: 1) {
                Text("Ask Bandalf").font(.headline).foregroundStyle(Palette.ink)
                Text(chat.isReady ? "\(chat.provider.name) · \(chat.provider.wire == .appleOnDevice ? "on this Mac" : chat.model)" : "Pick a model: on this Mac or with your own key")
                    .font(.caption).foregroundStyle(Palette.inkMuted).lineLimit(1)
            }
            Spacer()
            if !chat.choices.isEmpty {
                Menu {
                    ForEach(chat.choices, id: \.section) { group in
                        Section(group.section) {
                            ForEach(group.items) { c in
                                Button {
                                    chat.select(c)
                                } label: {
                                    if c.providerID == chat.providerID && c.model == chat.model { Label(c.title, systemImage: "checkmark") } else { Text(c.title) }
                                }
                            }
                        }
                    }
                } label: {
                    Label("Model", systemImage: "cpu")
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .help("Switch model")
            }
            if !chat.items.isEmpty {
                Button("New chat") { chat.newChat() }.buttonStyle(ChipButtonStyle())
            }
            Button { showSettings.toggle() } label: { Image(systemName: "gearshape") }
                .buttonStyle(ChipButtonStyle())
                .help("AI provider, model and key")
                .popover(isPresented: $showSettings, arrowEdge: .bottom) {
                    ScrollView { ChatSetupCard().padding(16) }.frame(width: 520, height: 560).preferredColorScheme(.dark)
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
            Text(chat.provider.family == .local
                 ? "Everything stays on this Mac."
                 : "Your question and Bandalf's answers to the tools go to \(chat.provider.name). MAC addresses never do.")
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

/// Settings for Ask Bandalf: a model on this Mac (found automatically), or a cloud provider with your own key.
/// Model lists come from the provider itself, Operator's daily catalog, or a built-in list; any id can be typed.
struct ChatSetupCard: View {
    @Environment(ChatModel.self) private var chat
    @State private var key = ""
    @State private var error: String?
    @State private var base = ""

    var body: some View {
        @Bindable var chat = chat
        VStack(alignment: .leading, spacing: 16) {
            Card(title: "On this Mac: free and private") {
                if chat.local.appleAvailable {
                    localRow(AIProviders.apple, models: ["apple"], subtitle: "Built into macOS")
                }
                ForEach(chat.local.running) { server in
                    localRow(server.provider, models: server.models, subtitle: "\(server.models.count) model\(server.models.count == 1 ? "" : "s") · \(server.provider.baseURL)")
                }
                ForEach(chat.local.installedIdle, id: \.id) { p in
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(p.name) is installed but not running").font(.callout).foregroundStyle(Palette.ink)
                        if let note = p.note { Text(note).font(.caption).foregroundStyle(Palette.inkMuted).textSelection(.enabled) }
                    }
                }
                if !chat.local.appleAvailable && chat.local.running.isEmpty && chat.local.installedIdle.isEmpty {
                    Text("No local model found. Install Ollama, LM Studio, llama.cpp, Jan or GPT4All and start its server; Bandalf finds it.")
                        .font(.caption).foregroundStyle(Palette.inkMuted)
                }
                Button(chat.isScanningLocal ? "Looking…" : "Look again") { Task { await chat.refreshLocal() } }
                    .buttonStyle(ChipButtonStyle()).disabled(chat.isScanningLocal)
            }

            Card(title: "Cloud: bring your own key") {
                Picker("Provider", selection: Binding(get: { cloudSelection }, set: { chat.providerID = $0; key = ""; error = nil; base = chat.baseURL(chat.provider) })) {
                    ForEach(AIProviders.cloudGroups, id: \.maker) { group in
                        Section(group.maker) {
                            ForEach(group.providers) { p in
                                Text(chat.hasKey(p) ? "\(p.name)  ✓" : p.name).tag(p.id)
                            }
                        }
                    }
                }
                let p = AIProviders.provider(cloudSelection) ?? AIProviders.cloud[0]
                if let note = p.note { Text(note).font(.caption).foregroundStyle(Palette.inkMuted) }
                if p.needsKey {
                    if chat.hasKey(p) {
                        HStack {
                            Label("Key saved in Keychain", systemImage: "key.fill").foregroundStyle(Palette.elven)
                            Spacer()
                            Button("Remove key") { chat.removeKey(for: p) }.buttonStyle(ChipButtonStyle())
                        }
                    } else {
                        HStack {
                            SecureField(p.id == "custom" ? "API key (optional)" : p.keyHint, text: $key).textFieldStyle(.roundedBorder).onSubmit { save(p) }
                            Button("Save") { save(p) }.buttonStyle(ChipButtonStyle(prominent: true))
                                .disabled(key.trimmingCharacters(in: .whitespaces).isEmpty)
                        }
                        if let url = p.keyURL.flatMap(URL.init(string:)) {
                            Link("Get a \(p.name) key ↗", destination: url).font(.caption)
                        }
                    }
                }
                HStack {
                    TextField("Model id", text: $chat.model).textFieldStyle(.roundedBorder)
                        .disabled(chat.providerID != p.id)
                    Menu("Models") {
                        let ids = chat.models(for: p)
                        if ids.isEmpty { Text("Save a key, then Load") }
                        ForEach(ids.prefix(40), id: \.self) { id in Button(id) { chat.providerID = p.id; chat.model = id } }
                    }
                    .fixedSize()
                    Button(chat.listingProvider == p.id ? "Loading…" : "Load") { Task { await chat.loadModels(for: p) } }
                        .buttonStyle(ChipButtonStyle())
                        .disabled(chat.listingProvider != nil || (p.needsKey && p.id != "custom" && !chat.hasKey(p)))
                        .help("Ask \(p.name) which models your key can use")
                }
                DisclosureGroup("Address") {
                    HStack {
                        TextField(p.baseURL.isEmpty ? "https://…/v1" : p.baseURL, text: $base).textFieldStyle(.roundedBorder)
                            .onSubmit { chat.setBaseURL(base, for: p) }
                        Button("Use") { chat.setBaseURL(base, for: p) }.buttonStyle(ChipButtonStyle())
                    }
                    Text("OpenAI-compatible base URL, the part before /chat/completions.").font(.caption).foregroundStyle(Palette.inkFaint)
                }
                .font(.caption)
                if let e = error ?? chat.listError { Text(e).font(.caption).foregroundStyle(Palette.mordor) }
            }
            Text("Model lists refresh daily from Operator's catalog and from each provider. Any model id can be typed.")
                .font(.caption).foregroundStyle(Palette.inkFaint)
        }
        .task { await chat.refreshLocal() }
        .onAppear { base = chat.baseURL(AIProviders.provider(cloudSelection) ?? AIProviders.cloud[0]) }
    }

    /// The cloud picker shows the current provider when it's a cloud one, else the last cloud one used.
    private var cloudSelection: String {
        chat.provider.family == .cloud ? chat.providerID : (UserDefaults.standard.string(forKey: "chat.lastCloud") ?? "anthropic")
    }

    private func localRow(_ p: AIProvider, models: [String], subtitle: String) -> some View {
        let active = chat.providerID == p.id
        return HStack(spacing: 10) {
            Image(systemName: p.wire == .appleOnDevice ? "apple.logo" : "desktopcomputer")
                .foregroundStyle(active ? Palette.elven : Palette.inkMuted).frame(width: 18)
            VStack(alignment: .leading, spacing: 1) {
                Text(p.name).foregroundStyle(Palette.ink)
                Text(subtitle).font(.caption).foregroundStyle(Palette.inkFaint).lineLimit(1)
            }
            Spacer()
            if p.wire == .appleOnDevice {
                Button(active ? "In use" : "Use") { chat.providerID = p.id; chat.model = "apple" }
                    .buttonStyle(ChipButtonStyle(prominent: !active)).disabled(active)
            } else {
                Menu(active ? chat.model : "Use a model") {
                    ForEach(models, id: \.self) { m in Button(m) { chat.providerID = p.id; chat.model = m } }
                }
                .fixedSize()
            }
        }
    }

    private func save(_ p: AIProvider) {
        error = chat.setKey(key, for: p)
        if error == nil {
            key = ""
            chat.providerID = p.id
            UserDefaults.standard.set(p.id, forKey: "chat.lastCloud")
        }
    }
}
