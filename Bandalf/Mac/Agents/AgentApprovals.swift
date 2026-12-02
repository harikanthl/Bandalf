// SPDX-License-Identifier: GPL-3.0-or-later
//
// The person's yes or no, on their Mac, for what a connected AI assistant asks to do. ToolRegistry.call sends every
// `confirm` tool from outside here: a small floating window says which tool, with what, and who asked (the name the
// assistant gives itself, shown as a claim), and the call waits for Allow or Don't Allow. No answer in two minutes
// is a no. Nothing an agent sends can answer it: only the buttons call `answer`.
//
// Lifted from ezRecord `Agents/AgentApprovals.swift` (our own code), restyled for Bandalf.

import AppKit
import Observation
import SwiftUI

@MainActor
@Observable
final class AgentApprovals {
    struct Request: Identifiable {
        let id = UUID()
        let tool: String
        let title: String
        let detail: String
        let client: String
        let expires: Date
    }

    private(set) var queue: [Request] = []
    /// When the request on screen last changed: the buttons wait a moment after, so a double-click meant for one
    /// request can't approve the next.
    private(set) var shownSince = Date.distantPast
    @ObservationIgnored private var waiting: [UUID: CheckedContinuation<Bool, Never>] = [:]
    /// Under the relay's 120-second request limit, so a remote assistant never gets a timeout for something that
    /// could still be approved (and then retry it).
    @ObservationIgnored var timeout: Duration = .seconds(100)
    @ObservationIgnored private var panel: NSPanel?
    /// Somewhere else to show requests (the notch island). Called with whether any are pending; returns true when it
    /// took them, and the floating window stays away. nil, or false (island off), and the window shows them.
    @ObservationIgnored var elsewhere: (@MainActor (_ pending: Bool) -> Bool)?

    func ask(tool: AgentTool, args: [String: Any], client: String) async -> Bool {
        // One pending request per client: a second one while the first waits is refused, not stacked behind it.
        if queue.contains(where: { $0.client == client }) { return false }
        let timeout = timeout
        let request = Request(tool: tool.name, title: tool.title, detail: Self.describe(args), client: client,
                              expires: .now.addingTimeInterval(Double(timeout.components.seconds)))
        if queue.isEmpty { shownSince = .now }
        queue.append(request)
        present()
        let timer = Task { [weak self] in
            try? await Task.sleep(for: timeout)
            guard !Task.isCancelled else { return }
            self?.answer(request.id, allow: false)
        }
        // If the caller goes away (the relay or the client cancelled), the request leaves the screen and is a no.
        let allowed = await withTaskCancellationHandler {
            await withCheckedContinuation { waiting[request.id] = $0 }
        } onCancel: {
            Task { @MainActor [weak self] in self?.answer(request.id, allow: false) }
        }
        timer.cancel()
        return allowed && !Task.isCancelled
    }

    func answer(_ id: UUID, allow: Bool) {
        let wasShown = queue.first?.id == id
        queue.removeAll { $0.id == id }
        if wasShown { shownSince = .now }
        waiting.removeValue(forKey: id)?.resume(returning: allow)
        present()
    }

    /// Show pending requests again, wherever they now belong (the island was turned off or came back).
    func reshow() { present() }

    /// The buttons work once the request has been on screen for a moment.
    var buttonsReady: Bool { Date().timeIntervalSince(shownSince) > 1 }

    /// The arguments as "key: value" lines (no internals, nothing hidden).
    static func describe(_ args: [String: Any]) -> String {
        guard !args.isEmpty else { return "No details." }
        return args.keys.sorted().map { "\($0): \(JSON.text(args[$0]!))" }.joined(separator: "\n")
    }

    private func present() {
        if elsewhere?(!queue.isEmpty) == true {
            panel?.orderOut(nil)
            return
        }
        guard !queue.isEmpty else { panel?.orderOut(nil); return }
        if panel == nil {
            let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 420, height: 240), styleMask: [.titled, .fullSizeContentView],
                                backing: .buffered, defer: false)
            panel.title = "Assistant request"
            panel.titlebarAppearsTransparent = true
            panel.level = .floating
            panel.isReleasedWhenClosed = false
            panel.hidesOnDeactivate = false
            let hosting = NSHostingView(rootView: AgentApprovalView(approvals: self))
            hosting.sizingOptions = [.preferredContentSize]
            panel.contentView = hosting
            self.panel = panel
        }
        guard let panel, !panel.isVisible else { return }
        panel.center()
        panel.orderFrontRegardless()
        NSApp.requestUserAttention(.criticalRequest)
    }
}

private struct AgentApprovalView: View {
    let approvals: AgentApprovals

    var body: some View {
        if let request = approvals.queue.first {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    Image(systemName: "wand.and.sparkles").foregroundStyle(Palette.aether)
                    Text("An assistant wants to: \(request.title)")
                        .font(.headline).foregroundStyle(Palette.ink)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Text("Asked by an assistant that calls itself “\(request.client)”.")
                    .font(.caption).foregroundStyle(Palette.inkMuted)
                    .fixedSize(horizontal: false, vertical: true)
                ScrollView {
                    Text(request.detail).font(.callout.monospaced()).foregroundStyle(Palette.ink).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 110)
                .padding(10)
                .background(RoundedRectangle(cornerRadius: 10).fill(Palette.card))
                HStack {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let left = max(0, Int(request.expires.timeIntervalSince(context.date).rounded()))
                        Text("Refused in \(left / 60):\(String(format: "%02d", left % 60))")
                            .font(.caption.monospacedDigit()).foregroundStyle(Palette.inkFaint)
                    }
                    if approvals.queue.count > 1 {
                        Text("· \(approvals.queue.count - 1) more").font(.caption).foregroundStyle(Palette.inkFaint)
                    }
                    Spacer()
                    // No default button: Return must never say yes for the person.
                    Button("Don’t Allow") { approvals.answer(request.id, allow: false) }
                        .buttonStyle(ChipButtonStyle()).keyboardShortcut(.cancelAction)
                    TimelineView(.periodic(from: .now, by: 0.25)) { _ in
                        Button("Allow") { if approvals.buttonsReady { approvals.answer(request.id, allow: true) } }
                            .buttonStyle(ChipButtonStyle(prominent: true))
                            .disabled(!approvals.buttonsReady)
                    }
                }
            }
            .padding(20)
            .frame(width: 420)
            .background(Palette.panelBackground)
            .preferredColorScheme(.dark)
        }
    }
}
