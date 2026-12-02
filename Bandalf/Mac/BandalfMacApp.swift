// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import BandalfStore
import SwiftUI

/// Shared app state, built once at launch.
@MainActor
final class AppState {
    let store: BandalfStore
    let alerts = AlertCenter()
    let monitor: Monitor
    let security: SecurityCenter
    let tools: ToolRegistry
    let agents: AgentServer
    let chat: ChatModel

    init() {
        let dir = URL.applicationSupportDirectory.appending(path: "Bandalf", directoryHint: .isDirectory)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        do {
            store = try BandalfStore(path: dir.appending(path: "bandalf.sqlite").path)
        } catch {
            // A broken database must not brick the app: run in memory and say so in the log.
            NSLog("Bandalf: couldn't open database (%@); running without history", String(describing: error))
            store = try! BandalfStore.inMemory()
        }
        // One-time migration from the first build's JSON ledger.
        let legacy = dir.appending(path: "ledger.json")
        if FileManager.default.fileExists(atPath: legacy.path) {
            try? store.importLedger(LedgerStore().load())
            try? FileManager.default.moveItem(at: legacy, to: dir.appending(path: "ledger.imported.json"))
        }
        monitor = Monitor(store: store, alerts: alerts)
        security = SecurityCenter(store: store, alerts: alerts)
        let monitor = monitor
        security.startAutomaticScans { monitor.scanContext }
        // The MCP server for AI assistants (127.0.0.1 only, passcode required).
        tools = ToolRegistry(monitor: monitor, security: security, alerts: alerts)
        agents = AgentServer(registry: tools)
        chat = ChatModel(registry: tools)
        agents.start()
    }
}

/// The Mac hub. Lives in the menu bar (no Dock icon). First launch opens the welcome window,
/// so the app is never "invisible" even when the notch hides the menu bar icon.
@main
struct BandalfMacApp: App {
    @State private var app = AppState()

    var body: some Scene {
        MenuBarExtra {
            MenuPanel()
                .environment(app.monitor)
                .environment(app.security)
                .environment(app.alerts)
        } label: {
            Image(systemName: "wand.and.sparkles")
                .accessibilityLabel("Bandalf")
        }
        .menuBarExtraStyle(.window)

        Window("Bandalf", id: "setup") {
            SetupView()
                .environment(app.monitor)
        }
        .windowResizability(.contentSize)
        .windowStyle(.hiddenTitleBar)
        .defaultLaunchBehavior(app.monitor.phase == .needsSetup ? .presented : .suppressed)

        Window("Bandalf", id: "main") {
            MainWindow()
                .environment(app.monitor)
                .environment(app.security)
                .environment(app.alerts)
                .environment(app.agents)
                .environment(app.chat)
        }
        .defaultSize(width: 1080, height: 760)
        .defaultLaunchBehavior(.suppressed)

        Window("Security", id: "security") {
            SecurityWindow()
                .environment(app.monitor)
                .environment(app.security)
        }
        .windowResizability(.contentMinSize)
        .defaultSize(width: 640, height: 720)
        .defaultLaunchBehavior(.suppressed)
    }
}
