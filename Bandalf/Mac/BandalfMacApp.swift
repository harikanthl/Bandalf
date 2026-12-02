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
    let island: IslandController
    let digest: DigestCenter
    let remote: RemoteAccess
    let lab: RouterLabTools
    let health: HealthCenter
    let learner: RouterLearnerModel
    let memory: MemoryCenter
    let dock = DockPresence()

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
            do {
                try store.importLedger(LedgerStore().load())
                try FileManager.default.moveItem(at: legacy, to: dir.appending(path: "ledger.imported.json"))
            } catch {
                // Left in place to retry next launch; the history isn't lost.
                NSLog("Bandalf: couldn't import the old usage ledger yet: %@", String(describing: error))
            }
        }
        monitor = Monitor(store: store, alerts: alerts)
        security = SecurityCenter(store: store, alerts: alerts)
        let monitor = monitor
        security.startAutomaticScans { monitor.scanContext }
        // The MCP server for AI assistants (127.0.0.1 only, passcode required).
        tools = ToolRegistry(monitor: monitor, security: security, alerts: alerts)
        agents = AgentServer(registry: tools)
        chat = ChatModel(registry: tools)
        digest = DigestCenter(monitor: monitor, security: security, alerts: alerts, chat: chat)
        tools.digest = digest
        // Cloud assistants through the person's own relay (off until set up).
        remote = RemoteAccess(server: agents, registry: tools)
        let remote = remote
        security.outsideScan = { await remote.selfScan() }
        security.routerFirmware = { [unowned monitor] in try await monitor.routerFirmware() }
        security.agentLog = { [unowned tools] in tools.audit.verify() }
        // Teaching Bandalf new routers: the lab's tools for any agent, and Bandalf's own learner.
        lab = RouterLabTools(monitor: monitor, registry: tools)
        health = HealthCenter(monitor: monitor, alerts: alerts)
        tools.health = health
        digest.health = health
        learner = RouterLearnerModel(registry: tools, chat: chat)
        // What Bandalf remembers (OKF pages, reviewed by the person), and the tools that read it.
        memory = MemoryCenter()
        tools.memory = memory
        let memory = memory
        alerts.preferences = { memory.preferences }
        tools.add(tools.memoryTools(memory))
        // The notch island (or a top-centre pill on Macs without a notch).
        island = IslandController(monitor: monitor, security: security, alerts: alerts, approvals: tools.approvals)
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
            MenuBarLabel(island: app.island)
        }
        .menuBarExtraStyle(.window)

        Window("Bandalf", id: "setup") {
            SetupView()
                .environment(app.monitor)
                .environment(app.learner)
                .environment(app.chat)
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
                .environment(app.digest)
                .environment(app.remote)
                .environment(app.health)
                .environment(app.memory)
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

/// The menu bar icon. Also where the notch island gets its way to open the main window: SwiftUI's `openWindow` is
/// only available inside a scene, and this label is the one view that exists from launch.
private struct MenuBarLabel: View {
    let island: IslandController
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        // Bandalf's silhouette as a template image, so macOS tints it for light and dark menu bars.
        Image("MenuBarIcon")
            .renderingMode(.template)
            .accessibilityLabel("Bandalf")
            .onAppear {
                island.openMain = { openWindow(id: "main") }
                #if DEBUG
                // Development: `open Bandalf.app --args -debug.section Usage` opens the window on that page.
                if UserDefaults.standard.string(forKey: "debug.section") != nil { openWindow(id: "main") }
                #endif
            }
    }
}
