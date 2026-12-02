// SPDX-License-Identifier: GPL-3.0-or-later
//
// The notch island: Bandalf living around the MacBook's camera notch.
//
// Compact, it is two small wings either side of the notch: live download speed on the left, the plan ring on the
// right. Hover and it grows into a card (today, this cycle, forecast, top devices, router and security status).
// When something happens (a new device, a usage spike, the plan crossing 80%) it pops out on its own for a few seconds.
// Macs without a notch, and external displays, get a small pill at the top centre instead.
//
// The window is one borderless panel, always the size of the largest state, that ignores the mouse except while the
// pointer is over what's drawn, so the empty part never swallows a click on the menu bar or the app beneath. It
// leaves full-screen spaces alone (no `.fullScreenAuxiliary`). Our own code; the mechanics follow the MIT notch apps
// surveyed in research/08-notch-ui.md (NotchDrop, DynamicNotchKit), no code copied.

import AppKit
import Observation
import SwiftUI

@MainActor
@Observable
final class IslandModel {
    enum Mode: Equatable {
        case compact
        case expanded
        case alert(AlertCenter.Shown)
        /// An assistant's request waiting for Allow or Don't Allow: stays out until it's answered or expires.
        case approval
    }

    var mode: Mode = .compact
    /// Household download speed (bytes/s) at each poll, oldest first, for the sparkline.
    private(set) var downHistory: [Double] = []
    @ObservationIgnored var lastSample: Date?

    /// Geometry of the screen the island sits on.
    var hasNotch = true
    var notchWidth: CGFloat = 200
    var notchHeight: CGFloat = 32

    var compactSize: CGSize {
        hasNotch ? CGSize(width: notchWidth + 2 * 74, height: notchHeight) : CGSize(width: 250, height: 26)
    }
    static let expandedSize = CGSize(width: 540, height: 236)
    static let alertSize = CGSize(width: 440, height: 112)
    static let approvalSize = CGSize(width: 500, height: 196)

    var size: CGSize {
        switch mode {
        case .compact: compactSize
        case .expanded: Self.expandedSize
        case .alert: Self.alertSize
        case .approval: Self.approvalSize
        }
    }

    func record(down: Double, at date: Date) {
        guard lastSample != date else { return }
        lastSample = date
        downHistory.append(down)
        if downHistory.count > 30 { downHistory.removeFirst(downHistory.count - 30) }
    }
}

@MainActor
final class IslandController {
    static let enabledKey = "island.enabled"
    static var isEnabled: Bool { UserDefaults.standard.object(forKey: enabledKey) as? Bool ?? true }

    /// The one island (Settings flips it on and off).
    static weak var shared: IslandController?
    let model = IslandModel()
    /// Set by a SwiftUI scene once it's up (only SwiftUI can open the app's windows).
    var openMain: (() -> Void)?

    private let monitor: Monitor
    private let security: SecurityCenter
    private let alerts: AlertCenter
    private let approvals: AgentApprovals
    private var panel: NSPanel?
    private var tracker: Timer?
    private var leftAt: Date?
    private var alertTask: Task<Void, Never>?
    private var screenObserver: NSObjectProtocol?

    init(monitor: Monitor, security: SecurityCenter, alerts: AlertCenter, approvals: AgentApprovals) {
        self.monitor = monitor
        self.security = security
        self.alerts = alerts
        self.approvals = approvals
        alerts.onPost = { [weak self] shown in self?.pop(shown) }
        approvals.elsewhere = { [weak self] pending in self?.showApprovals(pending) ?? false }
        screenObserver = NotificationCenter.default.addObserver(forName: NSApplication.didChangeScreenParametersNotification,
                                                                object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.place() }
        }
        if Self.isEnabled { show() }
        Self.shared = self
    }

    func setEnabled(_ on: Bool) {
        UserDefaults.standard.set(on, forKey: Self.enabledKey)
        on ? show() : hide()
    }

    // MARK: - Window

    private func show() {
        if panel == nil {
            let panel = NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
            panel.isFloatingPanel = true
            panel.level = NSWindow.Level(rawValue: NSWindow.Level.mainMenu.rawValue + 3)
            panel.backgroundColor = .clear
            panel.isOpaque = false
            panel.hasShadow = false
            panel.ignoresMouseEvents = true
            panel.isReleasedWhenClosed = false
            panel.hidesOnDeactivate = false
            panel.collectionBehavior = [.canJoinAllSpaces, .stationary, .ignoresCycle]
            let root = IslandView(model: model, open: { [weak self] in self?.openApp() }, dismiss: { [weak self] in self?.collapse() })
                .environment(monitor)
                .environment(security)
                .environment(approvals)
            panel.contentView = NSHostingView(rootView: root)
            self.panel = panel
        }
        place()
        panel?.orderFrontRegardless()
        startTracking()
    }

    private func hide() {
        tracker?.invalidate()
        tracker = nil
        panel?.orderOut(nil)
        // A request waiting in the island moves to the approvals window.
        if model.mode == .approval { model.mode = .compact }
        approvals.reshow()
    }

    /// The notched built-in screen if there is one, else the primary display (the first screen, the one with the
    /// menu bar origin). Not `NSScreen.main`: that follows keyboard focus, and the island would hop between monitors.
    private var screen: NSScreen? {
        NSScreen.screens.first { $0.safeAreaInsets.top > 0 } ?? NSScreen.screens.first
    }

    private func place() {
        guard let panel, let screen else { return }
        let inset = screen.safeAreaInsets.top
        model.hasNotch = inset > 0
        if model.hasNotch, let left = screen.auxiliaryTopLeftArea, let right = screen.auxiliaryTopRightArea {
            model.notchWidth = screen.frame.width - left.width - right.width
            model.notchHeight = inset
        }
        let w = IslandModel.expandedSize.width + 40, h = IslandModel.expandedSize.height + 40
        // Without a notch, sit just under the menu bar.
        let top = model.hasNotch ? screen.frame.maxY : screen.visibleFrame.maxY
        panel.setFrame(NSRect(x: screen.frame.midX - w / 2, y: top - h, width: w, height: h), display: true)
    }

    /// The part of the panel that's drawn right now, in screen coordinates.
    private var drawnRect: NSRect {
        guard let panel else { return .zero }
        let s = model.size
        return NSRect(x: panel.frame.midX - s.width / 2, y: panel.frame.maxY - s.height, width: s.width, height: s.height)
    }

    // MARK: - Hover

    /// A light poll of the pointer (no Accessibility permission needed, unlike event taps). 12 times a second.
    private func startTracking() {
        tracker?.invalidate()
        tracker = Timer.scheduledTimer(withTimeInterval: 1.0 / 12, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.trackPointer() }
        }
    }

    private func trackPointer() {
        guard let panel else { return }
        let p = NSEvent.mouseLocation
        let over = drawnRect.insetBy(dx: -6, dy: -6).contains(p)
        panel.ignoresMouseEvents = !over
        switch model.mode {
        case .compact:
            // The compact wings are small; the notch itself counts as part of the target.
            if over { set(.expanded) }
        case .expanded:
            if over {
                leftAt = nil
            } else if let leftAt {
                if Date().timeIntervalSince(leftAt) > 0.3 { set(.compact) }
            } else {
                leftAt = .now
            }
        case .approval:
            // Waits for an answer: only the buttons (or the request expiring) put it away.
            break
        case .alert:
            // Reading it: don't pull it away. Once the pointer leaves, it goes after a short beat.
            if over {
                alertTask?.cancel()
                alertTask = nil
            } else if alertTask == nil {
                scheduleCollapse(after: .seconds(2))
            }
        }
    }

    private func set(_ mode: IslandModel.Mode) {
        leftAt = nil
        let reduce = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
        withAnimation(reduce ? .easeOut(duration: 0.12) : (mode == .compact ? Motion.islandIn : Motion.island)) {
            model.mode = mode
        }
    }

    // MARK: - Events

    private func pop(_ shown: AlertCenter.Shown) {
        guard panel?.isVisible == true, model.mode != .approval else { return }
        set(.alert(shown))
        scheduleCollapse(after: .seconds(7))
    }

    /// Takes assistant requests while the island is on screen; otherwise the approvals window shows them.
    private func showApprovals(_ pending: Bool) -> Bool {
        guard let panel, panel.isVisible else { return false }
        if pending {
            alertTask?.cancel()
            alertTask = nil
            if model.mode != .approval {
                set(.approval)
                NSApp.requestUserAttention(.criticalRequest)
            }
        } else if model.mode == .approval {
            set(.compact)
        }
        return true
    }

    private func scheduleCollapse(after delay: Duration) {
        alertTask?.cancel()
        alertTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled else { return }
            self?.collapse()
        }
    }

    private func collapse() {
        alertTask?.cancel()
        set(.compact)
    }

    private func openApp() {
        collapse()
        NSApp.activate()
        openMain?()
    }
}
