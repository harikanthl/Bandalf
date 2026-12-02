// SPDX-License-Identifier: GPL-3.0-or-later
import AppKit

/// Bandalf lives in the menu bar (`LSUIElement`), but while one of its windows is open it also shows in the Dock
/// and in ⌘-Tab, like a normal app, so the window can be found again. When the last window closes it goes back to
/// the menu bar only. Panels (the notch island, approval prompts, the menu bar dropdown) don't count.
@MainActor
final class DockPresence {
    private var observers: [NSObjectProtocol] = []

    init() {
        let center = NotificationCenter.default
        for name in [NSWindow.didBecomeKeyNotification, NSWindow.didBecomeMainNotification, NSWindow.willCloseNotification,
                     NSWindow.didMiniaturizeNotification, NSWindow.didDeminiaturizeNotification] {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] note in
                let closing = note.name == NSWindow.willCloseNotification ? note.object as? NSWindow : nil
                // After the close or the key change has settled.
                DispatchQueue.main.async { MainActor.assumeIsolated { self?.update(ignoring: closing) } }
            })
        }
    }

    private func update(ignoring closing: NSWindow?) {
        let open = NSApp.windows.contains { w in
            w !== closing && (w.isVisible || w.isMiniaturized) && w.styleMask.contains(.titled) && !(w is NSPanel)
                && w.level == .normal
        }
        let wanted: NSApplication.ActivationPolicy = open ? .regular : .accessory
        guard NSApp.activationPolicy() != wanted else { return }
        NSApp.setActivationPolicy(wanted)
        if open { NSApp.activate() }
    }
}
