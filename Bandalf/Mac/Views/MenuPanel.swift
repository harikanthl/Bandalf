// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import SwiftUI

/// The menu bar panel. Opened tens of times a day, so: no entrance choreography, crisp numbers, instant.
struct MenuPanel: View {
    @Environment(Monitor.self) private var monitor
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(spacing: 0) {
            switch monitor.phase {
            case .needsSetup:
                SetupPrompt { openSetup() }
            default:
                PlanHeader()
                    .padding(16)
                Divider().overlay(Palette.hairline)
                SecuritySection()
                Divider().overlay(Palette.hairline)
                DeviceList()
                Divider().overlay(Palette.hairline)
                StatusBar(onSettings: openSetup)
            }
        }
        .frame(width: 360)
        .background(Palette.panelBackground)
        .environment(\.colorScheme, .dark)
    }

    private func openSetup() {
        openWindow(id: "setup")
        NSApp.activate()
    }
}

// MARK: - Header

private struct PlanHeader: View {
    @Environment(Monitor.self) private var monitor

    var body: some View {
        let forecast = monitor.forecast
        let used = Format.split(monitor.cycleTotal.total)
        HStack(alignment: .center, spacing: 18) {
            QuotaRing(fraction: forecast.fractionOfCapUsed, status: forecast.status)
                .frame(width: 96, height: 96)

            VStack(alignment: .leading, spacing: 6) {
                Text("THIS CYCLE")
                    .font(.caption2.weight(.semibold))
                    .tracking(1.2)
                    .foregroundStyle(Palette.inkFaint)

                HStack(alignment: .firstTextBaseline, spacing: 4) {
                    Text(used.number)
                        .font(.system(size: 30, weight: .semibold, design: .rounded))
                        .monospacedDigit()
                        .contentTransition(.numericText())
                        .foregroundStyle(Palette.ink)
                    Text(used.unit)
                        .fixedSize()
                        .font(.callout.weight(.medium))
                        .foregroundStyle(Palette.inkMuted)
                    if let cap = monitor.config.cycle.capBytes {
                        Text("/ \(Format.bytes(cap))")
                            .font(.callout)
                            .foregroundStyle(Palette.inkFaint)
                            .fixedSize()
                    }
                }
                .lineLimit(1)
                .minimumScaleFactor(0.7)

                ForecastLine(forecast: forecast, cycleEnd: monitor.cyclePeriod.end)

                HStack(spacing: 10) {
                    Label(Format.bytes(monitor.todayTotal.download), systemImage: "arrow.down")
                        .foregroundStyle(Palette.aether)
                    Label(Format.bytes(monitor.todayTotal.upload), systemImage: "arrow.up")
                        .foregroundStyle(Palette.frost)
                    Text("today").foregroundStyle(Palette.inkFaint)
                }
                .font(.caption.weight(.medium))
                .monospacedDigit()
                .labelStyle(TightLabel())
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            }
            Spacer(minLength: 0)
        }
        .animation(Motion.out, value: monitor.lastUpdate)
    }
}

private struct ForecastLine: View {
    let forecast: Forecast
    let cycleEnd: Date

    var body: some View {
        HStack(spacing: 6) {
            emoji.image(14)
            Text(message)
                .font(.caption)
                .foregroundStyle(Palette.inkMuted)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var emoji: Fluent {
        switch forecast.status {
        case .onTrack: .checkMark
        case .watch: .warning
        case .over: .moneyWithWings
        }
    }

    private var message: String {
        switch forecast.status {
        case .over:
            return "Over your plan — Jio may slow you down"
        case .watch:
            if let date = forecast.capReachedAt {
                return "Cap reached ~\(date.formatted(.dateTime.day().month(.abbreviated))) at this pace"
            }
            return "Close to your cap by \(cycleEnd.formatted(.dateTime.day().month(.abbreviated)))"
        case .onTrack:
            return "On track · ~\(Format.bytes(forecast.projectedTotal)) by \(cycleEnd.formatted(.dateTime.day().month(.abbreviated)))"
        }
    }
}

private struct TightLabel: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 3) { configuration.icon.imageScale(.small); configuration.title.lineLimit(1).fixedSize() }
    }
}

// MARK: - Devices

private struct DeviceList: View {
    @Environment(Monitor.self) private var monitor
    @State private var editing: DeviceID?

    var body: some View {
        let rows = monitor.rows
        let peak = max(rows.map(\.today.total).max() ?? 0, 1)
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Text("DEVICES · TODAY")
                    .font(.caption2.weight(.semibold))
                    .tracking(1.2)
                    .foregroundStyle(Palette.inkFaint)
                Spacer()
                Text("\(rows.filter(\.isOnline).count) online")
                    .fixedSize()
                    .font(.caption2)
                    .foregroundStyle(Palette.inkFaint)
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 6)

            if rows.isEmpty {
                HStack(spacing: 10) {
                    Mascot.alert.image(height: 40)
                    Text("Listening for devices on your network…")
                        .fixedSize(horizontal: false, vertical: true)
                        .font(.callout)
                        .foregroundStyle(Palette.inkMuted)
                }
                .padding(16)
            }

            ForEach(rows) { row in
                DeviceRow(row: row, peak: peak, isEditing: editing == row.id) { newName in
                    if let newName { monitor.rename(row.id, to: newName) }
                    editing = nil
                }
                .contextMenu {
                    Button("Rename…") { editing = row.id }
                }
                .onTapGesture(count: 2) { editing = row.id }
            }

            if monitor.hasUnmeasuredDevices {
                Label("Wired devices aren't metered by this router.", systemImage: "info.circle")
                    .font(.caption2)
                    .fixedSize(horizontal: false, vertical: true)
                    .foregroundStyle(Palette.inkFaint)
                    .padding(.horizontal, 16)
                    .padding(.top, 6)
            }
        }
        .padding(.bottom, 12)
    }
}

private struct DeviceRow: View {
    let row: Monitor.Row
    let peak: UInt64
    let isEditing: Bool
    let onCommit: (String?) -> Void

    @State private var draft = ""
    @FocusState private var focused: Bool

    var body: some View {
        HStack(spacing: 10) {
            ZStack(alignment: .bottomTrailing) {
                icon.image(22)
                    .frame(width: 30, height: 30)
                    .background(Circle().fill(Palette.card))
                Circle()
                    .fill(row.isOnline ? Palette.elven : Palette.inkFaint)
                    .frame(width: 7, height: 7)
                    .overlay(Circle().stroke(Palette.night, lineWidth: 1.5))
            }

            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    if isEditing {
                        TextField("Name", text: $draft)
                            .textFieldStyle(.plain)
                            .font(.callout.weight(.medium))
                            .focused($focused)
                            .onSubmit { onCommit(draft) }
                            .onExitCommand { onCommit(nil) }
                            .onAppear { draft = row.name; focused = true }
                    } else {
                        Text(row.name)
                            .font(.callout.weight(.medium))
                            .foregroundStyle(Palette.ink)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    if row.isMeasured {
                        Text(Format.bytes(row.today.total))
                            .font(.callout.weight(.medium))
                            .monospacedDigit()
                            .fixedSize()
                            .layoutPriority(1)
                            .contentTransition(.numericText())
                            .foregroundStyle(row.today.total > 0 ? Palette.ink : Palette.inkFaint)
                    } else {
                        Text("not metered")
                            .font(.caption)
                            .fixedSize()
                            .layoutPriority(1)
                            .foregroundStyle(Palette.inkFaint)
                    }
                }
                UsageBar(fraction: row.isMeasured ? Double(row.today.total) / Double(peak) : 0,
                         downloadShare: row.today.total > 0 ? Double(row.today.download) / Double(row.today.total) : 1)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 6)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    /// Best guess from the name; a proper device-type classifier (mDNS, vendor, DHCP) replaces this later.
    private var icon: Fluent {
        let n = row.name.lowercased()
        if n.contains("settop") || n.contains("tv") || n.contains("chromecast") || n.contains("firestick") { return .television }
        if n.contains("playstation") || n.contains("xbox") || n.contains("switch") { return .videoGame }
        if n.contains("iphone") || n.contains("android") || n.contains("galaxy") || n.contains("pixel") || n.contains("phone") { return .mobilePhone }
        if n.contains("mac") || n.contains("book") || n.contains("thinkpad") || n.contains("laptop") || n.contains("omarchy") { return .laptop }
        if row.isWired { return .desktop }
        if row.id.isPrivateAddress { return .mobilePhone } // phones are the usual private-MAC devices
        return .desktop
    }
}

/// Download (Aether) and upload (Frost) share of today's usage, scaled against the busiest device.
/// Animated with a transform (scaleEffect), not width, per the performance rules.
private struct UsageBar: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let fraction: Double
    let downloadShare: Double

    var body: some View {
        Capsule()
            .fill(Palette.card)
            .frame(height: 4)
            .overlay(alignment: .leading) {
                GeometryReader { geo in
                    HStack(spacing: 0) {
                        Palette.aether.frame(width: geo.size.width * downloadShare)
                        Palette.frost
                    }
                    .clipShape(Capsule())
                    .scaleEffect(x: max(fraction, fraction > 0 ? 0.02 : 0), y: 1, anchor: .leading)
                    .animation(reduceMotion ? nil : Motion.move, value: fraction)
                }
            }
    }
}

// MARK: - Status bar

private struct StatusBar: View {
    @Environment(Monitor.self) private var monitor
    @Environment(\.openWindow) private var openWindow
    let onSettings: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Circle().fill(dotColor).frame(width: 7, height: 7)
            statusText
                .font(.caption)
                .foregroundStyle(Palette.inkMuted)
                .lineLimit(1)
            Spacer()
            Button { openWindow(id: "main"); NSApp.activate() } label: { Image(systemName: "macwindow") }
                .help("Open Bandalf")
            Button { monitor.refreshNow() } label: { Image(systemName: "arrow.clockwise") }
                .help("Refresh now")
            Button(action: onSettings) { Image(systemName: "gearshape") }
                .help("Router & plan settings")
            Button { NSApplication.shared.terminate(nil) } label: { Image(systemName: "power") }
                .help("Quit Bandalf")
                .keyboardShortcut("q")
        }
        .buttonStyle(PressableStyle())
        .foregroundStyle(Palette.inkMuted)
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    private var dotColor: Color {
        switch monitor.phase {
        case .live: Palette.elven
        case .connecting, .needsSetup: Palette.ember
        case .failed: Palette.mordor
        }
    }

    @ViewBuilder private var statusText: some View {
        switch monitor.phase {
        case .live:
            if let last = monitor.lastUpdate {
                Text("Jio AirFiber · updated \(last, style: .relative) ago")
            } else {
                Text("Jio AirFiber · live")
            }
        case .connecting: Text("Connecting to your router…")
        case .needsSetup: Text("Not set up")
        case .failed(let why): Text(why).help(why)
        }
    }
}

// MARK: - First run

private struct SetupPrompt: View {
    let action: () -> Void

    var body: some View {
        VStack(spacing: 14) {
            Mascot.hero.image(height: 120)
                .shadow(color: Palette.aether.opacity(0.35), radius: 18)
            Text("Bandalf guards your network")
                .font(.headline)
                .foregroundStyle(Palette.ink)
            Text("Connect your router to see who's using your data, and keep an eye on your plan.")
                .font(.callout)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .foregroundStyle(Palette.inkMuted)
            Button("Connect your router", action: action)
                .buttonStyle(ChipButtonStyle(prominent: true))
                .padding(.top, 4)
        }
        .padding(24)
    }
}
