// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import BandalfStore
import Charts
import SecurityKit
import SwiftUI

/// The full app window: Overview, Devices, Usage, Security, Settings.
struct MainWindow: View {
    enum Section: String, CaseIterable, Identifiable {
        case overview = "Overview", ask = "Ask Bandalf", map = "Network Map", devices = "Devices", usage = "Usage", security = "Security", settings = "Settings"
        var id: String { rawValue }
        var icon: Fluent {
            switch self {
            case .overview: .sparkles
            case .ask: .mage
            case .map: .eyes
            case .devices: .laptop
            case .usage: .highVoltage
            case .security: .shield
            case .settings: .locked
            }
        }
    }

    @State private var section: Section = .overview

    var body: some View {
        NavigationSplitView {
            List(Section.allCases, selection: $section) { s in
                Label { Text(s.rawValue) } icon: { s.icon.image(18) }
                    .tag(s)
            }
            .navigationSplitViewColumnWidth(min: 180, ideal: 200)
            .scrollContentBackground(.hidden)
            .background(Palette.night)
        } detail: {
            Group {
                switch section {
                case .overview: OverviewPage()
                case .ask: ChatPage()
                case .map: NetworkMapPage()
                case .devices: DevicesPage()
                case .usage: UsagePage()
                case .security: SecurityWindow()
                case .settings: SettingsPage()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Palette.panelBackground)
        }
        .environment(\.colorScheme, .dark)
        .frame(minWidth: 900, minHeight: 620)
    }
}

// MARK: - Shared pieces

struct Card<Content: View>: View {
    var title: String?
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let title {
                Text(title).font(.headline).foregroundStyle(Palette.ink)
            }
            content
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 16).fill(Palette.card))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(Palette.hairline))
    }
}

/// Stacked download/upload bars. Optional daily-budget rule (cap ÷ days in cycle).
struct UsageChart: View {
    let points: [UsagePoint]
    var unit: Calendar.Component = .day
    var budgetPerStep: UInt64?

    var body: some View {
        Chart {
            ForEach(points) { p in
                BarMark(x: .value("Time", p.start, unit: unit), y: .value("GB", gb(p.bytes.download)))
                    .foregroundStyle(by: .value("Direction", "Download"))
                    .cornerRadius(3)
                BarMark(x: .value("Time", p.start, unit: unit), y: .value("GB", gb(p.bytes.upload)))
                    .foregroundStyle(by: .value("Direction", "Upload"))
                    .cornerRadius(3)
            }
            if let budgetPerStep {
                RuleMark(y: .value("Budget", gb(budgetPerStep)))
                    .lineStyle(StrokeStyle(lineWidth: 1, dash: [4, 4]))
                    .foregroundStyle(Palette.ember.opacity(0.8))
                    .annotation(position: .top, alignment: .trailing) {
                        Text("daily budget").font(.caption2).foregroundStyle(Palette.ember)
                    }
            }
        }
        .chartForegroundStyleScale(["Download": Palette.aether, "Upload": Palette.frost])
        .chartYAxisLabel("GB")
        .chartLegend(position: .top, alignment: .leading)
    }

    private func gb(_ b: UInt64) -> Double { Double(b) / 1_000_000_000 }
}

// MARK: - Overview

struct OverviewPage: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(Monitor.self) private var monitor
    @Environment(SecurityCenter.self) private var security
    @State private var daily: [UsagePoint] = []

    var body: some View {
        let f = monitor.forecast
        let used = Format.split(monitor.cycleTotal.total)
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .center, spacing: 28) {
                    QuotaRing(fraction: f.fractionOfCapUsed, status: f.status, lineWidth: 16)
                        .frame(width: 180, height: 180)
                    VStack(alignment: .leading, spacing: 8) {
                        Text("This cycle").font(.callout).foregroundStyle(Palette.inkMuted)
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text(used.number).font(.system(size: 56, weight: .semibold, design: .rounded))
                                .monospacedDigit().contentTransition(.numericText()).foregroundStyle(Palette.ink)
                            Text(used.unit).font(.title3.weight(.medium)).foregroundStyle(Palette.inkMuted)
                            if let cap = monitor.config.cycle.capBytes {
                                Text("of \(Format.bytes(cap))").font(.title3).foregroundStyle(Palette.inkFaint)
                            }
                        }
                        Text(forecastText(f)).font(.callout).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
                        HStack(spacing: 16) {
                            stat("Today", monitor.todayTotal.total)
                            stat("Projected", f.projectedTotal)
                            stat("Devices", UInt64(monitor.rows.count), raw: true)
                        }
                        .padding(.top, 4)
                    }
                    Spacer(minLength: 0)
                    mascot.image(height: 150)
                        .shadow(color: Palette.aether.opacity(0.3), radius: 20)
                }
                .padding(.bottom, 4)

                Card(title: "Daily usage this cycle") {
                    UsageChart(points: daily, unit: .day, budgetPerStep: dailyBudget)
                        .frame(height: 220)
                }

                HStack(alignment: .top, spacing: 18) {
                    Card(title: "Top devices this cycle") {
                        let top = Array(monitor.rows.filter(\.isMeasured).sorted { $0.cycle.total > $1.cycle.total }.prefix(5))
                        let peak = max(top.first?.cycle.total ?? 1, 1)
                        ForEach(top) { r in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(r.name).font(.callout).foregroundStyle(Palette.ink).lineLimit(1)
                                    Spacer()
                                    Text(Format.bytes(r.cycle.total)).font(.callout).monospacedDigit().foregroundStyle(Palette.inkMuted)
                                }
                                Capsule().fill(Palette.card).frame(height: 6)
                                    .overlay(alignment: .leading) {
                                        Capsule().fill(Palette.signature)
                                            .scaleEffect(x: Double(r.cycle.total) / Double(peak), y: 1, anchor: .leading)
                                            .animation(reduceMotion ? nil : Motion.move, value: r.cycle.total)
                                    }
                            }
                        }
                        if top.isEmpty { Text("Usage appears after a few minutes of polling.").font(.callout).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true) }
                    }
                    Card(title: "Security") {
                        SecuritySection().padding(-16)
                    }
                }
            }
            .padding(28)
        }
        .task(id: monitor.lastUpdate) { daily = monitor.series(in: monitor.cyclePeriod, step: 86_400) }
    }

    private var mascot: Mascot {
        if security.findings.contains(where: { $0.finding.priority >= .high }) || monitor.forecast.status == .over { return .alert }
        if monitor.forecast.status == .onTrack && security.lastScanAt != nil && security.openCount == 0 { return .celebrate }
        return .hero
    }

    private var dailyBudget: UInt64? {
        guard let cap = monitor.config.cycle.capBytes else { return nil }
        let days = max(1, Calendar.current.dateComponents([.day], from: monitor.cyclePeriod.start, to: monitor.cyclePeriod.end).day ?? 30)
        return cap / UInt64(days)
    }

    private func forecastText(_ f: Forecast) -> String {
        let end = monitor.cyclePeriod.end.formatted(.dateTime.day().month(.wide))
        switch f.status {
        case .over: return "You're over your plan. Jio may slow your connection until the cycle resets on \(end)."
        case .watch:
            if let d = f.capReachedAt { return "At this pace you'll hit your cap around \(d.formatted(.dateTime.day().month(.wide))). Cycle resets \(end)." }
            return "Close to your cap. Cycle resets \(end)."
        case .onTrack: return "On track. Cycle resets \(end)."
        }
    }

    private func stat(_ label: String, _ value: UInt64, raw: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(raw ? "\(value)" : Format.bytes(value)).font(.title3.weight(.semibold)).monospacedDigit().foregroundStyle(Palette.ink)
            Text(label).font(.caption).foregroundStyle(Palette.inkFaint)
        }
    }
}

// MARK: - Devices

struct DevicesPage: View {
    @Environment(Monitor.self) private var monitor
    @Environment(SecurityCenter.self) private var security
    @State private var selected: DeviceID?

    var body: some View {
        HStack(spacing: 0) {
            List(monitor.rows, selection: $selected) { r in
                HStack(spacing: 10) {
                    DeviceIcon(row: r).frame(width: 28, height: 28)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(r.name).foregroundStyle(Palette.ink).lineLimit(1)
                        Text(r.ipv4 ?? r.id.mac).font(.caption).foregroundStyle(Palette.inkFaint)
                    }
                    Spacer()
                    Text(r.isMeasured ? Format.bytes(r.today.total) : "—").font(.caption).monospacedDigit().foregroundStyle(Palette.inkMuted)
                }
                .tag(r.id)
            }
            .scrollContentBackground(.hidden)
            .frame(width: 300)
            Divider().overlay(Palette.hairline)
            if let id = selected ?? monitor.rows.first?.id, let row = monitor.rows.first(where: { $0.id == id }) {
                DeviceDetail(row: row).id(row.id)
            } else {
                Text("No devices yet").foregroundStyle(Palette.inkMuted).frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }
}

struct DeviceIcon: View {
    let row: Monitor.Row
    var body: some View {
        DeviceGlyph.for(name: row.name, isWired: row.isWired, isPrivate: row.id.isPrivateAddress).image(22)
            .frame(width: 28, height: 28)
            .background(Circle().fill(Palette.card))
            .overlay(alignment: .bottomTrailing) {
                Circle().fill(row.isOnline ? Palette.elven : Palette.inkFaint).frame(width: 7, height: 7)
                    .overlay(Circle().stroke(Palette.night, lineWidth: 1.5))
            }
    }
}

enum DeviceGlyph {
    static func `for`(name: String, isWired: Bool, isPrivate: Bool) -> Fluent {
        let n = name.lowercased()
        if n.contains("settop") || n.contains("tv") || n.contains("chromecast") || n.contains("firestick") { return .television }
        if n.contains("playstation") || n.contains("xbox") || n.contains("switch") { return .videoGame }
        if n.contains("iphone") || n.contains("android") || n.contains("galaxy") || n.contains("pixel") || n.contains("phone") { return .mobilePhone }
        if n.contains("mac") || n.contains("book") || n.contains("thinkpad") || n.contains("laptop") || n.contains("omarchy") { return .laptop }
        if isWired { return .desktop }
        return isPrivate ? .mobilePhone : .desktop
    }
}

struct DeviceDetail: View {
    @Environment(Monitor.self) private var monitor
    @Environment(SecurityCenter.self) private var security
    let row: Monitor.Row
    @State private var week: [UsagePoint] = []
    @State private var name = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 14) {
                    DeviceGlyph.for(name: row.name, isWired: row.isWired, isPrivate: row.id.isPrivateAddress).image(56)
                    VStack(alignment: .leading, spacing: 4) {
                        TextField("Name", text: $name)
                            .textFieldStyle(.plain)
                            .font(.title2.weight(.semibold))
                            .foregroundStyle(Palette.ink)
                            .onSubmit { monitor.rename(row.id, to: name) }
                        Text([row.ipv4, row.id.mac, row.isWired ? "Wired" : "Wi-Fi", row.isOnline ? "Online" : "Offline"].compactMap { $0 }.joined(separator: " · "))
                            .font(.callout).foregroundStyle(Palette.inkMuted)
                    }
                }
                HStack(spacing: 18) {
                    Card(title: "Today") { Text(row.isMeasured ? Format.bytes(row.today.total) : "Not metered").font(.title.weight(.semibold)).foregroundStyle(Palette.ink) }
                    Card(title: "This cycle") { Text(row.isMeasured ? Format.bytes(row.cycle.total) : "Not metered").font(.title.weight(.semibold)).foregroundStyle(Palette.ink) }
                }
                if row.isMeasured {
                    Card(title: "Last 7 days") { UsageChart(points: week, unit: .day).frame(height: 200) }
                } else {
                    Card { Text("This router doesn't count bytes for wired devices. Its usage is part of the gap between your MyJio total and what Bandalf measures.").font(.callout).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true) }
                }
                let issues = security.findings.filter { f in row.ipv4.map { f.finding.target.contains($0) } ?? false }
                Card(title: issues.isEmpty ? "Security: nothing found" : "Security: \(issues.count) finding\(issues.count == 1 ? "" : "s")") {
                    ForEach(issues) { item in
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            SeverityChip(finding: item.finding)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.finding.title).font(.callout).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                                if let fix = item.finding.fix { Text(fix).font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true) }
                            }
                        }
                    }
                    if issues.isEmpty { Text(security.lastScanAt == nil ? "Run a scan from the Security section." : "Bandalf found no problems on this device in the last scan.").font(.callout).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true) }
                }
                let v6 = monitor.ipv6ByDevice[row.id] ?? []
                if !v6.isEmpty {
                    Card(title: "IPv6 addresses") {
                        ForEach(v6, id: \.self) { Text($0).font(.caption.monospaced()).foregroundStyle(Palette.inkMuted).textSelection(.enabled) }
                    }
                }
            }
            .padding(28)
        }
        .task(id: monitor.lastUpdate) {
            name = row.name
            let end = Calendar.current.startOfDay(for: .now).addingTimeInterval(86_400)
            week = monitor.series(in: DateInterval(start: end.addingTimeInterval(-7 * 86_400), end: end), step: 86_400, device: row.id)
        }
    }
}

// MARK: - Usage

struct UsagePage: View {
    enum Range: String, CaseIterable, Identifiable {
        case day = "24 hours", week = "7 days", cycle = "This cycle"
        var id: String { rawValue }
    }
    @Environment(Monitor.self) private var monitor
    @State private var range: Range = .cycle
    @State private var points: [UsagePoint] = []

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    Text("Usage").font(.largeTitle.weight(.semibold)).foregroundStyle(Palette.ink)
                    Spacer()
                    Picker("Range", selection: $range) { ForEach(Range.allCases) { Text($0.rawValue).tag($0) } }
                        .pickerStyle(.segmented).frame(width: 320)
                }
                Card {
                    UsageChart(points: points, unit: range == .day ? .hour : .day).frame(height: 280)
                    let total = points.reduce(ByteCounters.zero) { $0 + $1.bytes }
                    HStack(spacing: 18) {
                        Label(Format.bytes(total.download), systemImage: "arrow.down").foregroundStyle(Palette.aether)
                        Label(Format.bytes(total.upload), systemImage: "arrow.up").foregroundStyle(Palette.frost)
                        Text("in \(range.rawValue.lowercased())").foregroundStyle(Palette.inkFaint)
                    }
                    .font(.callout.weight(.medium)).monospacedDigit()
                }
                Card(title: "By device this cycle") {
                    ForEach(monitor.rows.filter(\.isMeasured)) { r in
                        HStack {
                            DeviceIcon(row: r)
                            Text(r.name).foregroundStyle(Palette.ink)
                            Spacer()
                            Text("↓ \(Format.bytes(r.cycle.download))").foregroundStyle(Palette.aether)
                            Text("↑ \(Format.bytes(r.cycle.upload))").foregroundStyle(Palette.frost).frame(width: 90, alignment: .trailing)
                        }
                        .font(.callout).monospacedDigit()
                    }
                }
            }
            .padding(28)
        }
        .task(id: "\(range.rawValue)\(monitor.lastUpdate?.timeIntervalSince1970 ?? 0)") { points = load() }
    }

    private func load() -> [UsagePoint] {
        let now = Date.now
        switch range {
        case .day:
            let end = Calendar.current.dateInterval(of: .hour, for: now)!.end
            return monitor.series(in: DateInterval(start: end.addingTimeInterval(-86_400), end: end), step: 3_600)
        case .week:
            let end = Calendar.current.startOfDay(for: now).addingTimeInterval(86_400)
            return monitor.series(in: DateInterval(start: end.addingTimeInterval(-7 * 86_400), end: end), step: 86_400)
        case .cycle:
            return monitor.series(in: monitor.cyclePeriod, step: 86_400)
        }
    }
}

// MARK: - Settings

struct SettingsPage: View {
    @Environment(Monitor.self) private var monitor
    @Environment(SecurityCenter.self) private var security
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        @Bindable var security = security
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("Settings").font(.largeTitle.weight(.semibold)).foregroundStyle(Palette.ink)
                Card(title: "Router & plan") {
                    Text("\(monitor.config.username)@\(monitor.config.host) · \(monitor.config.capGB > 0 ? "\(Int(monitor.config.capGB)) GB plan" : "Unlimited") · cycle starts on day \(monitor.config.cycleStartDay)")
                        .foregroundStyle(Palette.inkMuted)
                    Button("Change router or plan…") { openWindow(id: "setup"); NSApp.activate() }
                        .buttonStyle(ChipButtonStyle())
                }
                Card(title: "Security checks") {
                    Toggle(isOn: Binding(get: { security.defaultLoginConsent == true }, set: { security.defaultLoginConsent = $0 })) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Check devices for factory passwords").foregroundStyle(Palette.ink)
                            Text("Tries each device's published default login once (nuclei default-login checks). Your network only.")
                                .font(.caption).foregroundStyle(Palette.inkMuted)
                        }
                    }
                    .toggleStyle(.switch)
                    Text("Tools in use: nuclei + nuclei-templates (MIT), osquery (Apache-2.0), CISA KEV (public domain), Bandalf's port probe and UPnP audit.")
                        .font(.caption).foregroundStyle(Palette.inkFaint)
                }
                AssistantsCard()
                Card(title: "Credits") {
                    Text("Fluent Emoji © Microsoft (MIT). Bandalf is free software under the GNU GPL v3 or later.")
                        .font(.caption).foregroundStyle(Palette.inkMuted)
                }
            }
            .padding(28)
        }
    }
}
