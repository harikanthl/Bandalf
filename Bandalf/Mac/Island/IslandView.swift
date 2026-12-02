// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import SecurityKit
import SwiftUI

/// What the island leads with: data use (lay default) or security posture.
enum IslandFocus: String, CaseIterable, Identifiable {
    case data, security
    var id: String { rawValue }
    var label: String { self == .data ? "Data use" : "Security" }
}

struct IslandView: View {
    let model: IslandModel
    let open: () -> Void
    let dismiss: () -> Void

    @Environment(Monitor.self) private var monitor
    @Environment(SecurityCenter.self) private var security
    @AppStorage("island.focus") private var focus: IslandFocus = .data

    private var expanded: Bool { model.mode != .compact }
    private var posture: SecurityPosture { security.posture(untrustedDevices: monitor.untrusted.count) }

    var body: some View {
        VStack(spacing: 0) {
            ZStack(alignment: .top) {
                shape.fill(.black)
                content
                    .frame(width: model.size.width, height: model.size.height, alignment: .top)
                    .clipped()
            }
            .frame(width: model.size.width, height: model.size.height)
            .shadow(color: .black.opacity(expanded ? 0.45 : 0), radius: 18, y: 8)
            Spacer(minLength: 0)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .environment(\.colorScheme, .dark)
        .onChange(of: monitor.lastUpdate) { record() }
        .onAppear { record() }
    }

    private var shape: UnevenRoundedRectangle {
        let bottom: CGFloat = expanded ? 26 : (model.hasNotch ? 12 : 13)
        let top: CGFloat = model.hasNotch ? 0 : (expanded ? 18 : 13)
        return UnevenRoundedRectangle(topLeadingRadius: top, bottomLeadingRadius: bottom,
                                      bottomTrailingRadius: bottom, topTrailingRadius: top, style: .continuous)
    }

    private func record() {
        guard let at = monitor.lastUpdate else { return }
        model.record(down: monitor.liveRates.values.reduce(0) { $0 + $1.down }, at: at)
    }

    @ViewBuilder private var content: some View {
        switch model.mode {
        case .compact: Group { focus == .security ? AnyView(securityCompact) : AnyView(compact) }.transition(.opacity)
        case .expanded:
            Group {
                if focus == .security { IslandSecurityCard(open: open) } else { IslandCard(open: open) }
            }
            .transition(.opacity.combined(with: .scale(scale: 0.96, anchor: .top)))
        case .alert(let shown): IslandAlert(shown: shown, open: open, dismiss: dismiss)
            .transition(.opacity.combined(with: .scale(scale: 0.96, anchor: .top)))
        case .approval: IslandApproval()
            .transition(.opacity.combined(with: .scale(scale: 0.96, anchor: .top)))
        }
    }

    // MARK: Compact

    private var compact: some View {
        HStack(spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "arrow.down").font(.system(size: 9, weight: .bold)).foregroundStyle(Palette.aether)
                Sparkline(values: model.downHistory).stroke(Palette.signature, style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
                    .frame(width: 34, height: 12)
            }
            .frame(maxWidth: .infinity)
            if model.hasNotch { Color.clear.frame(width: model.notchWidth) } else {
                Text(speed).font(.system(size: 10, weight: .medium).monospacedDigit()).foregroundStyle(Palette.inkMuted)
            }
            HStack(spacing: 5) {
                MiniRing(fraction: monitor.forecast.fractionOfCapUsed, status: monitor.forecast.status)
                    .frame(width: 13, height: 13)
                if let f = monitor.forecast.fractionOfCapUsed {
                    Text(f, format: .percent.precision(.fractionLength(0)))
                        .font(.system(size: 10, weight: .semibold).monospacedDigit()).foregroundStyle(Palette.ink)
                }
            }
            .frame(maxWidth: .infinity)
        }
        .frame(height: model.compactSize.height)
        .opacity(monitor.phase == .live ? 1 : 0.5)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Bandalf: \(speed) download, \(monitor.forecast.fractionOfCapUsed.map { "\(Int($0 * 100)) percent of plan used" } ?? "no plan cap")")
    }

    // MARK: Compact (security)

    private var securityCompact: some View {
        let p = posture
        return HStack(spacing: 0) {
            HStack(spacing: 4) {
                Image(systemName: p.level == .good ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                    .font(.system(size: 11, weight: .semibold)).foregroundStyle(p.level.color)
                if p.urgent > 0 {
                    Text("\(p.urgent)").font(.system(size: 10, weight: .semibold).monospacedDigit()).foregroundStyle(Palette.ink)
                }
            }
            .frame(maxWidth: .infinity)
            if model.hasNotch { Color.clear.frame(width: model.notchWidth) } else {
                Text(p.headline).font(.system(size: 10, weight: .medium)).foregroundStyle(Palette.inkMuted).lineLimit(1)
                    .frame(maxWidth: 170)
            }
            HStack(spacing: 4) {
                Image(systemName: "globe").font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(p.exposed > 0 ? Palette.ember : Palette.inkFaint)
                Text("\(p.exposed)").font(.system(size: 10, weight: .semibold).monospacedDigit())
                    .foregroundStyle(p.exposed > 0 ? Palette.ink : Palette.inkFaint)
            }
            .frame(maxWidth: .infinity)
        }
        .frame(height: model.compactSize.height)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Bandalf security: \(p.headline). \(p.exposed) exposed to the internet.")
    }

    private var speed: String {
        let down = model.downHistory.last ?? 0
        return ByteCountFormatter.string(fromByteCount: Int64(down), countStyle: .decimal) + "/s"
    }
}

// MARK: - Expanded card

private struct IslandCard: View {
    let open: () -> Void
    @Environment(Monitor.self) private var monitor
    @Environment(SecurityCenter.self) private var security

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Mascot.badge.image(height: 20)
                Text("Bandalf").font(.subheadline.weight(.semibold)).foregroundStyle(Palette.ink)
                Circle().fill(monitor.phase == .live ? Palette.elven : Palette.ember).frame(width: 6, height: 6)
                status.font(.caption).foregroundStyle(Palette.inkMuted).lineLimit(1)
                Spacer()
                Button("Open", action: open).buttonStyle(ChipButtonStyle())
            }
            HStack(alignment: .top, spacing: 18) {
                QuotaRing(fraction: monitor.forecast.fractionOfCapUsed, status: monitor.forecast.status, lineWidth: 7)
                    .frame(width: 84, height: 84)
                VStack(alignment: .leading, spacing: 6) {
                    stat("Today", Format.bytes(monitor.todayTotal.total))
                    stat("This cycle", cycleText)
                    Text(forecastText).font(.caption).foregroundStyle(forecastColor).fixedSize(horizontal: false, vertical: true)
                    Label(securityText, systemImage: security.openCount == 0 ? "checkmark.shield" : "exclamationmark.shield")
                        .font(.caption).foregroundStyle(security.openCount == 0 ? Palette.elven : Palette.ember)
                }
                .frame(width: 180, alignment: .leading)
                VStack(alignment: .leading, spacing: 6) {
                    Text("Top today").font(.caption2.weight(.semibold)).foregroundStyle(Palette.inkFaint)
                    ForEach(top) { r in
                        HStack(spacing: 6) {
                            DeviceGlyph.for(r).image(16)
                            Text(r.name).font(.caption).foregroundStyle(Palette.ink).lineLimit(1)
                            Spacer(minLength: 4)
                            Text(Format.bytes(r.today.total)).font(.caption.monospacedDigit()).foregroundStyle(Palette.inkMuted)
                        }
                    }
                    if top.isEmpty { Text("Nothing yet today").font(.caption).foregroundStyle(Palette.inkFaint) }
                }
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 14)
        .padding(.bottom, 16)
    }

    private var top: [Monitor.Row] { Array(monitor.rows.filter { $0.isMeasured && $0.today.total > 0 }.prefix(3)) }

    private func stat(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label).font(.caption).foregroundStyle(Palette.inkMuted)
            Spacer(minLength: 4)
            Text(value).font(.callout.weight(.semibold).monospacedDigit()).foregroundStyle(Palette.ink)
        }
    }

    private var cycleText: String {
        let used = Format.bytes(monitor.cycleTotal.total)
        guard let cap = monitor.config.cycle.capBytes else { return used }
        return "\(used) of \(Format.bytes(cap))"
    }

    private var forecastText: String {
        let f = monitor.forecast
        if let at = f.capReachedAt { return "At this pace you'll reach the cap \(at.formatted(.dateTime.month(.abbreviated).day()))." }
        guard monitor.config.cycle.capBytes != nil else { return "Unlimited plan." }
        return "On track: about \(Format.bytes(f.projectedTotal)) by the end of the cycle."
    }

    private var forecastColor: Color {
        switch monitor.forecast.status {
        case .onTrack: Palette.inkMuted
        case .watch: Palette.ember
        case .over: Palette.mordor
        }
    }

    private var securityText: String {
        switch security.openCount {
        case 0: "No open security issues"
        case 1: "1 security issue to look at"
        case let n: "\(n) security issues to look at"
        }
    }

    @ViewBuilder private var status: some View {
        switch monitor.phase {
        case .live:
            if let last = monitor.lastUpdate { Text("Live · \(last, style: .relative) ago") } else { Text("Live") }
        case .connecting: Text("Connecting to the router…")
        case .needsSetup: Text("Not set up yet")
        case .failed: Text("Can't reach the router")
        }
    }
}

// MARK: - Expanded card (security)

private struct IslandSecurityCard: View {
    let open: () -> Void
    @Environment(Monitor.self) private var monitor
    @Environment(SecurityCenter.self) private var security
    @AppStorage("island.expert") private var expert = false

    var body: some View {
        let p = security.posture(untrustedDevices: monitor.untrusted.count)
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: p.level == .good ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                    .foregroundStyle(p.level.color)
                Text(p.headline).font(.subheadline.weight(.semibold)).foregroundStyle(Palette.ink).lineLimit(1)
                Spacer()
                if case .running(let step) = security.state {
                    Text(step).font(.caption).foregroundStyle(Palette.inkMuted).lineLimit(1)
                } else {
                    Button("Scan now") { Task { await security.scan(monitor.scanContext) } }.buttonStyle(ChipButtonStyle())
                }
                Button("Open", action: open).buttonStyle(ChipButtonStyle())
            }
            HStack(spacing: 8) {
                tile("Exploited", p.exploited, warn: p.exploited > 0, help: "On CISA's list of flaws attackers use now")
                tile("Serious", p.serious, warn: p.serious > 0, help: "High or critical")
                tile("New devices", p.untrustedDevices, warn: p.untrustedDevices > 0, help: "Not yet marked as yours")
                tile("Exposed", p.exposed, warn: p.exposed > 0, help: "Reachable from the internet")
                tile("Not PQ-ready", p.notQuantumReady, warn: false, help: "No post-quantum key exchange")
            }
            HStack(alignment: .top, spacing: 16) {
                VStack(alignment: .leading, spacing: 5) {
                    if monitor.untrusted.isEmpty {
                        Label("Every device is one you know", systemImage: "checkmark").font(.caption).foregroundStyle(Palette.inkMuted)
                    }
                    ForEach(monitor.untrusted.prefix(2)) { r in
                        HStack(spacing: 6) {
                            DeviceGlyph.for(r).image(16)
                            VStack(alignment: .leading, spacing: 0) {
                                Text(r.name).font(.caption).foregroundStyle(Palette.ink).lineLimit(1)
                                if let s = r.profile?.summary { Text(s).font(.caption2).foregroundStyle(Palette.inkFaint).lineLimit(1) }
                            }
                            Spacer(minLength: 4)
                            Button("Trust") { monitor.trust(r.id) }.buttonStyle(ChipButtonStyle()).controlSize(.small)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                VStack(alignment: .leading, spacing: 5) {
                    if expert {
                        ForEach(topFindings, id: \.id) { f in
                            Text(expertLine(f)).font(.caption2.monospaced()).foregroundStyle(Palette.inkMuted).lineLimit(1)
                        }
                    }
                    Text(scanLine(p)).font(.caption).foregroundStyle(Palette.inkFaint)
                    if let s = security.sentinel {
                        Text("Sentinel: \(s.blocked.formatted()) of \(s.queries.formatted()) lookups blocked today" + (s.blockedMalware > 0 ? ", \(s.blockedMalware) malware" : ""))
                            .font(.caption).foregroundStyle(s.blockedMalware > 0 ? Palette.ember : Palette.inkFaint).lineLimit(1)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 14)
        .padding(.bottom, 14)
    }

    private var topFindings: [Finding] {
        security.findings.map(\.finding).sorted { $0.priority > $1.priority }.prefix(3).map { $0 }
    }

    private func expertLine(_ f: Finding) -> String {
        let id = f.cves.first ?? f.rule
        return "\(f.exploitedInTheWild ? "KEV " : "")\(id) · \(f.target)"
    }

    private func scanLine(_ p: SecurityPosture) -> String {
        let age: String = switch p.scanAgeDays {
        case nil: "Never scanned"
        case 0?: "Scanned today"
        case 1?: "Scanned yesterday"
        case let d?: "Scanned \(d) days ago"
        }
        return p.scannerProblems > 0 ? "\(age) · \(p.scannerProblems) check\(p.scannerProblems == 1 ? "" : "s") couldn't run" : age
    }

    private func tile(_ label: String, _ n: Int, warn: Bool, help: String) -> some View {
        VStack(spacing: 2) {
            Text("\(n)").font(.system(size: 18, weight: .semibold, design: .rounded).monospacedDigit())
                .foregroundStyle(warn ? Palette.ember : Palette.ink)
            Text(label).font(.caption2).foregroundStyle(Palette.inkMuted).lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 6)
        .background(RoundedRectangle(cornerRadius: 10).fill(Palette.card))
        .help(help)
    }
}

extension SecurityPosture.Level {
    var color: Color {
        switch self {
        case .good: Palette.elven
        case .watch: Palette.ember
        case .act: Palette.mordor
        }
    }
}

// MARK: - Event pop-out

private struct IslandAlert: View {
    let shown: AlertCenter.Shown
    let open: () -> Void
    let dismiss: () -> Void
    @Environment(Monitor.self) private var monitor

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Mascot.alert.image(height: 56)
            VStack(alignment: .leading, spacing: 4) {
                Text(shown.title).font(.callout.weight(.semibold)).foregroundStyle(Palette.ink).lineLimit(1)
                Text(shown.body).font(.caption).foregroundStyle(Palette.inkMuted).lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    if let id = shown.device {
                        // Not mine: Bandalf can't block on this router yet, so open the router's own page to do it.
                        Button("Not mine") {
                            if let url = URL(string: "https://\(monitor.config.host)") { NSWorkspace.shared.open(url) }
                            dismiss()
                        }
                        .buttonStyle(ChipButtonStyle())
                        .help("Opens your router's admin page, where you can block it or change the Wi-Fi password")
                        Button("Trust") { monitor.trust(id); dismiss() }.buttonStyle(ChipButtonStyle(prominent: true))
                    } else {
                        Button("Dismiss", action: dismiss).buttonStyle(ChipButtonStyle())
                        Button("Open", action: open).buttonStyle(ChipButtonStyle(prominent: true))
                    }
                }
                .padding(.top, 2)
            }
        }
        .padding(.horizontal, 18)
        .padding(.top, 12)
        .padding(.bottom, 12)
    }
}

// MARK: - Assistant request

/// The approvals window's question, in the island: which tool, with what, who asked (as a claim), the time left,
/// Allow and Don't Allow. Allow works only once the request has been on screen a moment (`buttonsReady`), so a
/// click meant for something else can't approve it.
private struct IslandApproval: View {
    @Environment(AgentApprovals.self) private var approvals

    var body: some View {
        if let request = approvals.queue.first {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "wand.and.sparkles").foregroundStyle(Palette.aether)
                    Text("An assistant wants to: \(request.title)").font(.callout.weight(.semibold)).foregroundStyle(Palette.ink).lineLimit(2)
                }
                Text("Asked by an assistant that calls itself “\(request.client)”.").font(.caption).foregroundStyle(Palette.inkMuted).lineLimit(1)
                ScrollView {
                    Text(request.detail).font(.caption.monospaced()).foregroundStyle(Palette.ink)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(height: 52)
                .padding(8)
                .background(RoundedRectangle(cornerRadius: 9).fill(Palette.card))
                HStack {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let left = max(0, Int(request.expires.timeIntervalSince(context.date).rounded()))
                        Text("Refused in \(left / 60):\(String(format: "%02d", left % 60))")
                            .font(.caption2.monospacedDigit()).foregroundStyle(Palette.inkFaint)
                    }
                    if approvals.queue.count > 1 {
                        Text("· \(approvals.queue.count - 1) more").font(.caption2).foregroundStyle(Palette.inkFaint)
                    }
                    Spacer()
                    Button("Don’t Allow") { approvals.answer(request.id, allow: false) }.buttonStyle(ChipButtonStyle())
                    TimelineView(.periodic(from: .now, by: 0.25)) { _ in
                        Button("Allow") { if approvals.buttonsReady { approvals.answer(request.id, allow: true) } }
                            .buttonStyle(ChipButtonStyle(prominent: true))
                            .disabled(!approvals.buttonsReady)
                    }
                }
            }
            .padding(.horizontal, 18)
            .padding(.top, 10)
            .padding(.bottom, 12)
            .accessibilityElement(children: .contain)
            .accessibilityLabel("Assistant request: \(request.title)")
        }
    }
}

// MARK: - Pieces

private struct MiniRing: View {
    let fraction: Double?
    let status: Forecast.Status
    var body: some View {
        ZStack {
            Circle().stroke(Palette.card, lineWidth: 2.5)
            Circle().trim(from: 0, to: min(max(fraction ?? 0, 0), 1))
                .stroke(color, style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                .rotationEffect(.degrees(-90))
        }
    }
    private var color: Color {
        switch status {
        case .onTrack: Palette.frost
        case .watch: Palette.ember
        case .over: Palette.mordor
        }
    }
}

/// A line through the values, scaled to the busiest one. Flat when there's nothing yet.
struct Sparkline: Shape {
    let values: [Double]
    func path(in rect: CGRect) -> Path {
        var path = Path()
        guard values.count > 1, let peak = values.max(), peak > 0 else {
            path.move(to: CGPoint(x: rect.minX, y: rect.maxY))
            path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
            return path
        }
        let step = rect.width / CGFloat(values.count - 1)
        for (i, v) in values.enumerated() {
            let p = CGPoint(x: rect.minX + CGFloat(i) * step, y: rect.maxY - CGFloat(v / peak) * rect.height)
            i == 0 ? path.move(to: p) : path.addLine(to: p)
        }
        return path
    }
}
