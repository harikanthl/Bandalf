// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfStore
import SecurityKit
import SwiftUI

extension Severity {
    var color: Color {
        switch self {
        case .critical, .high: Palette.mordor
        case .medium: Palette.ember
        case .low: Palette.frost
        case .info: Palette.inkFaint
        }
    }
    var label: String {
        switch self {
        case .critical: "Critical"
        case .high: "High"
        case .medium: "Medium"
        case .low: "Low"
        case .info: "Info"
        }
    }
}

extension FindingSource {
    /// Credit the open-source project that found it.
    var credit: String {
        switch self {
        case .nuclei: "nuclei"
        case .osquery: "osquery"
        case .portProbe: "port probe"
        case .upnp: "miniupnp"
        case .router: "router check"
        case .quantum: "quantum-readiness probe"
        case .nvd: "NIST NVD"
        case .certificate: "certificate check"
        case .bandalf: "Bandalf"
        case .sentinel: "AdGuard Home (Sentinel)"
        }
    }
}

struct SeverityChip: View {
    let finding: Finding
    var body: some View {
        Text(finding.exploitedInTheWild ? "Exploited" : finding.priority.label)
            .font(.caption2.weight(.semibold))
            .lineLimit(1)
            .fixedSize()
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .foregroundStyle(finding.priority.color)
            .background(Capsule().fill(finding.priority.color.opacity(0.16)))
    }
}

/// The panel's security strip: status at a glance, top issues, Scan now.
struct SecuritySection: View {
    @Environment(Monitor.self) private var monitor
    @Environment(SecurityCenter.self) private var security
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let issues = security.findings.filter { $0.finding.priority >= .low }
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                (issues.isEmpty ? Fluent.shield : Fluent.warning).image(26)
                VStack(alignment: .leading, spacing: 2) {
                    Text(headline(issues))
                        .lineLimit(1)
                        .font(.callout.weight(.semibold))
                        .foregroundStyle(Palette.ink)
                    Text(subline)
                        .font(.caption)
                        .foregroundStyle(Palette.inkMuted)
                        .lineLimit(1)
                }
                Spacer()
                Button(scanLabel) { scanNow() }
                    .buttonStyle(ChipButtonStyle())
                    .disabled(isScanning)
                    .layoutPriority(1)
            }
            if security.defaultLoginConsent == nil {
                ConsentCard(security: security)
            }
            ForEach(issues.prefix(3)) { item in
                Button { open() } label: {
                    HStack(spacing: 8) {
                        SeverityChip(finding: item.finding)
                        Text(item.finding.title)
                            .font(.caption)
                            .foregroundStyle(Palette.ink)
                            .lineLimit(1)
                        Spacer(minLength: 0)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(PressableStyle())
            }
            if issues.count > 3 || !security.findings.isEmpty {
                Button("See all findings and fixes") { open() }
                    .buttonStyle(.plain)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Palette.aether)
            }
        }
        .padding(16)
    }

    private var isScanning: Bool { if case .running = security.state { true } else { false } }
    private var scanLabel: String { isScanning ? "Scanning…" : "Scan now" }

    private var subline: String {
        if case .running(let step) = security.state { return step }
        if let last = security.lastScanAt { return "Last scan \(last.formatted(.relative(presentation: .named)))" }
        return "Not scanned yet · uses nuclei, osquery and a port probe"
    }

    private func headline(_ issues: [StoredFinding]) -> String {
        if security.lastScanAt == nil && issues.isEmpty { return "Security check" }
        if issues.isEmpty { return "No issues found" }
        return "\(issues.count) issue\(issues.count == 1 ? "" : "s") to look at"
    }

    private func scanNow() {
        let ctx = monitor.scanContext
        Task { await security.scan(ctx) }
    }

    private func open() {
        openWindow(id: "security")
        NSApp.activate()
    }
}

/// Every open finding, grouped by severity, with the plain-language explanation, the fix and the evidence.
struct SecurityWindow: View {
    @Environment(SecurityCenter.self) private var security
    @State private var expanded: String?
    @AppStorage("island.expert") private var expert = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 16) {
                    (security.findings.isEmpty ? Mascot.sleep : Mascot.alert).image(height: 90)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(security.findings.isEmpty ? "All quiet on your network" : "What Bandalf found")
                            .font(.title2.weight(.semibold))
                            .foregroundStyle(Palette.ink)
                        Text("Checked with nuclei (ProjectDiscovery), osquery and Bandalf's port probe, against your own devices only. Actively exploited CVEs come from CISA's KEV list.")
                            .font(.callout)
                            .foregroundStyle(Palette.inkMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                DHCPCheckRow()
                if !security.problems.isEmpty {
                    ForEach(security.problems, id: \.self) { p in
                        Label(p, systemImage: "exclamationmark.triangle")
                            .font(.caption)
                            .foregroundStyle(Palette.ember)
                    }
                }
                ForEach(Severity.allCases.reversed(), id: \.self) { sev in
                    let group = security.findings.filter { $0.finding.priority == sev }
                    if !group.isEmpty {
                        Text("\(sev.label) · \(group.count)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(sev.color)
                        ForEach(group) { item in card(item) }
                    }
                }
            }
            .padding(24)
        }
        .frame(minWidth: 520, minHeight: 480)
        .background(Palette.panelBackground)
        .environment(\.colorScheme, .dark)
    }

    private func card(_ item: StoredFinding) -> some View {
        let f = item.finding
        let isOpen = expanded == f.id
        return VStack(alignment: .leading, spacing: 8) {
            Button { withAnimation(isOpen ? Motion.outFast : Motion.out) { expanded = isOpen ? nil : f.id } } label: {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    SeverityChip(finding: f)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(f.title).font(.callout.weight(.medium)).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                        Text("\(f.target) · found by \(f.source.credit) · since \(item.firstSeen.formatted(.dateTime.day().month(.abbreviated)))")
                            .font(.caption).foregroundStyle(Palette.inkFaint)
                    }
                    Spacer()
                    Image(systemName: "chevron.down")
                        .rotationEffect(.degrees(isOpen ? 180 : 0))
                        .foregroundStyle(Palette.inkFaint)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if isOpen {
                VStack(alignment: .leading, spacing: 8) {
                    Text(f.detail).font(.callout).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
                    if let fix = f.fix, !fix.isEmpty {
                        Label { Text(fix).fixedSize(horizontal: false, vertical: true) } icon: { Fluent.checkMark.image(16) }
                            .font(.callout).foregroundStyle(Palette.ink)
                    }
                    if !f.cves.isEmpty {
                        Text(f.cves.joined(separator: ", ")).font(.caption.monospaced()).foregroundStyle(Palette.inkMuted)
                    }
                    if expert, !AttackMapping.techniques(for: f).isEmpty {
                        HStack(spacing: 6) {
                            ForEach(AttackMapping.techniques(for: f), id: \.id) { t in
                                Link("\(t.framework) \(t.id)", destination: t.url)
                                    .font(.caption.monospaced())
                                    .help(t.name)
                            }
                        }
                    }
                    if expert, let p = f.epss, let pct = f.epssPercentile {
                        Text("EPSS: " + EPSS.describe(probability: p, percentile: pct))
                            .font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
                    }
                    ForEach(f.evidence.prefix(6), id: \.self) { e in
                        Text("· \(e)").font(.caption.monospaced()).foregroundStyle(Palette.inkFaint).lineLimit(2).textSelection(.enabled)
                    }
                }
                .transition(.asymmetric(insertion: .opacity.combined(with: .offset(y: -4)), removal: .opacity))
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 12).fill(Palette.card))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Palette.hairline))
    }
}

/// One-time opt-in for factory-password checks. Plain about what it does and doesn't do.
private struct ConsentCard: View {
    let security: SecurityCenter
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Fluent.locked.image(18)
                Text("Check your devices for factory passwords?")
                    .font(.caption.weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
                    .foregroundStyle(Palette.ink)
            }
            Text("Cameras and routers often ship with logins like admin/admin. Bandalf tries each device's published default once. Only on your own network, never guessing.")
                .font(.caption)
                .foregroundStyle(Palette.inkMuted)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Not now") { security.defaultLoginConsent = false }
                    .buttonStyle(ChipButtonStyle())
                Button("Allow") { security.defaultLoginConsent = true }
                    .buttonStyle(ChipButtonStyle(prominent: true))
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 10).fill(Palette.card))
    }
}

/// On-demand rogue DHCP check (needs the administrator password, so it isn't part of the automatic scan).
private struct DHCPCheckRow: View {
    @Environment(SecurityCenter.self) private var security
    @Environment(Monitor.self) private var monitor
    @State private var message: String?

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "dot.radiowaves.left.and.right").foregroundStyle(Palette.aether)
            VStack(alignment: .leading, spacing: 2) {
                Text("Rogue DHCP check").font(.callout.weight(.medium)).foregroundStyle(Palette.ink)
                Text(message ?? security.lastDHCP.map { "Last check: \($0.servers) server\($0.servers == 1 ? "" : "s") answered, \($0.at.formatted(date: .omitted, time: .shortened))." }
                     ?? "Listens 5 seconds for devices handing out network addresses. Only your router should answer. Also part of every scan.")
                    .font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Button("Check") { Task { message = await security.checkRogueDHCP(router: monitor.config.host) } }
                .buttonStyle(ChipButtonStyle())
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 12).fill(Palette.card))
    }
}
