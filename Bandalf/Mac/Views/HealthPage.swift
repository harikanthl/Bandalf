// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Charts
import SwiftUI

/// Connection health: up or down (and whose side), speed over time, outages, apps on this Mac, DNS protection.
struct HealthPage: View {
    @Environment(HealthCenter.self) private var health
    @Environment(Monitor.self) private var monitor
    @State private var speedError: String?
    @State private var dnsMessage: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("Connection").font(.largeTitle.weight(.semibold)).foregroundStyle(Palette.ink)
                status
                HStack(alignment: .top, spacing: 18) {
                    speedCard
                    outageCard
                }
                HStack(alignment: .top, spacing: 18) {
                    appsCard
                    dnsCard
                }
                if monitor.canReadRouterDNS { RouterDNSCard() }
            }
            .padding(28)
        }
        .onAppear { health.refreshDNS() }
    }

    // MARK: Now

    private var status: some View {
        let check = health.lastCheck
        let (icon, color, text): (String, Color, String) = {
            if let o = health.current {
                return ("wifi.exclamationmark", Palette.mordor, (o.cause == .router ? "The router isn't answering" : "The internet is down (provider side)")
                        + " since \(o.start.formatted(date: .omitted, time: .shortened))")
            }
            guard let check else { return ("hourglass", Palette.inkMuted, "Checking…") }
            if !check.router { return ("wifi.exclamationmark", Palette.ember, "The router missed a check") }
            if !check.internet { return ("exclamationmark.icloud", Palette.ember, "The internet missed a check") }
            return ("checkmark.circle.fill", Palette.elven, "Online")
        }()
        return Card {
            HStack(spacing: 12) {
                Image(systemName: icon).font(.title2).foregroundStyle(color)
                VStack(alignment: .leading, spacing: 2) {
                    Text(text).font(.headline).foregroundStyle(Palette.ink)
                    Text("Checked every minute: the router, plus Cloudflare, Google and Quad9 on the internet. Uptime over 7 days: \(health.uptime().formatted(.percent.precision(.fractionLength(2)))).")
                        .font(.caption).foregroundStyle(Palette.inkMuted)
                }
            }
        }
    }

    // MARK: Speed

    private var speedCard: some View {
        @Bindable var health = health
        return Card(title: "Speed") {
            if let s = health.speeds.first {
                HStack(spacing: 22) {
                    metric("Download", SpeedResult.mbps(s.downloadBps), ChartInk.down)
                    metric("Upload", SpeedResult.mbps(s.uploadBps), ChartInk.up)
                    if let rpm = s.responsivenessRPM { metric("Responsiveness", "\(Int(rpm)) RPM · \(s.responsivenessLabel ?? "")", Palette.inkMuted) }
                    if let rtt = s.baseRTTms { metric("Latency", "\(Int(rtt)) ms", Palette.inkMuted) }
                }
                Text("\(s.at.formatted(date: .abbreviated, time: .shortened)) · used \(Format.bytes(s.bytesUsed)) · \(s.server ?? "Apple test server")")
                    .font(.caption2).foregroundStyle(Palette.inkFaint)
            } else {
                Text("No speed test yet.").foregroundStyle(Palette.inkMuted)
            }
            if health.speeds.count > 1 {
                Chart(health.speeds.prefix(30).reversed()) { s in
                    LineMark(x: .value("When", s.at), y: .value("Mbit/s", s.downloadBps / 1_000_000), series: .value("Direction", "Download"))
                        .foregroundStyle(ChartInk.down).symbol(.circle)
                    LineMark(x: .value("When", s.at), y: .value("Mbit/s", s.uploadBps / 1_000_000), series: .value("Direction", "Upload"))
                        .foregroundStyle(ChartInk.up).symbol(.circle)
                }
                .chartYAxisLabel("Mbit/s")
                .frame(height: 150)
                HStack(spacing: 14) { legendDot(ChartInk.down, "Download"); legendDot(ChartInk.up, "Upload") }.font(.caption)
            }
            HStack {
                Toggle("Test daily", isOn: $health.autoSpeedTest).toggleStyle(.switch).controlSize(.small)
                Spacer()
                Button(health.isTesting ? "Testing… (about 20 s)" : "Test now") { Task { speedError = await health.runSpeedTest() } }
                    .buttonStyle(ChipButtonStyle()).disabled(health.isTesting)
            }
            Text("Uses Apple's networkQuality test. Each test uses about 50–300 MB of your plan; daily tests skip themselves when the plan is running out.")
                .font(.caption2).foregroundStyle(Palette.inkFaint).fixedSize(horizontal: false, vertical: true)
            if let speedError { Text(speedError).font(.caption).foregroundStyle(Palette.ember) }
        }
    }

    private func metric(_ label: String, _ value: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption).foregroundStyle(Palette.inkMuted)
            Text(value).font(.system(size: 18, weight: .semibold, design: .rounded)).monospacedDigit().foregroundStyle(Palette.ink)
            RoundedRectangle(cornerRadius: 1).fill(color).frame(width: 18, height: 2)
        }
    }

    // MARK: Outages

    private var outageCard: some View {
        Card(title: "Outages") {
            let recent = health.outages.prefix(8)
            if recent.isEmpty && health.current == nil {
                Label("None recorded", systemImage: "checkmark").foregroundStyle(Palette.elven)
            }
            ForEach(Array(recent)) { o in
                HStack {
                    Image(systemName: o.cause == .router ? "wifi.router" : "globe").foregroundStyle(Palette.inkMuted).frame(width: 18)
                    Text(o.start.formatted(date: .abbreviated, time: .shortened)).foregroundStyle(Palette.ink)
                    Text(o.cause == .router ? "router" : "provider").font(.caption).foregroundStyle(Palette.inkFaint)
                    Spacer()
                    Text(Duration.seconds(o.duration ?? 0).formatted(.units(allowed: [.hours, .minutes], width: .abbreviated)))
                        .monospacedDigit().foregroundStyle(Palette.inkMuted)
                }
                .font(.callout)
            }
            Text("An outage starts after two missed checks in a row. \"Provider\" means the router answered but the internet didn't.")
                .font(.caption2).foregroundStyle(Palette.inkFaint).fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: 380)
    }

    // MARK: Apps on this Mac

    private var appsCard: some View {
        Card(title: "Apps on this Mac today") {
            let apps = health.topApps.prefix(10)
            if apps.isEmpty { Text("Counting… (sampled every 5 minutes)").foregroundStyle(Palette.inkMuted) }
            let top = apps.first?.bytes.total ?? 1
            ForEach(Array(apps), id: \.name) { a in
                HStack(spacing: 8) {
                    Text(a.name).foregroundStyle(Palette.ink).lineLimit(1).frame(width: 170, alignment: .leading)
                    GeometryReader { g in
                        RoundedRectangle(cornerRadius: 3).fill(ChartInk.down)
                            .frame(width: max(2, g.size.width * CGFloat(Double(a.bytes.total) / Double(max(top, 1)))))
                    }
                    .frame(height: 6)
                    Text(Format.bytes(a.bytes.total)).monospacedDigit().foregroundStyle(Palette.inkMuted).frame(width: 80, alignment: .trailing)
                }
                .font(.callout)
            }
            Text("From macOS's nettop. Includes traffic to other devices on your network, not only the internet.")
                .font(.caption2).foregroundStyle(Palette.inkFaint)
        }
    }

    // MARK: DNS

    private var dnsCard: some View {
        Card(title: "DNS protection") {
            ForEach(health.dnsServers, id: \.self) { ip in
                let r = health.describe(ip)
                HStack {
                    Image(systemName: r.protective ? "checkmark.shield.fill" : "shield").foregroundStyle(r.protective ? Palette.elven : Palette.inkFaint)
                    Text(ip).font(.callout.monospaced()).foregroundStyle(Palette.ink)
                    Text(r.name).font(.caption).foregroundStyle(Palette.inkMuted).lineLimit(1)
                }
            }
            if health.dnsServers.isEmpty { Text("No DNS servers found (offline?).").foregroundStyle(Palette.inkMuted) }
            Text(health.dnsProtected
                 ? "This Mac uses a DNS that blocks known malware and phishing sites."
                 : "This Mac's DNS doesn't filter anything. A protective DNS refuses to look up known malware and phishing sites, which stops many attacks before they load.")
                .font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button(health.dnsProtected ? "Back to automatic" : "Use Quad9 on this Mac") {
                    Task { dnsMessage = await health.setProtectiveDNS(!health.dnsProtected) }
                }
                .buttonStyle(ChipButtonStyle(prominent: !health.dnsProtected))
            }
            Text(monitor.canReadRouterDNS ? "Quad9 is a non-profit, privacy-respecting resolver. For every device at once, use Whole-home DNS below." : "Quad9 is a non-profit, privacy-respecting resolver. For the whole home, set it in your router's DNS settings.")
                .font(.caption2).foregroundStyle(Palette.inkFaint).fixedSize(horizontal: false, vertical: true)
            if let dnsMessage { Text(dnsMessage).font(.caption).foregroundStyle(Palette.inkMuted) }
        }
        .frame(maxWidth: 420)
    }
}
