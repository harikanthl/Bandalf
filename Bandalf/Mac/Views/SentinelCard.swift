// SPDX-License-Identifier: GPL-3.0-or-later
import SecurityKit
import SwiftUI

/// Settings › Sentinel: connect Bandalf to the AdGuard Home on an always-on box (sentinel/compose.yaml), and what it
/// blocked today.
struct SentinelCard: View {
    @Environment(SecurityCenter.self) private var security
    @State private var url = ""
    @State private var user = ""
    @State private var password = ""
    @State private var busy = false
    @State private var message: String?

    var body: some View {
        Card(title: "Sentinel") {
            if let config = security.sentinelConfig {
                HStack(spacing: 8) {
                    Image(systemName: security.sentinel?.protectionEnabled == true ? "checkmark.shield.fill" : "shield")
                        .foregroundStyle(security.sentinel?.protectionEnabled == true ? Palette.elven : Palette.inkFaint)
                    Text(config.url).font(.callout.monospaced()).foregroundStyle(Palette.ink)
                    if let v = security.sentinel?.version { Text("AdGuard Home \(v)").font(.caption).foregroundStyle(Palette.inkMuted) }
                }
                if let s = security.sentinel {
                    Text("Last day: \(s.blocked.formatted()) of \(s.queries.formatted()) lookups blocked (\(s.blockedShare.formatted(.percent.precision(.fractionLength(1))))), \(s.blockedMalware) of them malware or phishing.")
                        .font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
                    if !s.protectionEnabled {
                        Text("Protection is switched off on the Sentinel.").font(.caption).foregroundStyle(Palette.ember)
                    }
                }
                if let e = security.sentinelError { Text(e).font(.caption).foregroundStyle(Palette.ember).fixedSize(horizontal: false, vertical: true) }
                HStack {
                    Spacer()
                    Button("Disconnect") { security.disconnectSentinel() }.buttonStyle(ChipButtonStyle())
                }
            } else {
                Text("An always-on box (a Raspberry Pi, or any machine with Docker) running AdGuard Home as your home's DNS server. It blocks malware, phishing and trackers for every device, and Bandalf turns what it blocks into findings. Setup: sentinel/README.md in Bandalf's repository.")
                    .font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
                TextField("Address, e.g. http://192.168.1.53", text: $url).textFieldStyle(.roundedBorder)
                HStack {
                    TextField("Admin user", text: $user).textFieldStyle(.roundedBorder)
                    SecureField("Password", text: $password).textFieldStyle(.roundedBorder)
                }
                HStack {
                    if let message { Text(message).font(.caption).foregroundStyle(Palette.ember).fixedSize(horizontal: false, vertical: true) }
                    Spacer()
                    Button(busy ? "Connecting…" : "Connect") {
                        busy = true
                        Task {
                            message = await security.connectSentinel(url: url, user: user, password: password)
                            if message == nil { password = "" }
                            busy = false
                        }
                    }
                    .buttonStyle(ChipButtonStyle(prominent: true))
                    .disabled(busy || url.isEmpty || user.isEmpty || password.isEmpty)
                }
            }
        }
    }
}
