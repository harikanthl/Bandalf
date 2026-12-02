// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import RouterKit
import SwiftUI

/// Protective DNS for the whole home, set at the router (C1): every device that gets its address from the router
/// (phones, TVs, smart plugs) then looks names up through a resolver that refuses known malware and phishing.
/// Shown only on routers Bandalf can read this from; the change itself only where the router's supported API allows.
struct RouterDNSCard: View {
    @Environment(Monitor.self) private var monitor
    @State private var choice = ProtectiveDNS.all[0].id
    @State private var busy = false
    @State private var message: String?
    @State private var apiKey = ""

    var body: some View {
        Card(title: "Whole-home DNS") {
            if let dns = monitor.routerDNS {
                let preset = ProtectiveDNS.matching(dns)
                HStack(spacing: 8) {
                    Image(systemName: preset != nil ? "checkmark.shield.fill" : "shield")
                        .foregroundStyle(preset != nil ? Palette.elven : Palette.inkFaint)
                    Text(preset.map { "\($0.name): blocks \($0.blocks)" } ?? (dns.automatic ? "Your internet provider's DNS" : "Custom DNS"))
                        .font(.callout.weight(.medium)).foregroundStyle(Palette.ink)
                }
                if !dns.servers.isEmpty {
                    Text(dns.servers.joined(separator: "  ·  ")).font(.caption.monospaced()).foregroundStyle(Palette.inkMuted)
                }
            } else if let e = monitor.routerDNSError {
                Text(e).font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
            } else {
                Text("Reading the router…").font(.caption).foregroundStyle(Palette.inkMuted)
            }

            if monitor.canSetRouterDNS {
                if monitor.needsAPIKey {
                    Text("UniFi changes DNS through its official API, which needs an API key: in the UniFi console open Integrations › Create API Key, then paste it here. It's kept in your Keychain.")
                        .font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        SecureField("UniFi API key", text: $apiKey).textFieldStyle(.roundedBorder)
                        Button("Save") { monitor.setRouterAPIKey(apiKey); apiKey = ""; Task { await monitor.refreshRouterDNS() } }
                            .buttonStyle(ChipButtonStyle()).disabled(apiKey.isEmpty)
                    }
                } else {
                    Picker("Resolver", selection: $choice) {
                        ForEach(ProtectiveDNS.all) { p in Text("\(p.name) · \(p.blocks)").tag(p.id) }
                    }
                    .labelsHidden()
                    HStack {
                        if monitor.routerDNS.flatMap(ProtectiveDNS.matching) != nil {
                            Button(monitor.routerDNSBefore.map { $0.automatic ? "Back to provider's DNS" : "Restore previous DNS" } ?? "Back to provider's DNS") {
                                run { try await monitor.setRouterDNS(nil); return "Restored. Devices switch back as they reconnect." }
                            }
                            .buttonStyle(ChipButtonStyle())
                        }
                        Spacer()
                        Button("Protect every device") {
                            guard let p = ProtectiveDNS.named(choice) else { return }
                            run { try await monitor.setRouterDNS(p); return "Done. Devices switch over as they reconnect (turning Wi-Fi off and on applies it at once)." }
                        }
                        .buttonStyle(ChipButtonStyle(prominent: true))
                        .disabled(busy || ProtectiveDNS.named(choice).map { monitor.routerDNS == $0.dns } == true)
                    }
                }
            } else if monitor.config.kind == .fritzbox {
                Text("A FRITZ!Box doesn't let apps change DNS. Set it in the FRITZ!Box page: Internet › Account Information › DNS Server, using 9.9.9.9 and 149.112.112.112 for Quad9.")
                    .font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
            }
            if let message { Text(message).font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true) }
        }
        .frame(maxWidth: 420)
        .task { await monitor.refreshRouterDNS() }
    }

    private func run(_ action: @escaping () async throws -> String) {
        busy = true
        message = nil
        Task {
            do { message = try await action() } catch { message = "\(error)" }
            busy = false
        }
    }
}
