// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import RouterKit
import SwiftUI

/// First-run (and settings) window: connect to the router, trust its certificate, set the plan.
struct SetupView: View {
    @Environment(Monitor.self) private var monitor
    @Environment(\.dismissWindow) private var dismissWindow

    private enum Step: Equatable {
        case connect
        case trust(fingerprint: String, devices: Int)
    }

    @State private var step: Step = .connect
    @State private var config = RouterConfig.load()
    @State private var password = ""
    @State private var working = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            header
            switch step {
            case .connect: connectForm
            case .trust(let fp, let count): trustCard(fingerprint: fp, devices: count)
            }
        }
        .padding(28)
        .frame(width: 460)
        .background(Palette.panelBackground)
        .environment(\.colorScheme, .dark)
        .animation(Motion.out, value: step)
        .onAppear { NSApp.activate() }
    }

    private var header: some View {
        HStack(spacing: 14) {
            Mascot.hero.image(height: 84)
                .shadow(color: Palette.aether.opacity(0.35), radius: 14)
            VStack(alignment: .leading, spacing: 2) {
                Text(monitor.config.isConfigured ? "Router & plan" : "Welcome to Bandalf")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(Palette.ink)
                Text("You shall not pass… your data cap.")
                    .font(.callout)
                    .foregroundStyle(Palette.inkMuted)
            }
        }
    }

    // MARK: Step 1

    private var connectForm: some View {
        VStack(alignment: .leading, spacing: 14) {
            section("ROUTER") {
                field("Address", text: $config.host, prompt: "192.168.31.1")
                field("Username", text: $config.username, prompt: "admin")
                VStack(alignment: .leading, spacing: 4) {
                    Text("Password").font(.caption).foregroundStyle(Palette.inkMuted)
                    SecureField("Router admin password", text: $password)
                        .textFieldStyle(.plain)
                        .padding(8)
                        .background(RoundedRectangle(cornerRadius: 8).fill(Palette.card))
                }
                Text("This is the router's admin login (often on a sticker under the router), not your Wi-Fi password. It's stored only in your Mac's Keychain.")
                    .font(.caption2)
                    .foregroundStyle(Palette.inkFaint)
                    .fixedSize(horizontal: false, vertical: true)
            }

            section("DATA PLAN") {
                HStack {
                    Text("Monthly data").foregroundStyle(Palette.inkMuted)
                    Spacer()
                    TextField("1000", value: $config.capGB, format: .number)
                        .textFieldStyle(.plain)
                        .multilineTextAlignment(.trailing)
                        .frame(width: 70)
                        .padding(6)
                        .background(RoundedRectangle(cornerRadius: 6).fill(Palette.card))
                    Text("GB").foregroundStyle(Palette.inkMuted)
                }
                HStack {
                    Text("Cycle starts on day").foregroundStyle(Palette.inkMuted)
                    Spacer()
                    Picker("", selection: $config.cycleStartDay) {
                        ForEach(1...31, id: \.self) { Text("\($0)").tag($0) }
                    }
                    .labelsHidden()
                    .frame(width: 70)
                }
            }
            .font(.callout)

            if let error {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(Palette.mordor)
                    .fixedSize(horizontal: false, vertical: true)
                    .transition(.opacity)
            }

            HStack {
                if monitor.config.isConfigured {
                    Button("Save plan only") {
                        monitor.updatePlan(startDay: config.cycleStartDay, capGB: config.capGB)
                        dismissWindow(id: "setup")
                    }
                    .buttonStyle(ChipButtonStyle())
                }
                Spacer()
                if working { ProgressView().controlSize(.small).padding(.trailing, 6) }
                Button(monitor.config.isConfigured ? "Reconnect" : "Connect") { Task { await connect() } }
                    .buttonStyle(ChipButtonStyle(prominent: true))
                    .disabled(working || password.isEmpty || config.host.isEmpty)
                    .keyboardShortcut(.defaultAction)
            }
        }
    }

    // MARK: Step 2

    private func trustCard(fingerprint: String, devices: Int) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            section("CONNECTED") {
                HStack(spacing: 10) {
                    Fluent.checkMark.image(22)
                    Text("Jio AirFiber found \(devices) devices on your network.")
                        .foregroundStyle(Palette.ink)
                        .font(.callout.weight(.medium))
                }
            }
            section("TRUST THIS ROUTER") {
                Fluent.locked.image(22)
                Text("Routers use a private security certificate. Bandalf will remember this one and refuse to talk to anything else pretending to be your router.")
                    .font(.caption)
                    .foregroundStyle(Palette.inkMuted)
                    .fixedSize(horizontal: false, vertical: true)
                Text(grouped(fingerprint))
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(Palette.ink)
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 8).fill(Palette.card))
            }
            HStack {
                Button("Back") { step = .connect }
                    .buttonStyle(ChipButtonStyle())
                Spacer()
                Button("Trust & start") {
                    var final = config
                    final.pinnedFingerprint = fingerprint
                    monitor.completeSetup(final, password: password)
                    password = ""
                    dismissWindow(id: "setup")
                }
                .buttonStyle(ChipButtonStyle(prominent: true))
                .keyboardShortcut(.defaultAction)
            }
        }
    }

    // MARK: Actions

    private func connect() async {
        working = true
        error = nil
        defer { working = false }
        let secret = password
        let probe = JioAirFiberAdapter(host: config.host, username: config.username, pinnedFingerprint: nil) { secret }
        do {
            let snap = try await probe.snapshot()
            await probe.logout()
            guard let fp = probe.certificateFingerprint else {
                error = "Couldn't read the router's certificate."
                return
            }
            step = .trust(fingerprint: fp, devices: snap.clients.count)
        } catch let e as RouterError {
            await probe.logout()
            error = friendly(e)
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func friendly(_ e: RouterError) -> String {
        switch e {
        case .badCredentials: "The router didn't accept that username or password. If you're logged in to the router in a browser, log out there first — it allows one admin at a time."
        case .unreachable: "Couldn't reach a router at \(config.host). Check the address and that this Mac is on your home Wi-Fi."
        default: e.description
        }
    }

    // MARK: Bits

    private func section<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title)
                .font(.caption2.weight(.semibold))
                .tracking(1.2)
                .foregroundStyle(Palette.inkFaint)
            content()
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(Palette.card))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Palette.hairline))
    }

    private func field(_ label: String, text: Binding<String>, prompt: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundStyle(Palette.inkMuted)
            TextField(prompt, text: text)
                .textFieldStyle(.plain)
                .padding(8)
                .background(RoundedRectangle(cornerRadius: 8).fill(Palette.card))
        }
    }

    private func grouped(_ hex: String) -> String {
        stride(from: 0, to: hex.count, by: 4).map { i in
            let start = hex.index(hex.startIndex, offsetBy: i)
            return String(hex[start..<(hex.index(start, offsetBy: 4, limitedBy: hex.endIndex) ?? hex.endIndex)])
        }
        .joined(separator: " ")
    }
}
