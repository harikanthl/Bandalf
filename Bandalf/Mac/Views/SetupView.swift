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
    @State private var detection: RouterDetect.Result?
    @State private var community: RecipeCatalog.Entry?
    @State private var detecting = false
    @Environment(RouterLearnerModel.self) private var learner
    @Environment(ChatModel.self) private var chat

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
        .task { await detect() }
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
                detectionLine
                Picker("Router", selection: kindBinding) {
                    ForEach(RouterKind.pickable) { Text($0.displayName).tag("kind:" + $0.rawValue) }
                    let recipes = RecipeStore.all()
                    if !recipes.isEmpty {
                        Divider()
                        ForEach(recipes) { r in Text("\(r.name) (learned)").tag("recipe:" + r.name) }
                    }
                }
                field("Address", text: $config.host, prompt: "192.168.31.1")
                if config.kind.needsPassword {
                    field("Username", text: $config.username, prompt: config.kind.defaultUsername.isEmpty ? "admin" : config.kind.defaultUsername)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Password").font(.caption).foregroundStyle(Palette.inkMuted)
                        SecureField("Router admin password", text: $password)
                            .textFieldStyle(.plain)
                            .padding(8)
                            .background(RoundedRectangle(cornerRadius: 8).fill(Palette.card))
                    }
                }
                Text(config.kind.setupHint + (config.kind.needsPassword ? " Stored only in your Mac's Keychain." : ""))
                    .font(.caption2)
                    .foregroundStyle(Palette.inkFaint)
                    .fixedSize(horizontal: false, vertical: true)
                if detection == .unknown || detection == .upnpOnly { teachBox }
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
                    .disabled(working || (config.kind.needsPassword && password.isEmpty && Keychain.routerPassword(host: config.host, username: config.username) == nil) || config.host.isEmpty)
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
        if config.kind.needsPassword, !password.isEmpty {
            Keychain.setRouterPassword(password, host: config.host, username: config.username)
        }
        let probe = Monitor.makeAdapter(config, pinned: nil)
        do {
            let snap = try await probe.snapshot()
            await probe.logout()
            if let fp = probe.certificateFingerprint {
                step = .trust(fingerprint: fp, devices: snap.clients.filter { $0.id != .wholeHome }.count)
            } else {
                monitor.completeSetup(config, password: password)
                password = ""
                dismissWindow(id: "setup")
            }
        } catch let e as RouterError {
            await probe.logout()
            error = friendly(e)
        } catch {
            self.error = error.localizedDescription
        }
    }

    // MARK: Detection and learning

    private func detect() async {
        guard !detecting else { return }
        detecting = true
        defer { detecting = false }
        let f = await RouterDetect.fingerprint(host: config.host)
        let result = RouterDetect.classify(f, recipes: RecipeStore.all())
        // Not known here: someone may already have taught Bandalf this router. Offered, never installed silently.
        if result == .unknown || result == .upnpOnly { community = await RecipeCatalog.match(for: f) }
        detection = result
        guard !monitor.config.isConfigured else { return }
        switch result {
        case .builtIn(let kind): setKind(kind)
        case .recipe(let name): config.kind = .recipe; config.recipeName = name
        case .upnpOnly, .unknown: setKind(.upnp)
        }
    }

    private func setKind(_ kind: RouterKind) {
        config.kind = kind
        config.recipeName = nil
        if !kind.defaultUsername.isEmpty || kind == .unifi || kind == .fritzbox { config.username = kind.defaultUsername }
    }

    private var kindBinding: Binding<String> {
        Binding(get: { config.kind == .recipe ? "recipe:" + (config.recipeName ?? "") : "kind:" + config.kind.rawValue },
                set: { tag in
                    if tag.hasPrefix("recipe:") { config.kind = .recipe; config.recipeName = String(tag.dropFirst(7)) }
                    else if let k = RouterKind(rawValue: String(tag.dropFirst(5))) { setKind(k) }
                })
    }

    @ViewBuilder private var detectionLine: some View {
        HStack(spacing: 6) {
            if detecting { ProgressView().controlSize(.mini); Text("Looking at your router…") }
            else if let detection {
                Image(systemName: detection == .unknown || detection == .upnpOnly ? "questionmark.circle" : "checkmark.circle.fill")
                    .foregroundStyle(detection == .unknown || detection == .upnpOnly ? Palette.ember : Palette.elven)
                switch detection {
                case .builtIn(let k): Text("Found: \(k.displayName)")
                case .recipe(let n): Text("Found: \(n) (learned)")
                case .upnpOnly: Text("Bandalf can read this router's household total, but doesn't know it yet")
                case .unknown: Text("Bandalf doesn't recognise this router yet")
                }
            }
        }
        .font(.caption).foregroundStyle(Palette.inkMuted)
    }

    /// Unknown router: start with UPnP, and let AI learn the rest.
    private var teachBox: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let community {
                HStack {
                    Text("Someone already taught Bandalf this router: \(community.name).").font(.caption).foregroundStyle(Palette.ink)
                    Spacer()
                    Button("Use it") {
                        Task {
                            do {
                                let r = try await RecipeCatalog.install(community)
                                config.kind = .recipe
                                config.recipeName = r.name
                                detection = .recipe(r.name)
                            } catch { self.error = error.localizedDescription }
                        }
                    }
                    .buttonStyle(ChipButtonStyle(prominent: true))
                }
                Text("From the signed community catalog; it only reads, and you can switch back any time.")
                    .font(.caption2).foregroundStyle(Palette.inkFaint)
                Divider()
            }
            Text("Let AI learn it").font(.caption.weight(.semibold)).foregroundStyle(Palette.ink)
            Text("Bandalf's learner reads your router's admin pages (read-only, on your network only) to work out how to list devices, then asks you before saving what it learned. Enter the router's admin login above first.")
                .font(.caption2).foregroundStyle(Palette.inkFaint).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button(learner.state == .running ? "Learning…" : "Teach Bandalf this router") {
                    if !password.isEmpty { Keychain.setRouterPassword(password, host: config.host, username: config.username) }
                    var c = config
                    if c.kind != .recipe { c.kind = .upnp }
                    monitor.completeSetup(c, password: "")
                    learner.start()
                }
                .buttonStyle(ChipButtonStyle(prominent: true))
                .disabled(!learner.canRun || learner.state == .running || config.username.isEmpty)
                if !learner.canRun { Text("Pick a model in Ask Bandalf first.").font(.caption2).foregroundStyle(Palette.inkFaint) }
            }
            ForEach(Array(learner.log.suffix(6).enumerated()), id: \.offset) { _, line in
                Text(line).font(.caption2.monospaced()).foregroundStyle(Palette.inkFaint).lineLimit(1)
            }
            switch learner.state {
            case .done(let text): Text(text).font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
            case .failed(let why): Text(why).font(.caption).foregroundStyle(Palette.mordor)
            default: EmptyView()
            }
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 10).fill(Palette.card))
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
