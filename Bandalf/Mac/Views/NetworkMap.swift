// SPDX-License-Identifier: GPL-3.0-or-later
//
// Network Map: the home network as a living graph. Internet → router → every device, with data pulses
// flowing along each link at the device's real measured rate (violet down, cyan up, on separate lanes).
//
// Lifted from the user's own projects:
//  • MuseDrop ConceptGraphCanvasView/ConceptGraphLayout: ring seeding + collision relaxation, Canvas edges under
//    SwiftUI node views, pan / pinch / scroll-wheel zoom, focus-dims-the-rest.
//  • TAOS /network (Sigma + ForceAtlas2): bloom-in on arrival, one pulse ring to confirm a selection,
//    the selected node's ties stay lit while everything else recedes, nothing moves under Reduce Motion.

import AppKit
import BandalfCore
import SecurityKit
import SwiftUI

struct NetworkMapPage: View {
    @Environment(Monitor.self) private var monitor
    @Environment(SecurityCenter.self) private var security
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var scale: CGFloat = 1
    @State private var pinchBase: CGFloat = 1
    @State private var offset: CGSize = .zero
    @State private var dragOrigin: CGSize = .zero
    @State private var selected: String?
    @State private var pulseAt: Date = .distantPast
    @State private var hovered: String?
    @State private var bloomed = false

    static let internetID = "internet", routerID = "router"

    var body: some View {
        let graph = Graph(monitor: monitor, security: security)
        GeometryReader { geo in
            let center = CGPoint(x: geo.size.width / 2 + offset.width, y: geo.size.height / 2 + offset.height + 20)
            let place: (String) -> CGPoint = { id in
                let p = graph.positions[id] ?? .zero
                return CGPoint(x: center.x + p.x * scale, y: center.y + p.y * scale)
            }
            TimelineView(.animation(minimumInterval: 1 / 40, paused: reduceMotion)) { tl in
                let t = tl.date.timeIntervalSinceReferenceDate
                ZStack {
                    Canvas { ctx, _ in
                        for link in graph.links {
                            draw(link: link, from: place(link.from), to: place(link.to), t: t, in: &ctx)
                        }
                        if let sel = selected {
                            drawPulseRing(at: place(sel), now: tl.date, in: &ctx)
                        }
                    }
                    ForEach(Array(graph.nodes.enumerated()), id: \.element.id) { i, node in
                        NodeView(node: node, scale: scale, isSelected: selected == node.id,
                                 isHovered: hovered == node.id, dimmed: dims(node.id, graph: graph))
                            .scaleEffect(bloomed || reduceMotion ? 1 : 0.9)
                            .opacity(bloomed || reduceMotion ? 1 : 0)
                            .animation(reduceMotion ? nil : Motion.out.delay(Self.stagger(i)), value: bloomed)
                            .onHover { hovered = $0 ? node.id : (hovered == node.id ? nil : hovered) }
                            .position(place(node.id))
                            .onTapGesture {
                                selected = selected == node.id ? nil : node.id
                                pulseAt = .now
                            }
                    }
                }
            }
            .background(ScrollWheelZoomHost { factor in scale = min(max(scale * factor, 0.4), 2.5) })
            .contentShape(Rectangle())
            .gesture(DragGesture()
                .onChanged { offset = CGSize(width: dragOrigin.width + $0.translation.width, height: dragOrigin.height + $0.translation.height) }
                .onEnded { _ in dragOrigin = offset })
            .simultaneousGesture(MagnifyGesture()
                .onChanged { scale = min(max(pinchBase * $0.magnification, 0.4), 2.5) }
                .onEnded { _ in pinchBase = scale })
            .overlay(alignment: .topLeading) { legend.padding(20) }
            .overlay(alignment: .bottomLeading) {
                if let id = selected, let node = graph.nodes.first(where: { $0.id == id }) {
                    DetailCard(node: node).padding(20)
                        .transition(.asymmetric(
                            insertion: .opacity.combined(with: .scale(scale: 0.96, anchor: .bottomLeading)),
                            removal: .opacity))
                }
            }
            .overlay(alignment: .topTrailing) { controls.padding(20) }
        }
        .background(Palette.panelBackground)
        .onAppear { bloomed = true }
        .animation(Motion.out, value: selected)
    }

    /// TAOS-style focus: the selection and its direct link stay lit, everything else recedes.
    private func dims(_ id: String, graph: Graph) -> Bool {
        guard let sel = selected, sel != id else { return false }
        if sel == Self.routerID || sel == Self.internetID { return false }
        return !(id == Self.routerID && graph.links.contains { $0.to == sel })
    }

    private static func stagger(_ i: Int) -> Double { [0, 0.04, 0.07, 0.095, 0.12, 0.14][min(i, 5)] + Double(max(0, i - 5)) * 0.015 }

    // MARK: Drawing

    private func draw(link: Graph.Link, from a: CGPoint, to b: CGPoint, t: Double, in ctx: inout GraphicsContext) {
        let lit = selected == nil || selected == link.to || selected == link.from
        let alpha = lit ? 1.0 : 0.15
        // Two lanes, bowed apart: download on one side, upload on the other.
        let down = lane(a, b, bow: 14 * scale), up = lane(a, b, bow: -14 * scale)
        var base = Path(); base.move(to: a); base.addQuadCurve(to: b, control: down.control)
        var base2 = Path(); base2.move(to: a); base2.addQuadCurve(to: b, control: up.control)
        let tint: Color = link.risk.map { $0 >= .high ? Palette.mordor : Palette.ember } ?? Palette.hairline
        ctx.stroke(base, with: .color(tint.opacity(link.risk == nil ? alpha : 0.7 * alpha)), lineWidth: max(1, link.width * scale * 0.5))
        ctx.stroke(base2, with: .color(tint.opacity(link.risk == nil ? alpha * 0.7 : 0.5 * alpha)), lineWidth: max(1, link.width * scale * 0.35))
        guard !reduceMotion else { return }
        drawPackets(rate: link.down, path: down, from: a, to: b, t: t, color: Palette.aether, alpha: alpha, in: &ctx)
        drawPackets(rate: link.up, path: up, from: b, to: a, t: t, color: Palette.frost, alpha: alpha, in: &ctx, reverse: true)
    }

    private struct Lane { let control: CGPoint }

    private func lane(_ a: CGPoint, _ b: CGPoint, bow: CGFloat) -> Lane {
        let mid = CGPoint(x: (a.x + b.x) / 2, y: (a.y + b.y) / 2)
        let dx = b.x - a.x, dy = b.y - a.y, len = max(1, (dx * dx + dy * dy).squareRoot())
        return Lane(control: CGPoint(x: mid.x - dy / len * bow, y: mid.y + dx / len * bow))
    }

    /// Pulses: more and faster with higher throughput (log scale, so a 4K stream and a chat app both read clearly).
    private func drawPackets(rate: Double, path: Lane, from a: CGPoint, to b: CGPoint, t: Double, color: Color,
                             alpha: Double, in ctx: inout GraphicsContext, reverse: Bool = false) {
        guard rate > 50 else { return } // ~idle
        let intensity = log10(rate) // 50 B/s ≈ 1.7 … 10 MB/s = 7
        let count = Int(min(9, max(1, (intensity - 1.5) * 1.6)))
        let speed = 0.12 + min(0.9, (intensity - 1.5) * 0.11)
        let r = (2.2 + min(2.0, (intensity - 2) * 0.35)) * scale
        for i in 0..<count {
            var p = (t * speed + Double(i) / Double(count)).truncatingRemainder(dividingBy: 1)
            if reverse { p = 1 - p }
            let s = reverse ? b : a, e = reverse ? a : b
            let pt = quad(s, path.control, e, CGFloat(p))
            let fade = sin(.pi * p) // ease in/out at the ends
            ctx.fill(Path(ellipseIn: CGRect(x: pt.x - r * 2.4, y: pt.y - r * 2.4, width: r * 4.8, height: r * 4.8)),
                     with: .color(color.opacity(0.18 * fade * alpha)))
            ctx.fill(Path(ellipseIn: CGRect(x: pt.x - r, y: pt.y - r, width: r * 2, height: r * 2)),
                     with: .color(color.opacity(0.95 * fade * alpha)))
        }
    }

    private func quad(_ a: CGPoint, _ c: CGPoint, _ b: CGPoint, _ t: CGFloat) -> CGPoint {
        let u = 1 - t
        return CGPoint(x: u * u * a.x + 2 * u * t * c.x + t * t * b.x, y: u * u * a.y + 2 * u * t * c.y + t * t * b.y)
    }

    /// One expanding ring confirming a selection (TAOS), 700 ms, then gone.
    private func drawPulseRing(at p: CGPoint, now: Date, in ctx: inout GraphicsContext) {
        let k = now.timeIntervalSince(pulseAt) / 0.7
        guard k >= 0, k < 1, !reduceMotion else { return }
        let r = (34 + 40 * k) * scale
        ctx.stroke(Path(ellipseIn: CGRect(x: p.x - r, y: p.y - r, width: r * 2, height: r * 2)),
                   with: .color(Palette.aether.opacity(0.7 * (1 - k))), lineWidth: 2)
    }

    // MARK: Chrome

    private var legend: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Network map").font(.title2.weight(.semibold)).foregroundStyle(Palette.ink)
            HStack(spacing: 14) {
                legendDot(Palette.aether, "download")
                legendDot(Palette.frost, "upload")
                legendDot(Palette.ember, "has findings")
            }
            Text(reduceMotion ? "Reduce Motion is on: pulses are paused." : "Pulses show live traffic from the last minute. Click a device to focus it.")
                .font(.caption).foregroundStyle(Palette.inkFaint)
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 12).fill(Palette.night.opacity(0.7)))
    }

    private func legendDot(_ c: Color, _ label: String) -> some View {
        HStack(spacing: 5) { Circle().fill(c).frame(width: 7, height: 7); Text(label).font(.caption).foregroundStyle(Palette.inkMuted) }
    }

    private var controls: some View {
        HStack(spacing: 6) {
            Button { scale = max(scale / 1.2, 0.4); pinchBase = scale } label: { Image(systemName: "minus.magnifyingglass") }
            Button { scale = min(scale * 1.2, 2.5); pinchBase = scale } label: { Image(systemName: "plus.magnifyingglass") }
            Button { withAnimation(Motion.move) { scale = 1; pinchBase = 1; offset = .zero; dragOrigin = .zero } } label: { Image(systemName: "scope") }
        }
        .buttonStyle(ChipButtonStyle())
    }
}

// MARK: - Graph model (pure)

struct Graph {
    struct Node: Identifiable {
        enum Kind { case internet, router, device }
        let id: String
        let kind: Kind
        let name: String
        let subtitle: String?
        let glyph: Fluent?
        let isOnline: Bool
        let isMeasured: Bool
        let size: CGFloat
        let down: Double, up: Double
        let today: UInt64
        let findings: [Finding]
    }
    struct Link {
        let from: String, to: String
        let down: Double, up: Double
        let width: CGFloat
        let risk: Severity?
    }

    var nodes: [Node] = []
    var links: [Link] = []
    var positions: [String: CGPoint] = [:]

    @MainActor
    init(monitor: Monitor, security: SecurityCenter) {
        let rows = monitor.rows
        let peak = Double(max(rows.map(\.cycle.total).max() ?? 1, 1))
        let byTarget = { (ip: String?) -> [Finding] in
            guard let ip else { return [] }
            return security.findings.map(\.finding).filter { $0.target.hasPrefix(ip + ":") || $0.target == ip }
        }
        let totalDown = monitor.liveRates.values.reduce(0) { $0 + $1.down }
        let totalUp = monitor.liveRates.values.reduce(0) { $0 + $1.up }

        nodes.append(Node(id: NetworkMapPage.internetID, kind: .internet, name: "Internet", subtitle: "Jio AirFiber",
                          glyph: nil, isOnline: monitor.phase == .live, isMeasured: true, size: 58, down: totalDown, up: totalUp,
                          today: monitor.todayTotal.total, findings: []))
        let routerFindings = byTarget(monitor.config.host)
        nodes.append(Node(id: NetworkMapPage.routerID, kind: .router, name: "Router", subtitle: monitor.config.host,
                          glyph: nil, isOnline: monitor.phase == .live, isMeasured: true, size: 72, down: totalDown, up: totalUp,
                          today: monitor.todayTotal.total, findings: routerFindings))
        links.append(Link(from: NetworkMapPage.internetID, to: NetworkMapPage.routerID, down: totalDown, up: totalUp, width: 6,
                          risk: routerFindings.map(\.priority).filter { $0 >= .medium }.max()))

        for r in rows {
            let rate = monitor.liveRates[r.id] ?? (0, 0)
            let f = byTarget(r.ipv4)
            let size = 38 + 30 * CGFloat((Double(r.cycle.total) / peak).squareRoot())
            nodes.append(Node(id: r.id.mac, kind: .device, name: r.name, subtitle: r.ipv4,
                              glyph: DeviceGlyph.for(name: r.name, isWired: r.isWired, isPrivate: r.id.isPrivateAddress),
                              isOnline: r.isOnline, isMeasured: r.isMeasured, size: size, down: rate.down, up: rate.up,
                              today: r.today.total, findings: f))
            links.append(Link(from: NetworkMapPage.routerID, to: r.id.mac, down: rate.down, up: rate.up,
                              width: r.isOnline ? 2.5 : 1, risk: f.map(\.priority).filter { $0 >= .medium }.max()))
        }
        positions = Self.layout(deviceIDs: rows.map(\.id.mac))
    }

    /// MuseDrop's approach: seed a ring sized to the node count, then relax collisions with the hub pinned.
    /// The top of the ring is left open for the Internet link.
    static func layout(deviceIDs: [String], minDistance: CGFloat = 130) -> [String: CGPoint] {
        var pos: [String: CGPoint] = [NetworkMapPage.routerID: .zero, NetworkMapPage.internetID: CGPoint(x: 0, y: -200)]
        let n = deviceIDs.count
        guard n > 0 else { return pos }
        let radius = max(210, CGFloat(n) * minDistance / (2 * .pi) * 1.25)
        let gap = 0.55 // radians kept free around the top
        let span = 2 * Double.pi - 2 * gap
        for (i, id) in deviceIDs.enumerated() {
            let a = -Double.pi / 2 + gap + span * (n == 1 ? 0.5 : Double(i) / Double(n - 1))
            pos[id] = CGPoint(x: radius * CGFloat(cos(a)), y: radius * CGFloat(sin(a)))
        }
        relax(&pos, pinned: [NetworkMapPage.routerID, NetworkMapPage.internetID], minDistance: minDistance)
        return pos
    }

    static func relax(_ positions: inout [String: CGPoint], pinned: Set<String>, minDistance: CGFloat, iterations: Int = 80) {
        let ids = positions.keys.sorted()
        for _ in 0..<iterations {
            var moved = false
            for i in 0..<ids.count {
                for j in (i + 1)..<ids.count {
                    guard let a = positions[ids[i]], let b = positions[ids[j]] else { continue }
                    var dx = b.x - a.x, dy = b.y - a.y
                    var d = (dx * dx + dy * dy).squareRoot()
                    if d < 0.001 { dx = CGFloat(j - i); dy = CGFloat(i + 1); d = (dx * dx + dy * dy).squareRoot() }
                    guard d < minDistance else { continue }
                    let o = minDistance - d, ux = dx / d, uy = dy / d
                    let pa = pinned.contains(ids[i]), pb = pinned.contains(ids[j])
                    if pa && pb { continue }
                    if pa { positions[ids[j]] = CGPoint(x: b.x + ux * o, y: b.y + uy * o) }
                    else if pb { positions[ids[i]] = CGPoint(x: a.x - ux * o, y: a.y - uy * o) }
                    else {
                        positions[ids[i]] = CGPoint(x: a.x - ux * o / 2, y: a.y - uy * o / 2)
                        positions[ids[j]] = CGPoint(x: b.x + ux * o / 2, y: b.y + uy * o / 2)
                    }
                    moved = true
                }
            }
            if !moved { break }
        }
    }
}

// MARK: - Node & detail views

private struct NodeView: View {
    let node: Graph.Node
    let scale: CGFloat
    let isSelected: Bool
    var isHovered = false
    let dimmed: Bool

    var body: some View {
        let s = node.size * scale
        VStack(spacing: 4 * scale) {
            ZStack(alignment: .topTrailing) {
                Circle()
                    .fill(RadialGradient(colors: [Palette.dusk, Palette.night], center: .center, startRadius: 0, endRadius: s / 2))
                    .overlay(Circle().strokeBorder(isSelected ? AnyShapeStyle(Palette.signature) : AnyShapeStyle(isHovered ? Palette.inkFaint : Palette.hairline), lineWidth: isSelected ? 2 : 1))
                    .animation(Motion.hover, value: isHovered)
                    .shadow(color: (node.down + node.up > 50 ? Palette.aether : .clear).opacity(0.45), radius: 10 * scale)
                    .frame(width: s, height: s)
                    .overlay { glyph(s) }
                if !node.findings.isEmpty {
                    let worst = node.findings.map(\.priority).max() ?? .low
                    Text("\(node.findings.count)")
                        .font(.system(size: 10 * scale, weight: .bold))
                        .foregroundStyle(Palette.night)
                        .padding(.horizontal, 5 * scale).padding(.vertical, 1 * scale)
                        .background(Capsule().fill(worst >= .high ? Palette.mordor : worst >= .medium ? Palette.ember : Palette.frost))
                }
            }
            Text(node.name)
                .font(.system(size: 11 * scale, weight: .medium))
                .foregroundStyle(Palette.ink)
                .lineLimit(1)
                .fixedSize()
            if node.down + node.up > 50 {
                Text("↓\(Self.rate(node.down)) ↑\(Self.rate(node.up))")
                    .font(.system(size: 9.5 * scale).monospacedDigit())
                    .foregroundStyle(Palette.inkMuted)
                    .fixedSize()
            }
        }
        .opacity(dimmed ? 0.28 : (node.isOnline || node.kind != .device ? 1 : 0.45))
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(node.name), \(node.isOnline ? "online" : "offline")")
    }

    @ViewBuilder private func glyph(_ s: CGFloat) -> some View {
        switch node.kind {
        case .internet:
            Image(systemName: "globe.asia.australia.fill").font(.system(size: s * 0.46)).foregroundStyle(Palette.signature)
        case .router:
            Mascot.badge.image(height: s * 0.82)
        case .device:
            node.glyph?.image(s * 0.56)
        }
    }

    static func rate(_ bps: Double) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bps), countStyle: .decimal) + "/s"
    }
}

private struct DetailCard: View {
    let node: Graph.Node
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(node.name).font(.headline).foregroundStyle(Palette.ink)
            if let sub = node.subtitle { Text(sub).font(.caption.monospaced()).foregroundStyle(Palette.inkFaint) }
            HStack(spacing: 14) {
                Label("\(NodeView.rate(node.down))", systemImage: "arrow.down").foregroundStyle(Palette.aether)
                Label("\(NodeView.rate(node.up))", systemImage: "arrow.up").foregroundStyle(Palette.frost)
            }
            .font(.callout.monospacedDigit())
            Text(node.isMeasured ? "Today: \(Format.bytes(node.today))" : "Wired: not metered by this router")
                .font(.caption).foregroundStyle(Palette.inkMuted)
            ForEach(node.findings.prefix(3), id: \.id) { f in
                HStack(spacing: 6) { SeverityChip(finding: f); Text(f.title).font(.caption).foregroundStyle(Palette.ink).lineLimit(2) }
            }
        }
        .padding(16)
        .frame(width: 300, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14).fill(Palette.night.opacity(0.85)))
        .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(Palette.hairline))
    }
}

// MARK: - Scroll-wheel zoom (from MuseDrop)

private struct ScrollWheelZoomHost: NSViewRepresentable {
    var onZoom: (CGFloat) -> Void
    func makeNSView(context: Context) -> ScrollWheelZoomNSView { let v = ScrollWheelZoomNSView(); v.onZoom = onZoom; return v }
    func updateNSView(_ nsView: ScrollWheelZoomNSView, context: Context) { nsView.onZoom = onZoom }
    static func dismantleNSView(_ nsView: ScrollWheelZoomNSView, coordinator: ()) { nsView.teardown() }
}

/// A local event monitor sees scroll events even though this view sits behind the hosting view.
private final class ScrollWheelZoomNSView: NSView {
    var onZoom: ((CGFloat) -> Void)?
    private var monitor: Any?

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window == nil { teardown() } else { install() }
    }

    private func install() {
        guard monitor == nil else { return }
        monitor = NSEvent.addLocalMonitorForEvents(matching: .scrollWheel) { [weak self] event in
            guard let self, let window = self.window, event.window === window,
                  self.bounds.contains(self.convert(event.locationInWindow, from: nil)) else { return event }
            let factor: CGFloat
            if event.hasPreciseScrollingDeltas {
                guard event.scrollingDeltaY != 0 else { return event }
                factor = exp(event.scrollingDeltaY * 0.004)
            } else {
                let dy = event.scrollingDeltaY != 0 ? event.scrollingDeltaY : event.deltaY
                guard dy != 0 else { return event }
                factor = dy > 0 ? 1.1 : 0.9
            }
            self.onZoom?(factor)
            return nil
        }
    }

    func teardown() {
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
    }
}
