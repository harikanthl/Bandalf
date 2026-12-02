// SPDX-License-Identifier: GPL-3.0-or-later
//
// The Usage page: where the data goes, when, and whether the plan will last.
//
// Order follows the questions people ask: am I on track (headline tiles, plan burn-up), what's happening (traffic
// with hover readouts), who (devices over time, ranking with upload share), when (hour × weekday heatmap), what kind
// (by device kind). Every chart has a hover readout and the page has a table view and CSV export.
//
// Colour rules (validated with the dataviz skill's checker on Bandalf's card surface, #13141a, dark mode):
// - download/upload: ChartInk.down #8472F0 / ChartInk.up #22A6CC (Bandalf's violet and cyan stepped into the dark band);
// - devices: six categorical slots in fixed order, assigned by this cycle's ranking so a device keeps its colour on
//   every chart and range; the rest fold into "Other" (neutral grey);
// - heatmap: one hue (blue), dark to light by magnitude.

import AppKit
import BandalfCore
import BandalfStore
import Charts
import SwiftUI
import UniformTypeIdentifiers

nonisolated enum ChartInk {
    static let down = Color(hex: 0x8472F0)
    static let up = Color(hex: 0x22A6CC)
    static let budget = Color(hex: 0xF2F3F8).opacity(0.45)
    static let other = Color(hex: 0x6B6F7B)
    static let series: [Color] = [0x338CED, 0xE76624, 0x00A888, 0xD28E05, 0xE24D8B, 0x0AAC23].map { Color(hex: $0) }
    /// Sequential blue, low → high on a dark surface.
    static let heat: [Color] = [0x16213A, 0x0F4A96, 0x1B64BE, 0x338CED, 0x84B9F3, 0xCCE3FD].map { Color(hex: $0) }
}

struct UsagePage: View {
    nonisolated enum Range: String, CaseIterable, Identifiable, Sendable {
        case day = "24 hours", week = "7 days", month = "30 days", cycle = "This cycle"
        var id: String { rawValue }
    }

    @Environment(Monitor.self) private var monitor
    @State private var range: Range = .week
    @State private var device: DeviceID?
    @State private var showTable = false
    @State private var data = InsightData()

    var body: some View {
        ScrollViewReader { proxy in
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                header
                KPIRow(data: data)
                Card(title: "Plan this cycle") { BurnUpChart(data: data) }
                Card(title: device.map { "Traffic · \(name($0))" } ?? "Traffic") {
                    TrafficChart(points: data.traffic, unit: range == .day ? .hour : .day).frame(height: 240)
                    totals
                }
                if device == nil {
                    Card(title: "Devices over time") {
                        DevicesOverTime(data: data, unit: range == .day ? .hour : .day).frame(height: 240)
                    }
                }
                HStack(alignment: .top, spacing: 18) {
                    Card(title: "Who used it (\(range.rawValue.lowercased()))") { DeviceRanking(data: data, selected: $device) }
                    VStack(spacing: 18) {
                        Card(title: "When your home is online (last 4 weeks)") { HourHeatmap(cells: data.heat).frame(height: 210) }
                        Card(title: "By kind of device") { KindBars(rows: data.byKind) }
                    }
                }
                if showTable { Card(title: "Table") { DataTable(points: data.traffic, unit: range == .day ? .hour : .day) } }
                Color.clear.frame(height: 1).id("bottom")
            }
            .padding(28)
        }
        #if DEBUG
        .task(id: data.ranking.count) {
            if UserDefaults.standard.bool(forKey: "debug.scrollBottom") { proxy.scrollTo("bottom", anchor: .bottom) }
        }
        #endif
        }
        .task(id: "\(range.rawValue)|\(device?.mac ?? "all")|\(monitor.lastUpdate?.timeIntervalSince1970 ?? 0)") {
            // The queries run off the main thread; only the inputs are read here.
            let inputs = InsightData.Inputs(monitor: monitor, range: range, device: device)
            data = await Task.detached(priority: .userInitiated) { InsightData.load(inputs) }.value
        }
    }

    private var header: some View {
        HStack(spacing: 12) {
            Text("Usage").font(.largeTitle.weight(.semibold)).foregroundStyle(Palette.ink)
            Spacer()
            Picker("Range", selection: $range) { ForEach(Range.allCases) { Text($0.rawValue).tag($0) } }
                .pickerStyle(.segmented).frame(width: 380).labelsHidden()
            Menu(device.map(name) ?? "Whole home") {
                Button("Whole home") { device = nil }
                Divider()
                ForEach(monitor.rows.filter(\.isMeasured)) { r in Button(r.name) { device = r.id } }
            }
            .fixedSize()
            Toggle(isOn: $showTable) { Image(systemName: "tablecells") }.toggleStyle(.button).help("Show the numbers as a table")
            Button { export() } label: { Image(systemName: "square.and.arrow.up") }.help("Export as CSV")
        }
    }

    private var totals: some View {
        let t = data.traffic.reduce(ByteCounters.zero) { $0 + $1.bytes }
        return HStack(spacing: 18) {
            legendDot(ChartInk.down, "Download \(Format.bytes(t.download))")
            legendDot(ChartInk.up, "Upload \(Format.bytes(t.upload))")
            Text("in \(range.rawValue.lowercased())").foregroundStyle(Palette.inkFaint)
        }
        .font(.callout.weight(.medium)).monospacedDigit()
    }

    private func name(_ id: DeviceID) -> String { monitor.rows.first { $0.id == id }?.name ?? id.mac }

    private func export() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.nameFieldStringValue = "bandalf-usage-\(range.rawValue.replacingOccurrences(of: " ", with: "-").lowercased()).csv"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let f = ISO8601DateFormatter()
        var csv = "start,download_bytes,upload_bytes,total_bytes\n"
        for p in data.traffic { csv += "\(f.string(from: p.start)),\(p.bytes.download),\(p.bytes.upload),\(p.bytes.total)\n" }
        csv += "\ndevice,kind,maker,download_bytes,upload_bytes,total_bytes\n"
        for d in data.ranking {
            let quoted = "\"\(d.name.replacingOccurrences(of: "\"", with: "\"\""))\""
            csv += "\(quoted),\(d.kind.rawValue),\"\(d.maker ?? "")\",\(d.bytes.download),\(d.bytes.upload),\(d.bytes.total)\n"
        }
        try? csv.write(to: url, atomically: true, encoding: .utf8)
    }
}

func legendDot(_ color: Color, _ text: String) -> some View {
    HStack(spacing: 6) {
        RoundedRectangle(cornerRadius: 2).fill(color).frame(width: 10, height: 10)
        Text(text).foregroundStyle(Palette.inkMuted)
    }
}

// MARK: - Data

nonisolated struct InsightData: Sendable {
    struct DeviceTotal: Identifiable {
        let id: DeviceID
        let name: String
        let kind: DeviceKind
        let maker: String?
        let bytes: ByteCounters
        let color: Color
        var uploadShare: Double { bytes.total > 0 ? Double(bytes.upload) / Double(bytes.total) : 0 }
    }
    struct DevicePoint: Identifiable {
        let start: Date
        let series: String
        let gb: Double
        var id: String { "\(series)|\(start.timeIntervalSince1970)" }
    }
    struct DayPoint: Identifiable {
        let day: Date
        let usedGB: Double
        var id: Date { day }
    }
    struct HeatCell: Identifiable {
        let weekday: Int  // 1 = Sunday
        let hour: Int
        let gb: Double
        var id: Int { weekday * 100 + hour }
    }

    var traffic: [UsagePoint] = []
    var ranking: [DeviceTotal] = []
    var deviceSeries: [DevicePoint] = []
    var seriesOrder: [String] = []
    var seriesColors: [Color] = []
    var cumulative: [DayPoint] = []
    var cycle = DateInterval(start: .now, duration: 1)
    var capGB: Double?
    var projectedGB: Double = 0
    var heat: [HeatCell] = []
    var byKind: [(kind: DeviceKind, gb: Double)] = []
    var todayGB = 0.0, cycleGB = 0.0, avgPerDayGB = 0.0
    var peakHour: Int?
    var forecast: Forecast?

    static func gb(_ b: UInt64) -> Double { Double(b) / 1_000_000_000 }

    /// What the loader needs from the monitor, copied on the main actor.
    struct Inputs: Sendable {
        let store: BandalfStore
        let rows: [Monitor.Row]
        let cyclePeriod: DateInterval
        let capBytes: UInt64?
        let forecast: Forecast
        let todayTotal: ByteCounters
        let cycleTotal: ByteCounters
        let range: UsagePage.Range
        let device: DeviceID?

        @MainActor init(monitor: Monitor, range: UsagePage.Range, device: DeviceID?) {
            store = monitor.store; rows = monitor.rows; cyclePeriod = monitor.cyclePeriod
            capBytes = monitor.config.cycle.capBytes; forecast = monitor.forecast
            todayTotal = monitor.todayTotal; cycleTotal = monitor.cycleTotal
            self.range = range; self.device = device
        }
    }

    static func load(_ i: Inputs) -> InsightData {
        let range = i.range, device = i.device
        var d = InsightData()
        let cal = Calendar.current
        let now = Date.now
        let interval: DateInterval
        let step: TimeInterval
        switch range {
        case .day:
            let end = cal.dateInterval(of: .hour, for: now)!.end
            interval = DateInterval(start: end.addingTimeInterval(-86_400), end: end); step = 3_600
        case .week, .month:
            let days = range == .week ? 7.0 : 30.0
            let end = cal.startOfDay(for: now).addingTimeInterval(86_400)
            interval = DateInterval(start: end.addingTimeInterval(-days * 86_400), end: end); step = 86_400
        case .cycle:
            interval = i.cyclePeriod; step = 86_400
        }
        d.traffic = Monitor.series(i.store, in: interval, step: step, device: device)

        // Colours by this cycle's ranking: stable across ranges and charts.
        let cycleRank = i.rows.filter(\.isMeasured).sorted { $0.cycle.total > $1.cycle.total }.map(\.id)
        func color(_ id: DeviceID) -> Color {
            cycleRank.firstIndex(of: id).flatMap { $0 < ChartInk.series.count ? ChartInk.series[$0] : nil } ?? ChartInk.other
        }

        let usage = (try? i.store.usageByDevice(in: interval)) ?? [:]
        d.ranking = i.rows.compactMap { r in
            guard let b = usage[r.id], b.total > 0 else { return nil }
            return DeviceTotal(id: r.id, name: r.name, kind: r.profile?.kind ?? .unknown, maker: r.profile?.vendor.map(DeviceClassifier.shortVendor),
                               bytes: b, color: color(r.id))
        }
        .sorted { $0.bytes.total > $1.bytes.total }

        // Devices over time: the coloured ones individually, everything else as Other.
        let named = cycleRank.prefix(ChartInk.series.count).filter { usage[$0, default: .zero].total > 0 }
        let names = Dictionary(i.rows.map { ($0.id, $0.name) }, uniquingKeysWith: { a, _ in a })
        var otherByStart: [Date: Double] = [:]
        let household = Monitor.series(i.store, in: interval, step: step)
        var namedByStart: [Date: Double] = [:]
        for id in named {
            for p in Monitor.series(i.store, in: interval, step: step, device: id) {
                let gb = gb(p.bytes.total)
                d.deviceSeries.append(DevicePoint(start: p.start, series: names[id] ?? id.mac, gb: gb))
                namedByStart[p.start, default: 0] += gb
            }
        }
        for p in household { otherByStart[p.start] = max(0, gb(p.bytes.total) - namedByStart[p.start, default: 0]) }
        if otherByStart.values.contains(where: { $0 > 0.001 }) {
            d.deviceSeries += otherByStart.map { DevicePoint(start: $0.key, series: "Other", gb: $0.value) }
        }
        d.seriesOrder = named.map { names[$0] ?? $0.mac } + (otherByStart.values.contains { $0 > 0.001 } ? ["Other"] : [])
        d.seriesColors = named.map(color) + (d.seriesOrder.last == "Other" ? [ChartInk.other] : [])

        // Plan burn-up.
        d.cycle = i.cyclePeriod
        d.capGB = i.capBytes.map(gb)
        d.forecast = i.forecast
        d.projectedGB = gb(i.forecast.projectedTotal)
        var running = 0.0
        for p in Monitor.series(i.store, in: DateInterval(start: d.cycle.start, end: min(now, d.cycle.end)), step: 86_400) {
            running += gb(p.bytes.total)
            d.cumulative.append(DayPoint(day: p.start, usedGB: running))
        }

        // Heatmap: four weeks of hours, folded by weekday and hour (average per occurrence).
        let heatEnd = cal.dateInterval(of: .hour, for: now)!.end
        var sums: [Int: (Double, Int)] = [:]
        for p in Monitor.series(i.store, in: DateInterval(start: heatEnd.addingTimeInterval(-28 * 86_400), end: heatEnd), step: 3_600, device: device) {
            let key = cal.component(.weekday, from: p.start) * 100 + cal.component(.hour, from: p.start)
            let (s, n) = sums[key] ?? (0, 0)
            sums[key] = (s + gb(p.bytes.total), n + 1)
        }
        d.heat = (1...7).flatMap { wd in (0..<24).map { h in
            let (s, n) = sums[wd * 100 + h] ?? (0, 0)
            return HeatCell(weekday: wd, hour: h, gb: n > 0 ? s / Double(n) : 0)
        } }
        var byHour = [Double](repeating: 0, count: 24)
        for c in d.heat { byHour[c.hour] += c.gb }
        if let peak = byHour.max(), peak > 0 { d.peakHour = byHour.firstIndex(of: peak) }

        // By kind.
        var kinds: [DeviceKind: Double] = [:]
        for r in d.ranking { kinds[r.kind, default: 0] += gb(r.bytes.total) }
        d.byKind = kinds.map { ($0.key, $0.value) }.sorted { $0.gb > $1.gb }

        d.todayGB = gb(i.todayTotal.total)
        d.cycleGB = gb(i.cycleTotal.total)
        let daysIn = max(1, now.timeIntervalSince(d.cycle.start) / 86_400)
        d.avgPerDayGB = d.cycleGB / daysIn
        return d
    }
}

// MARK: - Tiles

private struct KPIRow: View {
    let data: InsightData

    var body: some View {
        HStack(spacing: 12) {
            tile("Today", gb(data.todayGB), nil)
            tile("This cycle", gb(data.cycleGB), data.capGB.map { "of \(gb($0)) (\(Int((data.cycleGB / max($0, 0.001) * 100).rounded()))%)" })
            tile("Daily average", gb(data.avgPerDayGB), data.capGB.map { "budget \(gb($0 / max(1, data.cycle.duration / 86_400)))/day" })
            tile("Forecast", gb(data.projectedGB), forecastNote, warn: data.forecast?.status != .onTrack)
            tile("Busiest hour", data.peakHour.map(hourLabel) ?? "—", "on average, last 4 weeks")
        }
    }

    private var forecastNote: String {
        guard let f = data.forecast else { return "" }
        if let at = f.capReachedAt { return "cap reached \(at.formatted(.dateTime.month(.abbreviated).day()))" }
        return data.capGB == nil ? "by cycle end" : "by cycle end, under the cap"
    }

    private func tile(_ label: String, _ value: String, _ note: String?, warn: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundStyle(Palette.inkMuted)
            HStack(spacing: 6) {
                if warn { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Palette.ember).font(.caption) }
                Text(value).font(.system(size: 24, weight: .semibold, design: .rounded)).monospacedDigit().foregroundStyle(Palette.ink)
            }
            Text(note ?? " ").font(.caption2).foregroundStyle(Palette.inkFaint).lineLimit(1)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14).fill(Palette.card))
        .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(Palette.hairline))
        .accessibilityElement(children: .combine)
    }
}

func gb(_ v: Double) -> String {
    v <= 0 ? "0" : v >= 100 ? "\(Int(v.rounded())) GB" : v >= 1 ? String(format: "%.1f GB", v) : String(format: "%.0f MB", v * 1000)
}

func hourLabel(_ h: Int) -> String {
    let d = Calendar.current.date(bySettingHour: h, minute: 0, second: 0, of: .now)!
    return d.formatted(.dateTime.hour())
}

// MARK: - Plan burn-up

private struct BurnUpChart: View {
    let data: InsightData
    @State private var selected: Date?

    var body: some View {
        let cap = data.capGB
        let last = data.cumulative.last
        let top = max(cap.map { $0 * 1.08 } ?? 0, data.projectedGB * 1.1, (last?.usedGB ?? 0) * 1.2, 1)
        VStack(alignment: .leading, spacing: 10) {
        Chart {
            ForEach(data.cumulative) { p in
                AreaMark(x: .value("Day", p.day, unit: .day), y: .value("Used", p.usedGB))
                    .foregroundStyle(.linearGradient(colors: [ChartInk.down.opacity(0.35), ChartInk.down.opacity(0.02)], startPoint: .top, endPoint: .bottom))
                    .interpolationMethod(.monotone)
                LineMark(x: .value("Day", p.day, unit: .day), y: .value("Used", p.usedGB), series: .value("Line", "Used"))
                    .foregroundStyle(ChartInk.down).lineStyle(StrokeStyle(lineWidth: 2)).interpolationMethod(.monotone)
            }
            if let cap {
                // Even daily budget: from zero at the cycle start to the cap at its end.
                LineMark(x: .value("Day", data.cycle.start), y: .value("Used", 0.0), series: .value("Line", "Budget"))
                    .foregroundStyle(ChartInk.budget).lineStyle(StrokeStyle(lineWidth: 1, dash: [4, 4]))
                LineMark(x: .value("Day", data.cycle.end), y: .value("Used", cap), series: .value("Line", "Budget"))
                    .foregroundStyle(ChartInk.budget).lineStyle(StrokeStyle(lineWidth: 1, dash: [4, 4]))
                RuleMark(y: .value("Cap", cap))
                    .foregroundStyle(Palette.mordor.opacity(0.7)).lineStyle(StrokeStyle(lineWidth: 1))
                    .annotation(position: .top, alignment: .leading) { Text("Cap \(gb(cap))").font(.caption2).foregroundStyle(Palette.inkMuted) }
            }
            if let last {
                // Projection at the current pace to the end of the cycle.
                LineMark(x: .value("Day", last.day, unit: .day), y: .value("Used", last.usedGB), series: .value("Line", "Forecast"))
                    .foregroundStyle(ChartInk.down.opacity(0.7)).lineStyle(StrokeStyle(lineWidth: 2, dash: [2, 4]))
                LineMark(x: .value("Day", data.cycle.end), y: .value("Used", data.projectedGB), series: .value("Line", "Forecast"))
                    .foregroundStyle(ChartInk.down.opacity(0.7)).lineStyle(StrokeStyle(lineWidth: 2, dash: [2, 4]))
                    .annotation(position: .leading, alignment: .center) {
                        Text("≈ \(gb(data.projectedGB))").font(.caption2).foregroundStyle(Palette.inkMuted)
                    }
            }
            if let selected, let p = data.cumulative.min(by: { abs($0.day.timeIntervalSince(selected)) < abs($1.day.timeIntervalSince(selected)) }) {
                RuleMark(x: .value("Day", p.day, unit: .day)).foregroundStyle(Palette.hairline)
                    .annotation(position: .top, overflowResolution: .init(x: .fit, y: .disabled)) {
                        Tooltip(lines: [p.day.formatted(.dateTime.weekday(.abbreviated).month(.abbreviated).day()),
                                        "Used \(gb(p.usedGB)) so far"] + budgetLine(p))
                    }
            }
        }
        .chartXScale(domain: data.cycle.start...data.cycle.end)
        .chartYScale(domain: 0...top)
        .chartXSelection(value: $selected)
        .frame(height: 230)
        .chartYAxis { AxisMarks { v in AxisGridLine().foregroundStyle(Palette.hairline); AxisValueLabel { if let g = v.as(Double.self) { Text(gb(g)) } } } }
        .chartXAxis { AxisMarks(values: .stride(by: .day, count: 7)) { _ in AxisGridLine().foregroundStyle(Palette.hairline.opacity(0.5)); AxisValueLabel(format: .dateTime.month(.abbreviated).day(), collisionResolution: .greedy) } }
        .accessibilityLabel("Plan use this cycle: \(gb(data.cycleGB)) used, about \(gb(data.projectedGB)) by the end")
        if data.capGB != nil {
            HStack(spacing: 16) {
                legendDot(ChartInk.down, "Used")
                legendDot(ChartInk.budget, "Even daily budget")
                legendDot(Palette.mordor, "Cap")
            }
            .font(.caption)
        }
        }
    }

    private func budgetLine(_ p: InsightData.DayPoint) -> [String] {
        guard let cap = data.capGB else { return [] }
        let elapsed = p.day.addingTimeInterval(86_400).timeIntervalSince(data.cycle.start) / data.cycle.duration
        let budget = cap * min(1, elapsed)
        let diff = p.usedGB - budget
        return [diff > 0 ? "\(gb(diff)) over budget" : "\(gb(-diff)) under budget"]
    }
}

// MARK: - Traffic

struct TrafficChart: View {
    let points: [UsagePoint]
    var unit: Calendar.Component = .day
    @State private var selected: Date?

    var body: some View {
        Chart {
            ForEach(points) { p in
                BarMark(x: .value("Time", p.start, unit: unit), y: .value("GB", InsightData.gb(p.bytes.download)))
                    .foregroundStyle(by: .value("Direction", "Download")).cornerRadius(3)
                BarMark(x: .value("Time", p.start, unit: unit), y: .value("GB", InsightData.gb(p.bytes.upload)))
                    .foregroundStyle(by: .value("Direction", "Upload")).cornerRadius(3)
            }
            if let selected, let p = nearest(selected) {
                RuleMark(x: .value("Time", p.start, unit: unit)).foregroundStyle(Palette.hairline)
                    .annotation(position: .top, overflowResolution: .init(x: .fit, y: .disabled)) {
                        Tooltip(lines: [p.start.formatted(unit == .hour ? .dateTime.weekday(.abbreviated).hour() : .dateTime.weekday(.abbreviated).month(.abbreviated).day()),
                                        "↓ \(Format.bytes(p.bytes.download))", "↑ \(Format.bytes(p.bytes.upload))"])
                    }
            }
        }
        .chartForegroundStyleScale(["Download": ChartInk.down, "Upload": ChartInk.up])
        .chartLegend(.hidden)
        .chartXSelection(value: $selected)
        .chartYAxis { AxisMarks { v in AxisGridLine().foregroundStyle(Palette.hairline); AxisValueLabel { if let g = v.as(Double.self) { Text(gb(g)) } } } }
        .accessibilityLabel("Download and upload over time")
    }

    private func nearest(_ date: Date) -> UsagePoint? {
        points.min { abs($0.start.timeIntervalSince(date)) < abs($1.start.timeIntervalSince(date)) }
    }
}

private struct Tooltip: View {
    let lines: [String]
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            ForEach(Array(lines.enumerated()), id: \.offset) { i, l in
                Text(l).font(i == 0 ? .caption.weight(.semibold) : .caption).foregroundStyle(i == 0 ? Palette.ink : Palette.inkMuted)
            }
        }
        .monospacedDigit()
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 8).fill(Palette.night.opacity(0.95)))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Palette.hairline))
    }
}

// MARK: - Devices over time

private struct DevicesOverTime: View {
    let data: InsightData
    let unit: Calendar.Component
    @State private var selected: Date?

    var body: some View {
        Chart {
            ForEach(data.deviceSeries) { p in
                BarMark(x: .value("Time", p.start, unit: unit), y: .value("GB", p.gb))
                    .foregroundStyle(by: .value("Device", p.series)).cornerRadius(2)
            }
            if let selected {
                let slot = data.deviceSeries.map(\.start).min { abs($0.timeIntervalSince(selected)) < abs($1.timeIntervalSince(selected)) }
                if let slot {
                    RuleMark(x: .value("Time", slot, unit: unit)).foregroundStyle(Palette.hairline)
                        .annotation(position: .top, overflowResolution: .init(x: .fit, y: .disabled)) {
                            let rows = data.deviceSeries.filter { $0.start == slot && $0.gb > 0.0005 }.sorted { $0.gb > $1.gb }
                            Tooltip(lines: [slot.formatted(unit == .hour ? .dateTime.hour() : .dateTime.month(.abbreviated).day())]
                                    + rows.map { "\($0.series): \(gb($0.gb))" })
                        }
                }
            }
        }
        .chartForegroundStyleScale(domain: data.seriesOrder, range: data.seriesColors)
        .chartLegend(position: .top, alignment: .leading, spacing: 8)
        .chartXSelection(value: $selected)
        .chartYAxis { AxisMarks { v in AxisGridLine().foregroundStyle(Palette.hairline); AxisValueLabel { if let g = v.as(Double.self) { Text(gb(g)) } } } }
    }
}

// MARK: - Ranking

private struct DeviceRanking: View {
    let data: InsightData
    @Binding var selected: DeviceID?

    var body: some View {
        let top = data.ranking.first?.bytes.total ?? 1
        VStack(alignment: .leading, spacing: 9) {
            if data.ranking.isEmpty { Text("No measured use in this range yet.").font(.callout).foregroundStyle(Palette.inkMuted) }
            ForEach(data.ranking.prefix(10)) { d in
                Button { selected = selected == d.id ? nil : d.id } label: {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            RoundedRectangle(cornerRadius: 2).fill(d.color).frame(width: 8, height: 8)
                            Text(d.name).foregroundStyle(Palette.ink).lineLimit(1)
                            if let m = d.maker { Text(m).font(.caption).foregroundStyle(Palette.inkFaint).lineLimit(1) }
                            Spacer(minLength: 6)
                            // Unusual upload share is worth a look: cameras, backups, or something sending data out.
                            if d.uploadShare > 0.4, d.bytes.upload > 500_000_000 {
                                Label("\(Int(d.uploadShare * 100))% upload", systemImage: "arrow.up.circle")
                                    .font(.caption).foregroundStyle(Palette.ember)
                                    .help("This device sends out more than usual. Normal for cameras and backups; worth checking otherwise.")
                            }
                            Text(Format.bytes(d.bytes.total)).font(.callout.monospacedDigit()).foregroundStyle(Palette.inkMuted)
                        }
                        GeometryReader { g in
                            let w = g.size.width * CGFloat(Double(d.bytes.total) / Double(max(top, 1)))
                            HStack(spacing: 2) {
                                RoundedRectangle(cornerRadius: 3).fill(ChartInk.down)
                                    .frame(width: max(2, w * CGFloat(1 - d.uploadShare) - 1))
                                RoundedRectangle(cornerRadius: 3).fill(ChartInk.up)
                                    .frame(width: max(d.bytes.upload > 0 ? 2 : 0, w * CGFloat(d.uploadShare) - 1))
                            }
                        }
                        .frame(height: 6)
                    }
                    .padding(.vertical, 2)
                    .opacity(selected == nil || selected == d.id ? 1 : 0.4)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Show only \(d.name) in the charts")
            }
            HStack(spacing: 14) {
                legendDot(ChartInk.down, "Download")
                legendDot(ChartInk.up, "Upload")
            }
            .font(.caption)
        }
    }
}

// MARK: - Heatmap

private struct HourHeatmap: View {
    let cells: [InsightData.HeatCell]
    @State private var hover: InsightData.HeatCell?

    var body: some View {
        let days = Calendar.current.shortWeekdaySymbols
        let peak = max(cells.map(\.gb).max() ?? 0, 0.0001)
        VStack(alignment: .leading, spacing: 6) {
            Chart(cells) { c in
                RectangleMark(x: .value("Hour", String(c.hour)), y: .value("Day", days[c.weekday - 1]), width: .ratio(0.86), height: .ratio(0.82))
                    .foregroundStyle(color(c.gb / peak))
                    .cornerRadius(2)
            }
            .chartYScale(domain: days)
            .chartXScale(domain: (0..<24).map(String.init))
            .chartXAxis { AxisMarks(values: ["6", "12", "18"]) { v in AxisValueLabel { if let h = v.as(String.self).flatMap(Int.init) { Text(hourLabel(h)) } } } }
            .chartOverlay { proxy in
                GeometryReader { g in
                    Rectangle().fill(.clear).contentShape(Rectangle())
                        .onContinuousHover { phase in
                            guard case .active(let pt) = phase, let frame = proxy.plotFrame else { hover = nil; return }
                            let origin = g[frame].origin
                            let x = pt.x - origin.x, y = pt.y - origin.y
                            if let h: String = proxy.value(atX: x), let day: String = proxy.value(atY: y),
                               let wd = days.firstIndex(of: day), let hour = Int(h) {
                                hover = cells.first { $0.weekday == wd + 1 && $0.hour == hour }
                            }
                        }
                }
            }
            HStack {
                Text(hover.map { "\(days[$0.weekday - 1]) \(hourLabel($0.hour)): about \(gb($0.gb)) per hour" } ?? "Hover a square for its average.")
                    .font(.caption).foregroundStyle(Palette.inkMuted).monospacedDigit()
                Spacer()
                Text("less").font(.caption2).foregroundStyle(Palette.inkFaint)
                ForEach(0..<ChartInk.heat.count, id: \.self) { i in RoundedRectangle(cornerRadius: 2).fill(ChartInk.heat[i]).frame(width: 10, height: 10) }
                Text("more").font(.caption2).foregroundStyle(Palette.inkFaint)
            }
        }
    }

    private func color(_ t: Double) -> Color {
        guard t > 0 else { return Color.white.opacity(0.04) }
        let i = min(ChartInk.heat.count - 1, Int((t * Double(ChartInk.heat.count - 1)).rounded()))
        return ChartInk.heat[i]
    }
}

// MARK: - By kind

private struct KindBars: View {
    let rows: [(kind: DeviceKind, gb: Double)]
    var body: some View {
        let top = rows.first?.gb ?? 1
        VStack(alignment: .leading, spacing: 8) {
            if rows.isEmpty { Text("Nothing measured yet.").font(.callout).foregroundStyle(Palette.inkMuted) }
            ForEach(rows, id: \.kind) { r in
                HStack(spacing: 8) {
                    DeviceGlyph.art(r.kind, isWired: false).image(16)
                    Text(r.kind.label).foregroundStyle(Palette.ink).frame(width: 140, alignment: .leading).lineLimit(1)
                    GeometryReader { g in
                        RoundedRectangle(cornerRadius: 3).fill(ChartInk.series[0])
                            .frame(width: max(2, g.size.width * CGFloat(r.gb / max(top, 0.0001))))
                    }
                    .frame(height: 6)
                    Text(gb(r.gb)).font(.callout.monospacedDigit()).foregroundStyle(Palette.inkMuted).frame(width: 70, alignment: .trailing)
                }
            }
        }
    }
}

// MARK: - Table

private struct DataTable: View {
    let points: [UsagePoint]
    let unit: Calendar.Component
    var body: some View {
        Grid(alignment: .trailing, horizontalSpacing: 24, verticalSpacing: 4) {
            GridRow {
                Text(unit == .hour ? "Hour" : "Day").gridColumnAlignment(.leading)
                Text("Download"); Text("Upload"); Text("Total")
            }
            .font(.caption.weight(.semibold)).foregroundStyle(Palette.inkMuted)
            ForEach(points.reversed()) { p in
                GridRow {
                    Text(p.start.formatted(unit == .hour ? .dateTime.weekday(.abbreviated).hour() : .dateTime.weekday(.abbreviated).month(.abbreviated).day()))
                    Text(Format.bytes(p.bytes.download)); Text(Format.bytes(p.bytes.upload)); Text(Format.bytes(p.bytes.total))
                }
                .font(.callout.monospacedDigit()).foregroundStyle(Palette.ink)
            }
        }
        .textSelection(.enabled)
    }
}
