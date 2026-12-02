// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import SwiftUI

/// The signature element: how much of the plan this cycle has used. Colour carries the forecast, not decoration.
struct QuotaRing: View {
    /// 0…1+ of the cap; nil = unlimited plan.
    let fraction: Double?
    let status: Forecast.Status
    var lineWidth: CGFloat = 10

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var colors: [Color] {
        switch status {
        case .onTrack: [Palette.aether, Palette.frost, Palette.aether]
        case .watch: [Palette.ember, Color(hex: 0xFFD27A), Palette.ember]
        case .over: [Palette.mordor, Color(hex: 0xFF8A8A), Palette.mordor]
        }
    }

    var body: some View {
        let shown = min(max(fraction ?? 0, 0), 1)
        ZStack {
            Circle()
                .stroke(Palette.card, lineWidth: lineWidth)
            Circle()
                .trim(from: 0, to: shown)
                .stroke(
                    AngularGradient(colors: colors, center: .center, startAngle: .degrees(0), endAngle: .degrees(360 * max(shown, 0.01))),
                    style: StrokeStyle(lineWidth: lineWidth, lineCap: .round)
                )
                .rotationEffect(.degrees(-90))
                .shadow(color: colors[0].opacity(0.45), radius: 6)
                .animation(reduceMotion ? nil : Motion.move, value: shown)
                .animation(Motion.hover, value: status)

            VStack(spacing: 0) {
                if let fraction {
                    Text(fraction, format: .percent.precision(.fractionLength(0)))
                        .font(.system(size: 22, weight: .semibold, design: .rounded))
                        .monospacedDigit()
                        .contentTransition(.numericText())
                        .foregroundStyle(Palette.ink)
                    Text("of plan")
                        .font(.caption2)
                        .foregroundStyle(Palette.inkFaint)
                } else {
                    Image(systemName: "infinity")
                        .font(.system(size: 22, weight: .semibold))
                        .foregroundStyle(Palette.signature)
                }
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(fraction.map { "\(Int(($0 * 100).rounded())) percent of plan used" } ?? "Unlimited plan")
    }
}
