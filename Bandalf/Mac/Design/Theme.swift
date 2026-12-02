// SPDX-License-Identifier: GPL-3.0-or-later
//
// Bandalf's visual language: "night sky over Middle-earth".
// Near-black surfaces like the notch itself, one luminous signature gradient (Aether → Frost) for data,
// and status colours used sparingly — red only when something is genuinely wrong.

import SwiftUI

enum Palette {
    // Surfaces
    static let night      = Color(hex: 0x0A0B10)   // base, matches the notch
    static let dusk       = Color(hex: 0x141726)   // top of the panel gradient
    static let card       = Color.white.opacity(0.055)
    static let cardHover  = Color.white.opacity(0.095)
    static let hairline   = Color.white.opacity(0.08)

    // Text
    static let ink        = Color(hex: 0xF2F3F8)
    static let inkMuted   = Color(hex: 0xF2F3F8).opacity(0.62)
    static let inkFaint   = Color(hex: 0xF2F3F8).opacity(0.38)

    // Signature data colours
    static let aether     = Color(hex: 0x9B8CFF)   // download — wizard's-light violet
    static let frost      = Color(hex: 0x5FD3F3)   // upload — elven cyan

    // Status (used sparingly)
    static let elven      = Color(hex: 0x5EE6A8)   // on track / safe
    static let ember      = Color(hex: 0xFFB547)   // watch
    static let mordor     = Color(hex: 0xFF5C5C)   // over cap / real threat only

    static let signature = LinearGradient(colors: [aether, frost], startPoint: .leading, endPoint: .trailing)
    static let panelBackground = LinearGradient(colors: [dusk, night], startPoint: .top, endPoint: .bottom)
}

extension Color {
    nonisolated init(hex: UInt32) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255
        )
    }
}

/// Every curve and duration lives here (see research/10-design-direction.md).
enum Motion {
    static let out      = Animation.timingCurve(0.23, 1, 0.32, 1, duration: 0.20)
    static let outFast  = Animation.timingCurve(0.23, 1, 0.32, 1, duration: 0.16)
    static let move     = Animation.timingCurve(0.77, 0, 0.175, 1, duration: 0.25)
    static let sheet    = Animation.timingCurve(0.32, 0.72, 0, 1, duration: 0.35)
    static let island   = Animation.spring(duration: 0.45, bounce: 0.18)
    static let islandIn = Animation.spring(duration: 0.35, bounce: 0)
    static let toast    = Animation.timingCurve(0.25, 0.1, 0.25, 1, duration: 0.40)
    /// Hover and colour-only changes: plain `ease`, short, so the pointer never waits on it.
    static let hover    = Animation.timingCurve(0.25, 0.1, 0.25, 1, duration: 0.15)
}

/// Press feedback for anything clickable: a subtle 0.97 scale, fast ease-out.
struct PressableStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .animation(Motion.outFast, value: configuration.isPressed)
    }
}

/// A quiet, rounded "chip" button used in the panel footer and setup.
struct ChipButtonStyle: ButtonStyle {
    var prominent = false
    func makeBody(configuration: Configuration) -> some View {
        Chip(configuration: configuration, prominent: prominent)
    }

    /// A view (not just modifiers) so the chip can hold its own hover state.
    private struct Chip: View {
        let configuration: Configuration
        let prominent: Bool
        @State private var hovering = false
        @Environment(\.isEnabled) private var isEnabled

        var body: some View {
        configuration.label
            .font(.callout.weight(.medium))
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false) // a button keeps its words on one line; the row gives way
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .foregroundStyle(prominent ? Palette.night : Palette.ink)
            .background {
                Capsule().fill(prominent ? AnyShapeStyle(Palette.signature) : AnyShapeStyle(hovering ? Palette.cardHover : Palette.card))
            }
            .overlay { Capsule().strokeBorder(Palette.hairline, lineWidth: prominent ? 0 : 1) }
            .brightness(prominent && hovering ? 0.06 : 0)
            .opacity(isEnabled ? 1 : 0.45)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .animation(Motion.outFast, value: configuration.isPressed)
            .animation(Motion.hover, value: hovering)
            .contentShape(Capsule())
            .onHover { hovering = $0 && isEnabled }
        }
    }
}

enum Format {
    static func bytes(_ value: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: value), countStyle: .decimal)
    }

    /// "612" + "GB" split, for big numerals with a small unit.
    static func split(_ value: UInt64) -> (number: String, unit: String) {
        let s = bytes(value)
        let parts = s.split(separator: " ", maxSplits: 1)
        return parts.count == 2 ? (String(parts[0]), String(parts[1])) : (s, "")
    }
}
