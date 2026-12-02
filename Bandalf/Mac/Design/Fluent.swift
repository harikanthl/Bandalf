// SPDX-License-Identifier: GPL-3.0-or-later
// Microsoft Fluent Emoji 3D (MIT) — see ThirdParty/FluentEmoji-LICENSE.txt.
import SwiftUI

enum Fluent: String {
    case mobilePhone = "mobile_phone"
    case sparkles
    case checkMark = "check_mark_button"
    case warning
    case moneyWithWings = "money_with_wings"
    case eyes
    case locked
    case bell
    case fire
    case highVoltage = "high_voltage"
    case brain
    case trophy
    case partyPopper = "party_popper"
    case hourglass = "hourglass_not_done"
    case laptop
    case television
    case desktop = "desktop_computer"
    case videoGame = "video_game"
    case shield
    case mage

    /// The 3D glyph at a given point size. Decorative by default (pair it with text).
    func image(_ size: CGFloat) -> some View {
        Image("Fluent/\(rawValue)")
            .resizable()
            .interpolation(.high)
            .aspectRatio(contentMode: .fit)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}
