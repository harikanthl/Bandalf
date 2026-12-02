// SPDX-License-Identifier: GPL-3.0-or-later
import SwiftUI

/// Bandalf the fennec-fox wizard. Each pose has one job; don't use them as decoration.
enum Mascot: String {
    case hero       // welcome, onboarding, about
    case alert      // something needs attention (new device, threat)
    case celebrate  // month ended under the cap, all checks passed
    case sleep      // all quiet: nothing to report
    case badge      // small avatar (AI chat, notifications)
    case appicon

    func image(height: CGFloat) -> some View {
        Image("Mascot/\(rawValue)")
            .resizable()
            .interpolation(.high)
            .aspectRatio(contentMode: .fit)
            .frame(height: height)
            .accessibilityHidden(true)
    }
}
