# Design direction: motion and interaction spec (Emil Kowalski principles applied to SwiftUI)

**Personality:** a calm guardian. Data surfaces are crisp, fast and quiet, like a banking-grade instrument. The rare moments (a threat blocked, the month ending under the cap, first setup) get the delight. Motion follows how often the user sees something: the more often, the less motion.

## 1. Motion tokens (one file: `Motion.swift`)

```swift
enum Motion {
    // Strong ease-out: entering and exiting UI
    static let out      = Animation.timingCurve(0.23, 1, 0.32, 1, duration: 0.20)
    static let outFast  = Animation.timingCurve(0.23, 1, 0.32, 1, duration: 0.16)   // press feedback, exits
    // Strong ease-in-out: things that move or morph on screen
    static let move     = Animation.timingCurve(0.77, 0, 0.175, 1, duration: 0.25)
    // iOS drawer/sheet curve
    static let sheet    = Animation.timingCurve(0.32, 0.72, 0, 1, duration: 0.35)
    // The notch must feel alive and interruptible
    static let island   = Animation.spring(duration: 0.45, bounce: 0.18)
    static let islandIn = Animation.spring(duration: 0.35, bounce: 0.0)              // collapsing: no bounce
    // Alert pop-outs: slightly slower and elegant (the Sonner approach)
    static let toast    = Animation.timingCurve(0.25, 0.1, 0.25, 1, duration: 0.40)   // CSS `ease`
}
```

Rules:
- **Never** use `.easeIn` and **never** use the default `.easeInOut` for UI.
- UI animations stay **under 300 ms**. The exceptions are sheets (≤ 500 ms) and alert pop-outs (400 ms).
- **Exits are faster than entrances:** 200 ms in, 160 ms out.
- With **Reduce Motion** (`@Environment(\.accessibilityReduceMotion)`), drop all position, scale and spring movement. Keep opacity and colour fades of about 150 ms, because they help comprehension.

## 2. Per-surface decisions (by how often each is seen)

| Surface | How often | Motion decision |
|---|---|---|
| Global hotkey that opens the panel | 100+/day possible | **No animation.** It appears instantly, Raycast-style. Never animate keyboard-triggered actions. |
| Menu bar panel (click) | Tens/day | Opacity plus `scaleEffect(0.98 → 1, anchor: .top)`, 160 ms `Motion.outFast`. **No row stagger** here. |
| Notch: collapsed → hover-expand | Tens/day | `Motion.island` spring, scaled from **`anchor: .top`** (from the notch itself). It must be interruptible: moving the pointer away mid-expand reverses smoothly from wherever it is. No content stagger. Content fades in 60 ms after the shape starts. |
| Notch: collapse | Tens/day | `Motion.islandIn` (no bounce), faster than the expand. |
| Live numbers (speed, GB, %) | Continuous | `.contentTransition(.numericText())` with a monospaced-digit font. **No spring or bounce on functional data.** Sparkline is drawn with `Canvas`, with each new point shifted in linearly. |
| Quota ring | On change (per minute) | Animate `trim` only when the value changes, using `Motion.move`. The colour shifts (on track → watch → over) with a 200 ms colour fade. Never loop it. |
| Alert pop-outs (new device, spike, outage, approval) | Occasional | They come down out of the notch and go back up into it (**same direction in and out**), using `Motion.toast`. **The timer pauses while hovered** and while the Mac is idle or locked. Several alerts stack into one. Interruptible: use transitions, not keyframe animations. |
| Dashboard window: first open of the day | Occasional | Device rows stagger in at 30–80 ms, **non-uniform** (0, 40, 70, 95 ms…), with an 8 pt rise plus fade. Never blocks interaction. |
| Device detail sheet | Occasional | `Motion.sheet`. Any popover anchors to the row it came from. |
| Tooltips (chart points, chips) | Often | First one after 400 ms delay with a 125 ms fade/scale (0.97). **Adjacent ones are instant**, with no animation. |
| Onboarding, first scan finding devices, month ended under cap, threat blocked | Rare | Delight is allowed: device "constellation" reveal, a calm glow on the guardian mark, *"Nothing passed."* |

## 3. Components

- **Press feedback on everything clickable:** a `PressableStyle: ButtonStyle` → `scaleEffect(isPressed ? 0.97 : 1)` with `Motion.outFast`.
- **Never appear from nothing:** use `.transition(.scale(scale: 0.95, anchor:).combined(with: .opacity))`, never `scale(0)`.
- **Origin-aware:** popovers and menus scale from their trigger (anchor). Centred modals are the only exception.
- **Crossfades between states** (e.g. "Scanning…" → "3 issues"): add `.blur(radius: switching ? 2 : 0)` to hide the double-image. Keep it ≤ 2–4 pt.
- **Hold-to-confirm for destructive router actions** (reboot, block, change Wi-Fi password): a fill sweeps across the button over **1.5–2 s linear** while held, and snaps back in **200 ms ease-out** on release. The deliberate press is slow and the response is fast. AI and MCP approval requests for these use the same control.
- **Hover effects only with a pointer.** On iOS there are none; use press states instead.
- **Segmented tabs (Day / Week / Month / Cycle):** a clipped duplicate layer (the clip-path tabs technique), so the selected colour transition is seamless. Implemented as a masked overlay that moves with `Motion.move`.

## 4. Performance

- Animate only `opacity`, `scaleEffect`, `offset`, `blur` (small radius) and `trim`. **Don't animate NSPanel frame or height on every data tick.** The notch shape morph is the one exception, and it uses a spring.
- Sparklines and the meter go in `Canvas` / `TimelineView(.periodic)`, at most 1 Hz for the speed meter.
- Pause all motion and polling-driven redraws when the panel is hidden or the screen is locked.

## 5. Visual foundations (to detail in the design system)

- Near-black notch surfaces (like the hardware) with vibrant, sparse accent colours:
  - one accent for "usage",
  - one for "safe",
  - amber for "watch",
  - red only for real threats.
- SF Pro Rounded for numbers, monospaced digits everywhere a number changes.
- Base the components on Operator's `OperatorUI` tokens (Sparkline, StatusDot, RiskChip, ApprovalCard), restyled to this personality.

## 6. Review ritual

- Watch every animation at **5× slow motion** using the Debug → Slow Animations toggle (a `Motion.debugScale` multiplier).
- Re-review the next day.
- Test the notch on a MacBook with a notch **and** on an external display (the pill fallback).
