// Prints the window number of Bandalf's main window, for screenshots of a window that may be off-screen or covered:
//
//     open Bandalf.app --args -debug.section Usage        (Debug builds: opens the main window on that page)
//     screencapture -x -o -l "$(swift Bandalf/scripts/window-id.swift)" /tmp/usage.png
//
import CoreGraphics

let windows = CGWindowListCopyWindowInfo([.optionAll], kCGNullWindowID) as? [[String: Any]] ?? []
for w in windows where (w[kCGWindowOwnerName as String] as? String) == "Bandalf" && (w[kCGWindowLayer as String] as? Int) == 0 {
    if let n = w[kCGWindowNumber as String] { print(n); break }
}
