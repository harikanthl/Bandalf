// swift-tools-version: 6.2
// BandalfKit — shared engine for the Bandalf Mac hub and iOS viewer.
// SPDX-License-Identifier: GPL-3.0-or-later

import PackageDescription

let package = Package(
    name: "BandalfKit",
    platforms: [.macOS(.v26), .iOS(.v26)],
    products: [
        .library(name: "BandalfCore", targets: ["BandalfCore"]),
        .library(name: "RouterKit", targets: ["RouterKit"]),
        .library(name: "SecurityKit", targets: ["SecurityKit"]),
        .library(name: "BandalfStore", targets: ["BandalfStore"]),
        .library(name: "OperatorLLM", targets: ["OperatorLLM"]),
        .library(name: "Discovery", targets: ["Discovery"]),
        .library(name: "RouterLearning", targets: ["RouterLearning"]),
        .library(name: "NetworkMemory", targets: ["NetworkMemory"]),
        .executable(name: "bandalf-probe", targets: ["bandalf-probe"]),
    ],
    dependencies: [
        // Same GRDB as ezlaw (7.12.0) and Operator (7.11.x): SwiftPM reuses its shared clone in ~/Library/Caches/org.swift.swiftpm.
        .package(url: "https://github.com/groue/GRDB.swift.git", exact: "7.12.0"),
    ],
    targets: [
        // Pure models + accounting. No networking, safe for iOS.
        .target(name: "BandalfCore"),
        // Router adapters (Mac hub only in practice).
        .target(name: "RouterKit", dependencies: ["BandalfCore"]),
        // Wraps real open-source security tools (nuclei, osquery, CISA KEV, …) behind one Findings model. Mac hub only.
        .target(name: "SecurityKit", dependencies: ["BandalfCore"]),
        // SQLite (GRDB, MIT): usage time series, devices, findings history, scans.
        .target(name: "BandalfStore", dependencies: ["BandalfCore", "SecurityKit", .product(name: "GRDB", package: "GRDB.swift")]),
        // What's on the LAN: IEEE maker lookup, Bonjour, SSDP/UPnP descriptions, device-kind profiles. Mac hub only.
        .target(name: "Discovery", dependencies: ["BandalfCore"]),
        // What the person (and, with their approval, assistants) told Bandalf to remember: OKF pages with
        // sources and review, lifted from ezLaw / Operator.
        .target(name: "NetworkMemory", dependencies: ["BandalfCore"]),
        // Fake routers that follow each vendor's documented API, for tests and `bandalf-probe learn`. Never in the app.
        .target(name: "RouterFakes", dependencies: ["BandalfCore"]),
        // The router lab (probe, test and save tools for AI agents) and the learner loop, outside the app so they run
        // in tests and the CLI too.
        .target(name: "RouterLearning", dependencies: ["BandalfCore", "RouterKit", "OperatorLLM"]),
        // Claude / OpenAI / xAI / Gemini clients and the tool-calling loop. Vendored from our own Operator project
        // (zero dependencies); the in-app chat drives it with the same ToolRegistry the MCP server serves.
        .target(name: "OperatorLLM", swiftSettings: [.defaultIsolation(nil)]),
        // Developer CLI to verify an adapter against a real router.
        .executableTarget(name: "bandalf-probe", dependencies: ["RouterKit", "BandalfCore", "SecurityKit", "Discovery", "RouterFakes", "RouterLearning", "OperatorLLM"]),
        .testTarget(name: "BandalfCoreTests", dependencies: ["BandalfCore"]),
        .testTarget(name: "RouterKitTests", dependencies: ["RouterKit", "RouterFakes"]),
        .testTarget(name: "RouterLearningTests", dependencies: ["RouterLearning", "RouterFakes", "RouterKit"]),
        .testTarget(name: "SecurityKitTests", dependencies: ["SecurityKit", "RouterFakes"]),
        .testTarget(name: "BandalfStoreTests", dependencies: ["BandalfStore"]),
        .testTarget(name: "DiscoveryTests", dependencies: ["Discovery"]),
        .testTarget(name: "OperatorLLMTests", dependencies: ["OperatorLLM"]),
        .testTarget(name: "NetworkMemoryTests", dependencies: ["NetworkMemory", "BandalfCore"]),
    ]
)
