// swift-tools-version: 6.0
// The macOS approver helper is five Swift libraries and one executable, with
// no third-party package: ApproverCore holds the whole decision with no
// platform code, ApproverPlatform holds the adapters whose real calls S2b
// proves by hand on the owner's Mac, ApproverUI holds the three window
// controllers and their view models, ApproverHost holds the launch rules and
// the host loop over the inherited socket, and ApproverApp holds the wiring
// the executable can test — the Team ID, the lock paths, the session lock,
// the menu, the event loop, the launch order and the setup window's runner.
// The approver executable keeps only the live adapters. Every dependency the
// session has is a protocol with an in-memory fake, so the whole flow is
// tested without a certificate, a Secure Enclave or LocalAuthentication.
import PackageDescription

let package = Package(
    name: "ApproverCore",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "ApproverCore", targets: ["ApproverCore"]),
        .library(name: "ApproverPlatform", targets: ["ApproverPlatform"]),
    ],
    targets: [
        .target(
            name: "ApproverCore",
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "ApproverPlatform",
            dependencies: ["ApproverCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "ApproverUI",
            dependencies: ["ApproverCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "ApproverHost",
            dependencies: ["ApproverCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "ApproverApp",
            dependencies: ["ApproverCore", "ApproverPlatform", "ApproverHost", "ApproverUI"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .executableTarget(
            name: "approver",
            dependencies: [
                "ApproverCore", "ApproverPlatform", "ApproverHost", "ApproverUI", "ApproverApp",
            ],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "ApproverCoreTests",
            dependencies: ["ApproverCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "ApproverPlatformTests",
            dependencies: ["ApproverPlatform", "ApproverCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "ApproverUITests",
            dependencies: ["ApproverUI", "ApproverCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "ApproverHostTests",
            dependencies: ["ApproverHost", "ApproverCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "ApproverAppTests",
            dependencies: ["ApproverApp", "ApproverCore", "ApproverHost", "ApproverPlatform", "ApproverUI"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
    ]
)
