// swift-tools-version: 6.0
// The macOS approver helper is a Swift library only (ruling R2): no platform
// code, no third-party package. Every dependency the session has is a protocol
// with an in-memory fake, so the whole flow is tested without a certificate.
import PackageDescription

let package = Package(
    name: "ApproverCore",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "ApproverCore", targets: ["ApproverCore"]),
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
    ]
)
