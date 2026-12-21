// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "vz-micro",
    platforms: [.macOS(.v14)],
    products: [.executable(name: "vz-micro", targets: ["VZMicro"])],
    targets: [
        // Testable core: spec parsing/validation, instance registry, AF_UNIX
        // listener, APFS overlay clone, and the VZ boot/vsock-bridge engine.
        // Language mode stays v5: the engine is dispatch-queue based and does
        // not (yet) model Sendable.
        .target(name: "VZMicroKit", swiftSettings: [.swiftLanguageMode(.v5)]),
        .executableTarget(
            name: "VZMicro",
            dependencies: ["VZMicroKit"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        // Swift Testing (bundled with the toolchain; this machine has the
        // command line tools only, which ship no XCTest runtime).
        .testTarget(
            name: "VZMicroKitTests",
            dependencies: ["VZMicroKit"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
    ]
)
