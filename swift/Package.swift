// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "CryptojackerSmacker",
    // CLI + core: macOS 10.13 High Sierra and later. The SwiftUI app needs
    // 10.15 Catalina or later (make-app.sh sets LSMinimumSystemVersion 10.15).
    platforms: [.macOS(.v10_13)],
    products: [
        .library(name: "CJSmackCore", targets: ["CJSmackCore"]),
        .executable(name: "cjsmack", targets: ["cjsmack"]),
        .executable(name: "CJSmackApp", targets: ["CJSmackApp"]),
    ],
    targets: [
        // Shared detect/respond/isolate/report/persistence logic. No dependencies.
        .target(name: "CJSmackCore"),
        // Command-line front-end for headless / fleet use.
        .executableTarget(
            name: "cjsmack",
            dependencies: ["CJSmackCore"]
        ),
        // SwiftUI app front-end. Open Package.swift in Xcode, pick the
        // "CJSmackApp" scheme, and Run. App Sandbox is off (package executable),
        // which this tool needs to inspect processes and write /etc/hosts.
        .executableTarget(
            name: "CJSmackApp",
            dependencies: ["CJSmackCore"]
        ),
    ]
)
