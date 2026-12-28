// swift-tools-version: 6.0
// iOS app for building and installing from Linux with xtool. Tauri's own iOS
// project generator only runs on macOS; this package compiles Tauri's Swift
// layer and the plugins' Swift code, and links the app's Rust library.
// Run ../scripts/ios-xtool.sh, which fills Vendor/ and RustLib/.

import Foundation
import PackageDescription

let here = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let swift5: [SwiftSetting] = [.swiftLanguageMode(.v5)]

let package = Package(
    name: "FileShare",
    platforms: [.iOS(.v17)],
    products: [
        .library(name: "FileShare", targets: ["FileShare"]),
        // The share-sheet extension (PlugIns/ShareExtension.appex).
        .executable(name: "ShareExtension", targets: ["ShareExtension"]),
    ],
    dependencies: [
        // Must match the swift-rs crate version in Cargo.lock (same object layout).
        .package(url: "https://github.com/Brendonovich/swift-rs", exact: "1.0.9"),
    ],
    targets: [
        .target(
            name: "Tauri",
            dependencies: [.product(name: "SwiftRs", package: "swift-rs")],
            path: "Vendor/Tauri",
            swiftSettings: swift5
        ),
        .target(name: "TauriPluginDialog", dependencies: ["Tauri"], path: "Vendor/TauriPluginDialog", swiftSettings: swift5),
        .target(name: "TauriPluginNotification", dependencies: ["Tauri"], path: "Vendor/TauriPluginNotification", swiftSettings: swift5),
        .target(
            name: "FileShare",
            dependencies: ["Tauri", "TauriPluginDialog", "TauriPluginNotification"],
            linkerSettings: [
                .unsafeFlags(["-L\(here)/RustLib", "-lfileshare_desktop_lib"]),
                .linkedFramework("WebKit"),
                .linkedFramework("UIKit"),
                .linkedFramework("UserNotifications"),
                .linkedFramework("CoreData"),
                .linkedFramework("CoreLocation"),
                .linkedFramework("CoreText"),
                .linkedFramework("CoreImage"),
                .linkedFramework("CloudKit"),
                .linkedFramework("QuartzCore"),
                .linkedFramework("CoreGraphics"),
                .linkedFramework("Photos"),
                .linkedFramework("PhotosUI"),
                .linkedFramework("Security"),
                .linkedFramework("Intents"),
                .linkedFramework("SystemConfiguration"),
                // Whether the network is metered.
                .linkedFramework("Network"),
                // Finding FileShare devices over Bluetooth LE.
                .linkedFramework("CoreBluetooth"),
                .linkedLibrary("iconv"),
            ]
        ),
        .executableTarget(
            name: "ShareExtension",
            path: "Sources/ShareExtension",
            linkerSettings: [
                .linkedFramework("UIKit"),
                .linkedFramework("Intents"),
                .linkedFramework("UniformTypeIdentifiers"),
            ]
        ),
    ]
)
