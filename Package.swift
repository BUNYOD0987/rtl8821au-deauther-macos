// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "archer-t2u-plus-macos-driver",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "RTL8821AU", targets: ["RTL8821AU"]),
        .executable(name: "rtlctl", targets: ["rtlctl"]),
    ],
    targets: [
        // Userspace chip driver (USB access, register map, power, firmware).
        .target(
            name: "RTL8821AU",
            linkerSettings: [.linkedFramework("IOUSBHost"), .linkedFramework("IOKit")]
        ),
        // Command line tool for bring-up and debugging.
        .executableTarget(name: "rtlctl", dependencies: ["RTL8821AU"]),
        // Menu bar app (AppKit only). Talks to the root service over its control socket;
        // deliberately no dependency on the RTL8821AU library.
        .executableTarget(name: "DongleWiFi", linkerSettings: [.linkedFramework("AppKit"), .linkedFramework("IOKit")]),
    ]
)
