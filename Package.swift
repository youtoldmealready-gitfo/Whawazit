// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "WhawazitAppleSignIn",
    platforms: [
        .iOS(.v13),
        .macOS(.v10_15),
    ],
    products: [
        .library(name: "AppleSignIn", targets: ["AppleSignIn"]),
    ],
    targets: [
        .target(name: "AppleSignIn"),
        .testTarget(
            name: "AppleSignInTests",
            dependencies: ["AppleSignIn"]
        ),
    ]
)
