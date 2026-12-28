// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SignerHost",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "SignerHostCore", targets: ["SignerHostCore"]),
        .library(name: "SignerHostMac", targets: ["SignerHostMac"]),
        .executable(name: "zipviz-signer", targets: ["ZipVizSigner"]),
        .executable(name: "signer-core-checks", targets: ["SignerHostCoreChecks"]),
        .executable(name: "signer-mac-checks", targets: ["SignerHostMacChecks"]),
        .executable(name: "signer-rehearsal-fixture", targets: ["SignerRehearsalFixture"]),
    ],
    dependencies: [.package(path: "../SignerContracts")],
    targets: [
        .target(name: "SignerHostCore", dependencies: [.product(name: "SignerContracts", package: "SignerContracts")]),
        .target(name: "SignerHostMac", dependencies: ["SignerHostCore", .product(name: "SignerContracts", package: "SignerContracts")]),
        .executableTarget(name: "ZipVizSigner", dependencies: ["SignerHostCore", "SignerHostMac", .product(name: "SignerContracts", package: "SignerContracts")]),
        .target(name: "SignerHostCoreTestSupport", dependencies: ["SignerHostCore", .product(name: "SignerContracts", package: "SignerContracts")], path: "Tests/CoreTestSupport"),
        .testTarget(name: "SignerHostCoreTests", dependencies: ["SignerHostCore", "SignerHostCoreTestSupport"]),
        .executableTarget(name: "SignerHostCoreChecks", dependencies: ["SignerHostCoreTestSupport"], path: "Tests/SignerHostCoreChecks"),
        .executableTarget(name: "SignerRehearsalFixture", dependencies: ["SignerHostCore", .product(name: "SignerContracts", package: "SignerContracts")], path: "Tests/SignerRehearsalFixture"),
        .target(name: "SignerHostOwnerTestSupport", dependencies: ["SignerHostMac", "SignerHostCore", .product(name: "SignerContracts", package: "SignerContracts")], path: "Tests/OwnerTestSupport"),
        .testTarget(name: "SignerHostOwnerTests", dependencies: ["SignerHostMac", "SignerHostCore", "SignerHostOwnerTestSupport", .product(name: "SignerContracts", package: "SignerContracts")]),
        .target(name: "SignerHostMacTestSupport", dependencies: ["SignerHostMac", "SignerHostCore", .product(name: "SignerContracts", package: "SignerContracts")], path: "Tests/MacTestSupport"),
        .testTarget(name: "SignerHostMacTests", dependencies: ["SignerHostMac", "SignerHostCore", "SignerHostMacTestSupport", .product(name: "SignerContracts", package: "SignerContracts")]),
        .executableTarget(name: "SignerHostMacChecks", dependencies: ["SignerHostMac", "SignerHostCore", "SignerHostMacTestSupport", .product(name: "SignerContracts", package: "SignerContracts")], path: "Tests/SignerHostMacChecks"),
    ]
)
