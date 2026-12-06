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
    ],
    dependencies: [.package(path: "../SignerContracts")],
    targets: [
        .target(name: "SignerHostCore", dependencies: [.product(name: "SignerContracts", package: "SignerContracts")]),
        .target(name: "SignerHostMac", dependencies: ["SignerHostCore", .product(name: "SignerContracts", package: "SignerContracts")]),
        .executableTarget(name: "ZipVizSigner", dependencies: ["SignerHostCore", "SignerHostMac", .product(name: "SignerContracts", package: "SignerContracts")]),
        .testTarget(name: "SignerHostCoreTests", dependencies: ["SignerHostCore", .product(name: "SignerContracts", package: "SignerContracts")], exclude: ["Checks.swift"]),
        .executableTarget(name: "SignerHostCoreChecks", dependencies: ["SignerHostCore", .product(name: "SignerContracts", package: "SignerContracts")], path: "Tests/SignerHostCoreTests", exclude: ["HostCoreTests.swift"], sources: ["Checks.swift", "Fakes.swift", "CoreScenarios.swift"]),
        .testTarget(name: "SignerHostOwnerTests", dependencies: ["SignerHostMac", "SignerHostCore", .product(name: "SignerContracts", package: "SignerContracts")]),
        .testTarget(name: "SignerHostMacTests", dependencies: ["SignerHostMac", "SignerHostCore", .product(name: "SignerContracts", package: "SignerContracts")], exclude: ["Checks.swift"]),
        .executableTarget(name: "SignerHostMacChecks", dependencies: ["SignerHostMac", "SignerHostCore", .product(name: "SignerContracts", package: "SignerContracts")], path: "Tests/SignerHostMacTests", exclude: ["KeychainStateTests.swift", "RuntimeGuardTests.swift", "SeedVaultTests.swift"], sources: ["Checks.swift", "AdapterTestSupport.swift"]),
    ]
)
