// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SignerContracts",
    platforms: [.macOS(.v13)],
    products: [.library(name: "SignerContracts", targets: ["SignerContracts"])],
    targets: [
        .target(name: "SignerContracts"),
        .testTarget(name: "SignerContractsTests", dependencies: ["SignerContracts"], resources: [.copy("Fixtures")])
    ]
)
