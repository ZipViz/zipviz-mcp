import Foundation
import SignerHostCoreTestSupport
@main struct CoreChecksMain {
    static func main() async {
        do {let count = try await CoreScenarios.run() + NostrLinkScenarios.run();print("Native core checks passed: \(count) assertions; fake storage, owner UI and signature ports only")}
        catch {fputs("Native core checks failed\n",stderr);exit(1)}
    }
}
