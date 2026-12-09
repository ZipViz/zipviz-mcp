import XCTest
import SignerHostOwnerTestSupport

// ELU-1252 acceptance tests for the Mac side. The scenarios live in
// OwnerTestSupport so a plain executable can run them where XCTest is not installed.
final class NostrLinkMacTests: XCTestCase {
    func testEveryNostrLinkMacScenario() async throws {
        for (name, scenario) in NostrLinkMacScenarios.all {
            do { try await scenario() } catch { XCTFail(name + ": \(error)") }
        }
    }
}
