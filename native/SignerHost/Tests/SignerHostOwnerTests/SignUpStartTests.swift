import XCTest
import SignerHostOwnerTestSupport

// ELU-1247 acceptance tests. The scenarios live in OwnerTestSupport so a plain
// executable can run them where XCTest is not installed.
final class SignUpStartTests: XCTestCase {
    func testEveryStartHintScenario() async throws {
        for (name, scenario) in SignUpStartChecks.all {
            do { try await scenario() } catch { XCTFail(name + ": \(error)") }
        }
    }
}
