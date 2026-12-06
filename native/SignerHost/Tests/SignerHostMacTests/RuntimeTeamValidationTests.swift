import XCTest
import SignerHostMacTestSupport

final class RuntimeTeamValidationTests: XCTestCase {
    func testRuntimeTeamClaimsMustBeCompleteValues() throws {
        XCTAssertGreaterThan(try runRuntimeTeamValidationChecks(),25)
    }
}
