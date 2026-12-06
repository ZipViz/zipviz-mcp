import XCTest
import SignerHostCoreTestSupport

final class ExactValidationTests: XCTestCase {
    func testCompleteCredentialPublicKeyDigestAndCustodyTeamValues() throws {
        XCTAssertGreaterThan(try runValidationChecks(),100)
    }
}
