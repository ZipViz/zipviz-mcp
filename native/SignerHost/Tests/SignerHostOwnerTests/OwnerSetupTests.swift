import XCTest
import SignerHostOwnerTestSupport

final class OwnerSetupTests: XCTestCase {
    func testFirstRunGuidanceNeverEncouragesResetOfRetainedCredentials() throws { XCTAssertGreaterThan(try OwnerStorePresentationScenarios.run(), 7) }
    func testReadOnlyPublicStatusIsSubjectScoped() throws { XCTAssertGreaterThan(try OwnerSetupScenarios.status(), 20) }
    func testCredentialChoiceIsExplicitAndStableAcrossRefresh() throws { XCTAssertGreaterThan(try OwnerSetupScenarios.selection(), 8) }
    func testAgentLaunchFreezesTheSelectedSubjectWithoutAuthorizingIt() throws { XCTAssertGreaterThan(try OwnerSetupScenarios.routing(), 7) }
    func testClosedOwnerLaunchAndPublicStatusArguments() throws {
        XCTAssertGreaterThan(try OwnerLaunchArgumentScenarios.run(), 30)
    }
}
