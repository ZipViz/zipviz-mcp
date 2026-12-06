import XCTest
import SignerHostOwnerTestSupport

final class OwnerSetupTests: XCTestCase {
    func testClosedOwnerLaunchAndPublicStatusArguments() throws {
        XCTAssertGreaterThan(try OwnerLaunchArgumentScenarios.run(), 30)
    }
}
