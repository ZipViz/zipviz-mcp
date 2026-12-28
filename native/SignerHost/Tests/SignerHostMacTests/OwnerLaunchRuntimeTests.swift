import XCTest
import SignerHostMacTestSupport

final class OwnerLaunchRuntimeTests: XCTestCase {
    func testOwnerRoutesUseTheClosedRuntimeParser() throws {
        XCTAssertGreaterThan(try runOwnerLaunchRuntimeChecks(), 10)
    }
}
