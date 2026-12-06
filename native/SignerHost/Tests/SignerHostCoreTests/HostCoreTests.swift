import XCTest
import SignerHostCoreTestSupport
@testable import SignerHostCore
final class HostCoreTests: XCTestCase {
    func testProductionCoreWithFakeBoundaryPorts() async throws {
        let assertions = try await CoreScenarios.run()
        XCTAssertGreaterThanOrEqual(assertions,40)
    }
}
