import XCTest
import SignerHostCoreTestSupport

final class OwnerStoreStateTests: XCTestCase {
    func testMissingLedgerIsDistinctFromLockedOrCorruptState() async throws {
        let assertions = try await OwnerStoreStateScenarios.run()
        XCTAssertGreaterThan(assertions, 10)
    }
}
