import XCTest
import SignerHostCoreTestSupport

final class OwnerStoreStateTests: XCTestCase {
    func testMissingLedgerIsDistinctFromLockedOrCorruptState() async throws {
        XCTAssertGreaterThan(try await OwnerStoreStateScenarios.run(), 10)
    }
}
