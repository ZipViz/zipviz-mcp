import XCTest
import SignerHostCoreTestSupport
@testable import SignerHostCore

/// ELU-1252: the signer side of the Buzz link, with fake ports only.
final class NostrLinkCoordinatorTests: XCTestCase {
    func testBothHalvesOverTheFixedStatementAndRefusalsBeforeAnySignature() async throws {
        let assertions = try await NostrLinkScenarios.run()
        XCTAssertGreaterThanOrEqual(assertions, 40)
    }
}
