import XCTest
import SignerHostMacTestSupport
final class TicketClockTests: XCTestCase {
    func testNativeAuthorizationExpiryAndAwaitedCompletion() async throws {
        let checks = try await runTicketClockChecks()
        XCTAssertGreaterThanOrEqual(checks, 6)
    }
}
