import XCTest
import SignerHostCore
@testable import SignerHostMac

/// ELU-1252: the .viz half of a Buzz link signs reviewed bytes with the linked
/// key, like a message; it never gets state-mutation or owner-proof authority.
final class NostrLinkTicketTests: XCTestCase {
    func testNostrLinkAndRevokeUseTheSigningScopeOnly() {
        XCTAssertEqual(MacOwnerAuthorizationTicket.scope(for: .nostrLink), .sign)
        XCTAssertEqual(MacOwnerAuthorizationTicket.scope(for: .nostrRevoke), .sign)
        XCTAssertEqual(MacOwnerAuthorizationTicket.scope(for: .signMessage), .sign)
        XCTAssertEqual(MacOwnerAuthorizationTicket.scope(for: .createCredential), .createCredential)
        for operation in [OwnerOperation.link, .register, .rebind, .unlink, .revoke, .initialize, .recover] {
            XCTAssertEqual(MacOwnerAuthorizationTicket.scope(for: operation), .stateMutation)
        }
    }
}
