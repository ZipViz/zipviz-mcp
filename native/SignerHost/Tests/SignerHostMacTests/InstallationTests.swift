import Foundation
import XCTest
@testable import SignerHostMacTestSupport

final class InstallationTests: XCTestCase {
    func testProtectedFixedInstallationBeforeKeychainAccess() throws {
        XCTAssertGreaterThan(try runInstallationChecks(),90)
    }
}
