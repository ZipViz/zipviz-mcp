import Darwin
import Foundation
@testable import SignerHostMac
import XCTest
@testable import SignerHostMacTestSupport

final class InstallationTests: XCTestCase {
    func testProtectedFixedInstallationBeforeKeychainAccess() throws {
        XCTAssertGreaterThan(try runInstallationChecks(),90)
    }
    func testAbsentExtendedACLPropertyIsNotAReadFailure() {
        XCTAssertEqual(InstallationACLStatus.absent(readError:ENOENT),.empty)
        for error in [EACCES, EBADF, EIO, ENOMEM, EOPNOTSUPP, EINVAL, 0] {
            XCTAssertEqual(InstallationACLStatus.absent(readError:error),.allowOrInvalid)
        }
    }
    func testDenyOnlySharedACLsAndStrictProductACLs() throws {
        XCTAssertGreaterThan(try runACLClassificationChecks(),30)
    }
    func testRealSharedAncestorsReadOnly() throws {
        XCTAssertEqual(try runRealSharedAncestorsReadOnly(),3)
    }
}
