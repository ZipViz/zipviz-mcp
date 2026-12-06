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
        XCTAssertEqual(InstallationACLStatus.classifyRead(allocated:false,readError:ENOENT,validResult:-1,entryResult:-1,entryError:0),.empty)
        for error in [EACCES, EBADF, EIO, ENOMEM, EOPNOTSUPP, EINVAL, 0] {
            XCTAssertEqual(InstallationACLStatus.classifyRead(allocated:false,readError:error,validResult:-1,entryResult:-1,entryError:0),.invalid)
        }
    }

}
