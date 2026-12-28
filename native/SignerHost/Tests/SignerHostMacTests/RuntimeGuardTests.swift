import Foundation
import XCTest
@testable import SignerHostMac
@testable import SignerHostMacTestSupport

final class RuntimeGuardTests: XCTestCase {
    func testVerifiedSelfDerivesTheExactPrivateGroup() throws {
        let reader = FakeRuntimeReader()
        let identity = try MacRuntimeGuard(reader: reader,installation: FakeInstallationChecker()).validate()
        XCTAssertEqual(identity.teamID, syntheticTeam)
        XCTAssertEqual(identity.accessGroup, syntheticTeam + ".ai.zipviz.signer")
        XCTAssertEqual(reader.reads, 1)
    }
    func testUnsignedWrongEntitlementsAndNonConsoleHostsFailClosed() throws {
        var invalid: [RuntimeFacts] = []
        var facts = validRuntimeFacts(); facts.signatureValidated = false; invalid.append(facts)
        facts = validRuntimeFacts(); facts.flags = 0; invalid.append(facts)
        facts = validRuntimeFacts(); facts.flags |= 0x2; invalid.append(facts)
        facts = validRuntimeFacts(); facts.identifier = "other.example"; invalid.append(facts)
        facts = validRuntimeFacts(); facts.entitlements["keychain-access-groups"] = ["*"]; invalid.append(facts)
        facts = validRuntimeFacts(); facts.entitlements["get-task-allow"] = false; invalid.append(facts)
        facts = validRuntimeFacts(); facts.entitlements["com.apple.security.cs.allow-jit"] = false; invalid.append(facts)
        facts = validRuntimeFacts(); facts.entitlements["com.apple.developer.team-identifier"] = "OTHER12345"; invalid.append(facts)
        facts = validRuntimeFacts(); facts.consoleUID = 502; invalid.append(facts)
        facts = validRuntimeFacts(); facts.onConsole = false; invalid.append(facts)
        facts = validRuntimeFacts(); facts.loginComplete = false; invalid.append(facts)
        for value in invalid {
            let reader = FakeRuntimeReader(); reader.facts = value
            XCTAssertThrowsError(try MacRuntimeGuard(reader: reader,installation: FakeInstallationChecker()).validate())
        }
    }
    func testArgumentsAndInjectionEnvironmentAreRejectedWithoutEchoingValues() throws {
        for key in ["DYLD_INSERT_LIBRARIES","LD_PRELOAD","NODE_OPTIONS","PYTHONPATH","ZIPVIZ_SIGNER_BACKEND","SSH_CONNECTION","SWIFT_BACKTRACE","BASH_ENV"] {
            let reader = FakeRuntimeReader(); reader.facts.environment[key] = "sensitive-value"
            do { _ = try MacRuntimeGuard(reader: reader,installation: FakeInstallationChecker()).validate(); XCTFail("injection accepted") }
            catch { XCTAssertFalse(String(describing: error).contains("sensitive-value")) }
        }
        for argument in ["--eval","--inspect","--key-path","--backend"] {
            let reader = FakeRuntimeReader(); reader.facts.arguments = [argument]
            XCTAssertThrowsError(try MacRuntimeGuard(reader: reader,installation: FakeInstallationChecker()).validate())
        }
    }
    func testNetworkDiagnosticAndProxyEnvironmentCannotExposeOwnerProofs() throws {
        for key in ["CFNETWORK_DIAGNOSTICS", "CFNetwork_HTTP_TRACE", "NSURLSessionDebugLogLevel",
                    "NSURLSESSION_DIAGNOSTICS", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                    "http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
            let reader = FakeRuntimeReader(); reader.facts.environment[key] = "sensitive-value"
            do { _ = try MacRuntimeGuard(reader: reader,installation: FakeInstallationChecker()).validate(); XCTFail("network environment accepted") }
            catch { XCTAssertFalse(String(describing: error).contains("sensitive-value")) }
        }
    }

}
