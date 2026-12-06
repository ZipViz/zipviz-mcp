import Foundation
import SignerHostCore
@testable import SignerHostMac

public enum OwnerLaunchRuntimeFailure: Error { case assertion(String) }

/// Fabricated verified runtime facts only; no actual host or Keychain operation.
public func runOwnerLaunchRuntimeChecks() throws -> Int {
    var checks = 0
    let subject = ["buzz", String(repeating: "a", count: 64), String(repeating: "b", count: 64)]
    var valid: [[String]] = [[], ["--stdio"], ["--owner-status"] + subject]
    for action in ["link", "register", "choose"] { valid.append(["--owner-agent"] + subject + [action]) }
    for args in valid {
        let reader = FakeRuntimeReader(); reader.facts.arguments = args
        let installation = FakeInstallationChecker()
        _ = try MacRuntimeGuard(reader: reader, installation: installation).validate()
        guard installation.locations.count == 1 else { throw OwnerLaunchRuntimeFailure.assertion("valid owner arguments skipped installation checks") }
        checks += 1
    }
    var invalid: [[String]] = [["--help"]]
    invalid.append(["--owner-agent"] + subject + ["link", "--eval"])
    invalid.append(["--owner-status"] + subject + ["extra"])
    invalid.append(["--owner-agent", "buzz", "owner\n", "agent", "link"])
    invalid.append(["--owner-agent"] + subject + ["create"])
    for args in invalid {
        let reader = FakeRuntimeReader(); reader.facts.arguments = args
        let installation = FakeInstallationChecker()
        do {
            _ = try MacRuntimeGuard(reader: reader, installation: installation).validate()
            throw OwnerLaunchRuntimeFailure.assertion("invalid owner runtime arguments accepted")
        } catch let actual as HostFailure {
            guard actual == .unavailable && installation.locations.isEmpty else { throw OwnerLaunchRuntimeFailure.assertion("invalid owner arguments reached installation") }
            checks += 1
        }
    }
    return checks
}
