import Foundation
import SignerHostCore
@testable import SignerHostMac

public enum OwnerLaunchRuntimeFailure: Error { case assertion(String) }

/// Fabricated verified runtime facts only; no actual host or Keychain operation.
public func runOwnerLaunchRuntimeChecks() throws -> Int {
    var checks = 0
    let subject = ["buzz", String(repeating: "a", count: 64), String(repeating: "b", count: 64)]
    for args in [[], ["--stdio"], ["--owner-status"] + subject] +
        ["link", "register", "choose"].map({ ["--owner-agent"] + subject + [$0] }) {
        let reader = FakeRuntimeReader(); reader.facts.arguments = args
        let installation = FakeInstallationChecker()
        _ = try MacRuntimeGuard(reader: reader, installation: installation).validate()
        guard installation.locations.count == 1 else { throw OwnerLaunchRuntimeFailure.assertion("valid owner arguments skipped installation checks") }
        checks += 1
    }
    for args in [["--help"], ["--owner-agent"] + subject + ["link", "--eval"], ["--owner-status"] + subject + ["extra"],
                 ["--owner-agent", "buzz", "owner\n", "agent", "link"], ["--owner-agent"] + subject + ["create"]] {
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
