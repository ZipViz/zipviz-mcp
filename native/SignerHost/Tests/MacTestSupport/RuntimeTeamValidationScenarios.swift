import Foundation
import SignerHostCore
@testable import SignerHostMac

public enum RuntimeTeamValidationFailure: Error { case assertion(String) }

/// Only fabricated verified facts and a fake installation checker are used.
/// No signature inspection, Keychain, authentication, GUI or filesystem call occurs.
public func runRuntimeTeamValidationChecks() throws -> Int {
    var checks=0
    let separators=["\n","\r","\r\n","\u{0085}","\u{2028}","\u{2029}","\u{0000}","\u{000B}","\u{000C}","\t"," "]
    func reader(_ team:String) -> FakeRuntimeReader {
        let result=FakeRuntimeReader();result.facts.teamIdentifier=team
        // Keep all derived claims consistent so only team syntax can reject it.
        result.facts.entitlements=["com.apple.application-identifier":team+".ai.zipviz.signer",
            "com.apple.developer.team-identifier":team,"keychain-access-groups":[team+".ai.zipviz.signer"]]
        return result
    }
    for team in ["ABCDEF1234","ABCDE12345"] {
        let result=try MacRuntimeGuard(reader:reader(team),installation:FakeInstallationChecker()).validate()
        guard result.teamID==team,result.accessGroup==team+".ai.zipviz.signer" else {throw RuntimeTeamValidationFailure.assertion("valid complete team rejected")};checks+=1
    }
    var invalid=["","ABCDEF123","ABCDEF12345","abcdef1234"]
    for separator in separators {
        invalid += ["ABCDEF1234"+separator,separator+"ABCDEF1234","ABCDE"+separator+"F1234"]
    }
    for team in invalid {
        let installation=FakeInstallationChecker()
        do {
            _ = try MacRuntimeGuard(reader:reader(team),installation:installation).validate()
            throw RuntimeTeamValidationFailure.assertion("invalid complete team accepted")
        } catch let failure as HostFailure {
            guard failure == .unavailable,installation.locations.isEmpty else {throw RuntimeTeamValidationFailure.assertion("invalid team reached installation checks")};checks+=1
        }
    }
    return checks
}
