import Foundation
import SignerHostMac

public enum OwnerLaunchArgumentFailure: Error { case assertion(String) }

/// Parser-only checks: no app startup, GUI, filesystem, Keychain or registry.
public enum OwnerLaunchArgumentScenarios {
    public static func run() throws -> Int {
        var checks = 0
        let subject = ["buzz", String(repeating: "a", count: 64), String(repeating: "b", count: 64)]
        for action in ["link", "register", "choose"] {
            let command = try OwnerCommand.parse(["--owner-agent"] + subject + [action])
            guard command != .manager && command != .stdio && command != .help else {
                throw OwnerLaunchArgumentFailure.assertion("owner route was not preserved")
            }
            checks += 1
        }
        let status = try OwnerCommand.parse(["--owner-status"] + subject)
        guard status != .manager && status != .stdio && status != .help else {
            throw OwnerLaunchArgumentFailure.assertion("public status is a separate owner command")
        }
        checks += 1
        var invalid: [[String]] = []
        invalid.append(["--owner-agent"])
        invalid.append(["--owner-status"])
        invalid.append(["--owner-agent"] + subject)
        invalid.append(["--owner-agent"] + subject + ["link", "extra"])
        invalid.append(["--owner-status"] + subject + ["link"])
        invalid.append(["--owner-agent"] + subject + ["initialize"])
        invalid.append(["--owner-agent"] + subject + ["create"])
        invalid.append(["--owner-agent"] + subject + ["sign-message"])
        invalid.append(["--owner-agent"] + subject + ["link\n"])
        invalid.append(["--owner-agent"] + subject + ["LINK"])
        invalid.append(["--stdio", "--owner-agent"] + subject + ["link"])
        invalid.append(["--owner-status", "--eval", "owner", "agent"])
        invalid.append(["--owner-agent", "", subject[1], subject[2], "link"])
        invalid.append(["--owner-agent", "buzz", "", subject[2], "link"])
        invalid.append(["--owner-status", "buzz", subject[1], ""])
        invalid.append(["--owner-agent", "buzz", String(repeating: "x", count: 513), subject[2], "link"])
        for separator in ["\n", "\r", "\u{0000}", "\t", "\u{202E}"] {
            invalid += [
                ["--owner-agent", "buzz" + separator, subject[1], subject[2], "link"],
                ["--owner-agent", "buzz", subject[1] + separator, subject[2], "link"],
                ["--owner-status", "buzz", subject[1], subject[2] + separator],
            ]
        }
        for args in invalid {
            do {
                _ = try OwnerCommand.parse(args)
                throw OwnerLaunchArgumentFailure.assertion("malformed owner route accepted")
            } catch let failure as OwnerLaunchArgumentFailure { throw failure }
            catch { checks += 1 }
        }
        return checks
    }
}
