import CoreGraphics
import Darwin
import Foundation
import Security
import SystemConfiguration
import SignerHostCore
import SignerContracts

struct RuntimeFacts {
    var executableURL: URL
    var signatureValidated: Bool
    var identifier: String
    var teamIdentifier: String
    var flags: UInt32
    var entitlements: [String: Any]
    var arguments: [String]
    var environment: [String: String]
    var processUID: UInt32
    var consoleUID: UInt32?
    var onConsole: Bool
    var loginComplete: Bool
}
protocol RuntimeReading { func read() throws -> RuntimeFacts }
public struct MacRuntimeIdentity {
    public let teamID: String
    public let accessGroup: String
    fileprivate init(teamID: String) {
        self.teamID = teamID
        self.accessGroup = teamID + ".ai.zipviz.signer"
    }
}
protocol MacRuntimeChecking { func validate() throws -> MacRuntimeIdentity }

/// A verified self-signature is required before trusting entitlement metadata.
/// Unsigned development executables cannot enable a real Keychain backend.
public final class MacRuntimeGuard: MacRuntimeChecking {
    private let reader: any RuntimeReading
    private let installation: any MacInstallationChecking
    public init() { reader = SystemRuntimeReader(); installation = MacInstallationVerifier() }
    init(reader: any RuntimeReading, installation: any MacInstallationChecking) {
        self.reader = reader; self.installation = installation
    }
    public static func validateCurrentProcess() throws -> MacRuntimeIdentity { try MacRuntimeGuard().validate() }
    public func validate() throws -> MacRuntimeIdentity {
        let facts = try reader.read()
        let team = facts.teamIdentifier
        let keys: Set<String> = ["com.apple.application-identifier", "com.apple.developer.team-identifier", "keychain-access-groups"]
        guard facts.signatureValidated, facts.identifier == "ai.zipviz.signer",
              matchesEntireSignerPattern(team, pattern: "^[A-Z0-9]{10}$"),
              facts.flags & 0x10000 != 0, facts.flags & 0x2 == 0,
              Set(facts.entitlements.keys) == keys,
              facts.entitlements["com.apple.application-identifier"] as? String == team + ".ai.zipviz.signer",
              facts.entitlements["com.apple.developer.team-identifier"] as? String == team,
              facts.entitlements["keychain-access-groups"] as? [String] == [team + ".ai.zipviz.signer"],
              (try? OwnerCommand.parse(facts.arguments)).map({ $0 != .help }) == true,
              facts.processUID != 0, facts.consoleUID == facts.processUID,
              facts.onConsole, facts.loginComplete else { throw HostFailure.unavailable }
        let deniedPrefixes = ["DYLD_", "LD_", "NODE_", "PYTHON", "RUBY", "PERL", "SWIFT_", "ZIPVIZ_", "CFNETWORK_", "NSURLSESSION"]
        let deniedNames: Set<String> = ["BASH_ENV", "ENV", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]
        guard !facts.environment.keys.contains(where: { key in
            deniedNames.contains(key.uppercased()) || deniedPrefixes.contains(where: { key.uppercased().hasPrefix($0) })
        }) else { throw HostFailure.unavailable }
        try installation.validate(executableURL: facts.executableURL)
        return MacRuntimeIdentity(teamID: team)
    }
}

private struct SystemRuntimeReader: RuntimeReading {
    func read() throws -> RuntimeFacts {
        var code: SecCode?
        guard SecCodeCopySelf(SecCSFlags(), &code) == errSecSuccess, let code else { throw HostFailure.unavailable }
        var requirement: SecRequirement?
        // Pinned to the release Team ID, the same requirement the install check uses.
        let source = #"anchor apple generic and identifier "ai.zipviz.signer" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "WGUXMG2GU6""#
        guard SecRequirementCreateWithString(source as CFString, SecCSFlags(), &requirement) == errSecSuccess,
              let requirement,
              SecCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess else {
            throw HostFailure.unavailable
        }
        // Apple requires successful validity checking BEFORE this information is trusted.
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, SecCSFlags(), &staticCode) == errSecSuccess, let staticCode,
              SecStaticCodeCheckValidity(staticCode, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess else {
            throw HostFailure.unavailable
        }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let info = information as? [String: Any],
              let executableURL = info[kSecCodeInfoMainExecutable as String] as? URL,
              let identifier = info[kSecCodeInfoIdentifier as String] as? String,
              let team = info[kSecCodeInfoTeamIdentifier as String] as? String,
              let flags = info[kSecCodeInfoFlags as String] as? NSNumber,
              let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any] else {
            throw HostFailure.unavailable
        }
        var consoleUID: uid_t = 0, consoleGID: gid_t = 0
        let consoleName = SCDynamicStoreCopyConsoleUser(nil, &consoleUID, &consoleGID) as String?
        let session = CGSessionCopyCurrentDictionary() as? [String: Any]
        let live = consoleName != nil && consoleName != "loginwindow" && consoleName != "_mbsetupuser"
        return RuntimeFacts(executableURL: executableURL, signatureValidated: true, identifier: identifier, teamIdentifier: team,
                            flags: flags.uint32Value, entitlements: entitlements,
                            arguments: Array(CommandLine.arguments.dropFirst()),
                            environment: ProcessInfo.processInfo.environment,
                            processUID: geteuid(), consoleUID: live ? consoleUID : nil,
                            onConsole: session?[kCGSessionOnConsoleKey as String] as? Bool == true,
                            loginComplete: session?[kCGSessionLoginDoneKey as String] as? Bool == true)
    }
}
