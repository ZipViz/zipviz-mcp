import Foundation
import Security
@testable import SignerHostMac

let syntheticTeam = "ABCDE12345"
func validRuntimeFacts() -> RuntimeFacts {
    RuntimeFacts(executableURL: URL(fileURLWithPath:MacInstallationPolicy.executablePath),signatureValidated: true, identifier: "ai.zipviz.signer", teamIdentifier: syntheticTeam,
                 flags: 0x10000, entitlements: [
                    "com.apple.application-identifier": syntheticTeam + ".ai.zipviz.signer",
                    "com.apple.developer.team-identifier": syntheticTeam,
                    "keychain-access-groups": [syntheticTeam + ".ai.zipviz.signer"],
                 ], arguments: [], environment: [:], processUID: 501, consoleUID: 501,
                 onConsole: true, loginComplete: true)
}
final class FakeRuntimeReader: RuntimeReading {
    var facts = validRuntimeFacts()
    var reads = 0
    func read() throws -> RuntimeFacts { reads += 1; return facts }
}
final class FakeSecItems: SecItemAccess {
    var readStatus: OSStatus = errSecItemNotFound
    var readValue: Any?
    var addStatus: OSStatus = errSecSuccess
    var updateStatus: OSStatus = errSecSuccess
    var reads: [[String: Any]] = []
    var adds: [[String: Any]] = []
    var updates: [(query: [String: Any], attributes: [String: Any])] = []
    func copyMatching(_ query: [String: Any]) -> (OSStatus, Any?) {
        reads.append(query); return (readStatus, readValue)
    }
    func add(_ attributes: [String: Any]) -> OSStatus { adds.append(attributes); return addStatus }
    func addSeed(_ attributes: [String: Any], seed: UnsafeRawBufferPointer) -> OSStatus {
        adds.append(attributes); return seed.count == 32 ? addStatus : errSecParam
    }
    func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus {
        updates.append((query, attributes)); return updateStatus
    }
}
final class FakeAccessControl: SeedAccessControlMaking {
    var requests: [(String, UInt)] = []
    func make(accessibility: CFString, flags: SecAccessControlCreateFlags) throws -> Any {
        requests.append((accessibility as String, UInt(flags.rawValue)))
        return "synthetic-user-presence"
    }
}
final class FakeRandomBytes: RandomByteFilling {
    let value: Data
    init(_ value: Data) { self.value = value }
    func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard buffer.count == value.count else { throw MacAdapterError.cryptoFailure }
        value.copyBytes(to: buffer.bindMemory(to: UInt8.self))
    }
}

final class FakeAuthenticationContext: NSObject, MacAuthenticationContext {
    var interactionNotAllowed = false
    var invalidations = 0
    var secItemValue: AnyObject { self }
    func invalidate() { invalidations += 1 }
}
