import CryptoKit
import Foundation
import Security
import XCTest
@testable import SignerHostMac
@testable import SignerHostMacTestSupport

final class SeedVaultTests: XCTestCase {
    func ticket(scope: MacAuthorizationScope, operation: String, ref: String?, key: String?, canonical: Data?) -> MacOwnerAuthorizationTicket {
        MacOwnerAuthorizationTicket(operationID: operation, scope: scope, credentialRef: ref, expectedPublicKey: key,
                                    canonicalDigest: canonical.map { SHA256.hash(data: $0).map { String(format:"%02x",$0) }.joined() },
                                    bindingRevision: 1, expiresAtMilliseconds: 2000, sessionID: "native-session", authenticationContext: FakeAuthenticationContext())
    }
    func testScopedStandardProviderSignsOnlyReviewedBytesAndWipesOwnedBuffer() throws {
        let ephemeral = Curve25519.Signing.PrivateKey()
        let publicKey = ephemeral.publicKey.rawRepresentation.map { String(format:"%02x",$0) }.joined()
        let canonical = Data("existing canonical bytes supplied by shared core".utf8)
        let items = FakeSecItems(); items.readStatus = errSecSuccess; items.readValue = ephemeral.rawRepresentation
        var wipes = 0
        let vault = MacSeedVault(runtime: MacRuntimeGuard(reader: FakeRuntimeReader(),installation: FakeInstallationChecker()), items: items, accessControl: FakeAccessControl(),
                                 random: FakeRandomBytes(ephemeral.rawRepresentation), now: { 1000 }, didWipe: { bytes in
            XCTAssertTrue(bytes.allSatisfy { $0 == 0 }); wipes += 1
        })
        let auth = ticket(scope:.sign,operation:"operation",ref:"credential",key:publicKey,canonical:canonical)
        let signature = try vault.sign(credentialRef:"credential",expectedPublicKey:publicKey,canonical:canonical,authorization:auth)
        XCTAssertEqual(signature.count,64)
        XCTAssertTrue(ephemeral.publicKey.isValidSignature(signature,for:canonical))
        XCTAssertFalse(ephemeral.publicKey.isValidSignature(signature,for:canonical + Data([0])))
        XCTAssertEqual(wipes,1)
        XCTAssertThrowsError(try vault.sign(credentialRef:"credential",expectedPublicKey:publicKey,canonical:canonical,authorization:auth))
        XCTAssertEqual(items.reads.count,1)
    }
    func testWrongReviewAndPublicKeyCannotSignAndStillWipeAfterMaterialization() throws {
        let ephemeral = Curve25519.Signing.PrivateKey()
        let items = FakeSecItems(); items.readStatus = errSecSuccess; items.readValue = ephemeral.rawRepresentation
        var wipes = 0
        let vault = MacSeedVault(runtime: MacRuntimeGuard(reader: FakeRuntimeReader(),installation: FakeInstallationChecker()), items: items, accessControl: FakeAccessControl(),
                                 random: FakeRandomBytes(ephemeral.rawRepresentation), now:{1000},didWipe:{ bytes in XCTAssertTrue(bytes.allSatisfy{$0 == 0}); wipes += 1 })
        let bytes = Data("review".utf8), key = String(repeating:"a",count:64)
        let wrongMessage = ticket(scope:.sign,operation:"operation",ref:"credential",key:key,canonical:Data("different".utf8))
        XCTAssertThrowsError(try vault.sign(credentialRef:"credential",expectedPublicKey:key,canonical:bytes,authorization:wrongMessage))
        XCTAssertTrue(items.reads.isEmpty)
        let wrongKey = ticket(scope:.sign,operation:"operation",ref:"credential",key:key,canonical:bytes)
        XCTAssertThrowsError(try vault.sign(credentialRef:"credential",expectedPublicKey:key,canonical:bytes,authorization:wrongKey))
        XCTAssertEqual(wipes,1)
    }
    func testCreationAddsAnOwnerAuthenticatedSeedWithExactACLAndNeverReplaces() throws {
        let ephemeral = Curve25519.Signing.PrivateKey()
        let items = FakeSecItems(), acl = FakeAccessControl()
        var wipes = 0
        let vault = MacSeedVault(runtime:MacRuntimeGuard(reader:FakeRuntimeReader(),installation:FakeInstallationChecker()),items:items,accessControl:acl,
                                 random:FakeRandomBytes(ephemeral.rawRepresentation),now:{1000},didWipe:{ bytes in XCTAssertTrue(bytes.allSatisfy{$0 == 0});wipes += 1 })
        let descriptor = try vault.create(operationID:"credential-operation",authorization:ticket(scope:.createCredential,operation:"credential-operation",ref:nil,key:nil,canonical:nil))
        XCTAssertEqual(descriptor.credentialRef,"credential-operation")
        XCTAssertEqual(descriptor.publicKey.count,64)
        let add = try XCTUnwrap(items.adds.first)
        XCTAssertEqual(add[kSecUseDataProtectionKeychain as String] as? Bool,true)
        XCTAssertEqual(add[kSecAttrAccessGroup as String] as? String,syntheticTeam + ".ai.zipviz.signer")
        XCTAssertEqual(add[kSecAttrSynchronizable as String] as? Bool,false)
        XCTAssertEqual(add[kSecAttrAccessControl as String] as? String,"synthetic-user-presence")
        XCTAssertEqual(acl.requests.first?.0,kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        XCTAssertEqual(acl.requests.first?.1,UInt(SecAccessControlCreateFlags.userPresence.rawValue))
        XCTAssertNil(add[kSecAttrGeneric as String])
        XCTAssertEqual(wipes,1)
        items.addStatus = errSecDuplicateItem
        XCTAssertThrowsError(try vault.create(operationID:"credential-operation",authorization:ticket(scope:.createCredential,operation:"credential-operation",ref:nil,key:nil,canonical:nil)))
        XCTAssertTrue(items.updates.isEmpty)
        XCTAssertEqual(wipes,2)
    }
    func testDeniedReadInvalidationAndCryptoFailureExposeOnlyFixedErrors() throws {
        let ephemeral = Curve25519.Signing.PrivateKey()
        let items = FakeSecItems(); items.readStatus = errSecAuthFailed
        var wipes = 0
        let vault = MacSeedVault(runtime:MacRuntimeGuard(reader:FakeRuntimeReader(),installation:FakeInstallationChecker()),items:items,accessControl:FakeAccessControl(),
                                 random:FakeRandomBytes(ephemeral.rawRepresentation),now:{1000},didWipe:{_ in wipes += 1})
        let canonical = Data("review".utf8), key = ephemeral.publicKey.rawRepresentation.map { String(format:"%02x",$0) }.joined()
        let invalidated = ticket(scope:.sign,operation:"operation",ref:"credential",key:key,canonical:canonical)
        invalidated.invalidate()
        XCTAssertThrowsError(try vault.sign(credentialRef:"credential",expectedPublicKey:key,canonical:canonical,authorization:invalidated))
        XCTAssertTrue(items.reads.isEmpty)
        XCTAssertThrowsError(try vault.sign(credentialRef:"credential",expectedPublicKey:key,canonical:canonical,
                                          authorization:ticket(scope:.sign,operation:"operation",ref:"credential",key:key,canonical:canonical)))
        XCTAssertEqual(wipes,0) // no owned secret buffer exists when Keychain denies
    }
    func testCancellationAfterSecretCopyAndRandomFailureWipeAllOwnedBytes() throws {
        let ephemeral = Curve25519.Signing.PrivateKey()
        let key = ephemeral.publicKey.rawRepresentation.map { String(format:"%02x",$0) }.joined()
        let bytes = Data("review".utf8)
        let items = FakeSecItems(); items.readStatus = errSecSuccess; items.readValue = ephemeral.rawRepresentation
        var cancellationChecks = 0, wipes = 0
        let vault = MacSeedVault(runtime:MacRuntimeGuard(reader:FakeRuntimeReader(),installation:FakeInstallationChecker()),items:items,accessControl:FakeAccessControl(),
                                 random:FakeRandomBytes(ephemeral.rawRepresentation),now:{1000},
                                 cancelled:{ cancellationChecks += 1; return cancellationChecks > 1 },
                                 didWipe:{ memory in XCTAssertTrue(memory.allSatisfy{$0 == 0});wipes += 1 })
        XCTAssertThrowsError(try vault.sign(credentialRef:"credential",expectedPublicKey:key,canonical:bytes,
                                          authorization:ticket(scope:.sign,operation:"operation",ref:"credential",key:key,canonical:bytes)))
        XCTAssertEqual(wipes,1)
        let failing = MacSeedVault(runtime:MacRuntimeGuard(reader:FakeRuntimeReader(),installation:FakeInstallationChecker()),items:items,accessControl:FakeAccessControl(),
                                   random:FailingRandomBytes(),now:{1000},
                                   didWipe:{ memory in XCTAssertTrue(memory.allSatisfy{$0 == 0});wipes += 1 })
        XCTAssertThrowsError(try failing.create(operationID:"create-operation",
                                                authorization:ticket(scope:.createCredential,operation:"create-operation",ref:nil,key:nil,canonical:nil)))
        XCTAssertEqual(wipes,2)
        XCTAssertTrue(items.adds.isEmpty)
    }
    func testPublicInventoryNeverRequestsSecretDataOrAuthentication() throws {
        let items = FakeSecItems()
        items.readStatus = errSecSuccess
        items.readValue = [[kSecAttrAccount as String:"existing-credential",
                            kSecAttrLabel as String:"zipviz-ed25519:" + String(repeating:"a",count:64)]]
        let ephemeral = Curve25519.Signing.PrivateKey()
        let vault = MacSeedVault(runtime:MacRuntimeGuard(reader:FakeRuntimeReader(),installation:FakeInstallationChecker()),items:items,accessControl:FakeAccessControl(),
                                 random:FakeRandomBytes(ephemeral.rawRepresentation),makeContext:{FakeAuthenticationContext()})
        let descriptors = try vault.publicInventory()
        XCTAssertEqual(descriptors.first?.credentialRef,"existing-credential")
        let query = try XCTUnwrap(items.reads.first)
        XCTAssertNil(query[kSecReturnData as String])
        XCTAssertEqual(query[kSecReturnAttributes as String] as? Bool,true)
        XCTAssertTrue((query[kSecUseAuthenticationContext as String] as? FakeAuthenticationContext)?.interactionNotAllowed == true)
        XCTAssertTrue(items.adds.isEmpty && items.updates.isEmpty)
    }

}


private struct FailingRandomBytes: RandomByteFilling {
    func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        buffer[0] = 1
        throw MacAdapterError.cryptoFailure
    }
}
