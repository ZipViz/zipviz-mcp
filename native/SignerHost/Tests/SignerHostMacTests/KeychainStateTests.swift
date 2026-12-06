import Foundation
import Security
import XCTest
@testable import SignerHostMac
@testable import SignerHostMacTestSupport

final class KeychainStateTests: XCTestCase {
    let ledgerID = "00000000-0000-4000-8000-000000000001"
    func storage(_ items: FakeSecItems, _ reader: FakeRuntimeReader = FakeRuntimeReader()) -> MacKeychainStorage {
        MacKeychainStorage(runtime: MacRuntimeGuard(reader: reader,installation: FakeInstallationChecker()), items: items, makeContext: { FakeAuthenticationContext() })
    }
    func testReadGetsRevisionAndPublicStateTogetherWithoutAuthenticationUI() throws {
        let items = FakeSecItems()
        let bytes = Data("public-state".utf8)
        items.readStatus = errSecSuccess
        items.readValue = [kSecAttrGeneric as String: try MacKeychainStorage.revisionToken(ledgerID: ledgerID, revision: 7),
                           kSecValueData as String: bytes]
        let value = try storage(items).load()
        XCTAssertEqual(value?.ledgerID, ledgerID)
        XCTAssertEqual(value?.revision, 7)
        XCTAssertEqual(value?.data, bytes)
        let query = try XCTUnwrap(items.reads.first)
        XCTAssertEqual(query[kSecUseDataProtectionKeychain as String] as? Bool, true)
        XCTAssertEqual(query[kSecAttrAccessGroup as String] as? String, syntheticTeam + ".ai.zipviz.signer")
        XCTAssertEqual(query[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertEqual(query[kSecReturnAttributes as String] as? Bool, true)
        XCTAssertEqual(query[kSecReturnData as String] as? Bool, true)
        XCTAssertTrue(items.adds.isEmpty && items.updates.isEmpty)
        XCTAssertTrue((query[kSecUseAuthenticationContext as String] as? NonInteractiveContextChecking)?.interactionNotAllowed == true)
    }
    func testCASMatchesTheFullIncarnationRevisionAndUpdatesDataAtomically() throws {
        let items = FakeSecItems()
        let next = KeychainStateRecord(ledgerID: ledgerID, revision: 8, data: Data("next".utf8))
        XCTAssertTrue(try storage(items).compareAndSwap(expectedRevision: 7, next: next))
        let update = try XCTUnwrap(items.updates.first)
        XCTAssertEqual(update.query[kSecAttrGeneric as String] as? Data, try MacKeychainStorage.revisionToken(ledgerID: ledgerID, revision: 7))
        XCTAssertNil(update.query[kSecReturnData as String])
        XCTAssertNil(update.query[kSecReturnAttributes as String])
        XCTAssertNil(update.query[kSecMatchLimit as String])
        XCTAssertEqual(Set(update.attributes.keys), Set([kSecAttrGeneric as String,kSecValueData as String]))
        XCTAssertEqual(update.attributes[kSecAttrGeneric as String] as? Data, try MacKeychainStorage.revisionToken(ledgerID: ledgerID, revision: 8))
        XCTAssertEqual(update.attributes[kSecValueData as String] as? Data, next.data)
        XCTAssertTrue(items.adds.isEmpty)
    }
    func testConflictNeverCreatesOrOverwritesAndRevisionsCannotResetOrOverflow() throws {
        let items = FakeSecItems(); items.updateStatus = errSecItemNotFound
        XCTAssertFalse(try storage(items).compareAndSwap(expectedRevision: 7, next: .init(ledgerID: ledgerID, revision: 8, data: Data())))
        XCTAssertTrue(items.adds.isEmpty)
        XCTAssertThrowsError(try storage(items).compareAndSwap(expectedRevision: 7, next: .init(ledgerID: ledgerID, revision: 7, data: Data())))
        XCTAssertThrowsError(try storage(items).compareAndSwap(expectedRevision: .max, next: .init(ledgerID: ledgerID, revision: 1, data: Data())))
        XCTAssertThrowsError(try storage(items).compareAndSwap(expectedRevision: nil, next: .init(ledgerID: ledgerID, revision: 2, data: Data())))
        XCTAssertEqual(items.updates.count, 1)
        let different = try MacKeychainStorage.revisionToken(ledgerID: "00000000-0000-4000-8000-000000000002", revision: 8)
        XCTAssertNotEqual(different, try MacKeychainStorage.revisionToken(ledgerID: ledgerID, revision: 8))
    }
    func testOwnerInitializationCreatesOnlyWhenMissingAndUsesDeviceLocalProtection() throws {
        let items = FakeSecItems()
        XCTAssertTrue(try storage(items).compareAndSwap(expectedRevision: nil, next: .init(ledgerID: ledgerID, revision: 1, data: Data())))
        let add = try XCTUnwrap(items.adds.first)
        XCTAssertEqual(add[kSecAttrAccessible as String] as? String, kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        XCTAssertEqual(add[kSecUseDataProtectionKeychain as String] as? Bool, true)
        items.addStatus = errSecDuplicateItem
        XCTAssertFalse(try storage(items).compareAndSwap(expectedRevision: nil, next: .init(ledgerID: ledgerID, revision: 1, data: Data())))
        XCTAssertTrue(items.updates.isEmpty)
    }
    func testRuntimeRejectionPrecedesEveryKeychainCall() throws {
        let reader = FakeRuntimeReader(); reader.facts.environment["DYLD_INSERT_LIBRARIES"] = "blocked"
        let items = FakeSecItems()
        XCTAssertThrowsError(try storage(items,reader).load())
        XCTAssertThrowsError(try storage(items,reader).compareAndSwap(expectedRevision: nil, next: .init(ledgerID: ledgerID,revision:1,data:Data())))
        XCTAssertTrue(items.reads.isEmpty && items.adds.isEmpty && items.updates.isEmpty)
    }
}
