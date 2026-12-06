import CryptoKit
import Foundation
import SignerHostCore

public protocol OwnerProofSigner: AnyObject {
    func signOwnerProof(credentialRef: String, expectedPublicKey: String, canonical: Data,
                        authorization: any OwnerAuthorizationTicket) throws -> Data
}
public final class MacProtectedStateStore: ProtectedStateStore {
    private let storage: MacKeychainStorage
    public init(runtimeGuard: MacRuntimeGuard) {
        storage = MacKeychainStorage(runtime: runtimeGuard, items: SystemSecItemAccess())
    }
    init(storage: MacKeychainStorage) { self.storage = storage }
    public func load() throws -> ProtectedStateDocument? {
        guard let value = try storage.load() else { return nil }
        do {
            let document = try JSONDecoder().decode(ProtectedStateDocument.self, from: value.data)
            guard document.format == 1, document.ledgerID == value.ledgerID, document.revision == value.revision else {
                throw HostFailure.protocolViolation
            }
            try document.validate()
            return document
        } catch { throw HostFailure.protocolViolation }
    }
    public func compareAndSwap(expectedRevision: UInt64?, newState: ProtectedStateDocument) throws -> Bool {
        try newState.validate()
        let bytes: Data
        do {
            let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
            bytes = try encoder.encode(newState)
        } catch { throw HostFailure.protocolViolation }
        return try storage.compareAndSwap(expectedRevision: expectedRevision,
                                          next: KeychainStateRecord(ledgerID: newState.ledgerID, revision: newState.revision, data: bytes))
    }
}
public final class MacCanonicalHasher: CanonicalHasher {
    public init() {}
    public func sha256(_ canonical: Data) throws -> String {
        SHA256.hash(data: canonical).map { String(format: "%02x", $0) }.joined()
    }
}
public final class MacSeedSigner: SeedSigner, OwnerProofSigner {
    private let vault: MacSeedVault
    public init(runtimeGuard: MacRuntimeGuard) {
        vault = MacSeedVault(runtime: runtimeGuard, items: SystemSecItemAccess(),
                             accessControl: SystemSeedAccessControl(), random: SystemRandomBytes())
    }
    init(vault: MacSeedVault) { self.vault = vault }
    public func sign(credentialRef: String, expectedPublicKey: String, canonical: Data,
                     authorization: any OwnerAuthorizationTicket) throws -> Data {
        try vault.sign(credentialRef: credentialRef, expectedPublicKey: expectedPublicKey, canonical: canonical, authorization: authorization)
    }
    public func signOwnerProof(credentialRef: String, expectedPublicKey: String, canonical: Data,
                               authorization: any OwnerAuthorizationTicket) throws -> Data {
        try vault.sign(credentialRef: credentialRef, expectedPublicKey: expectedPublicKey, canonical: canonical,
                       authorization: authorization, ownerProof: true)
    }
}
public final class MacCredentialProvider: CredentialProvider {
    private let store: any ProtectedStateStore
    private let vault: MacSeedVault
    public init(runtimeGuard: MacRuntimeGuard, stateStore: any ProtectedStateStore) {
        store = stateStore
        vault = MacSeedVault(runtime: runtimeGuard, items: SystemSecItemAccess(),
                             accessControl: SystemSeedAccessControl(), random: SystemRandomBytes())
    }
    init(store: any ProtectedStateStore, vault: MacSeedVault) { self.store = store; self.vault = vault }
    public func publicDescriptors() throws -> [CredentialDescriptor] {
        var result = try store.load()?.credentials ?? []
        // Attributes-only inventory detects orphaned seeds after an interrupted
        // owner operation. It cannot return seed data or trigger authentication.
        for value in try vault.publicInventory() {
            if let previous = result.first(where: { $0.credentialRef == value.credentialRef }) {
                guard previous == value else { throw HostFailure.bindingChanged }
            } else { result.append(value) }
        }
        return result
    }
    public func create(operationID: String, authorization: any OwnerAuthorizationTicket) throws -> CredentialDescriptor {
        try vault.create(operationID: operationID, authorization: authorization)
    }
}
