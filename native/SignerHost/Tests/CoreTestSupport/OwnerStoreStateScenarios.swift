import Foundation
import SignerContracts
import SignerHostCore

public enum OwnerStoreStateFailure: Error { case assertion(String) }

private final class OwnerStoreStateFixture: ProtectedStateStore {
    var document: ProtectedStateDocument?
    var failure: HostFailure?
    var reads = 0
    var writes = 0
    func load() throws -> ProtectedStateDocument? {
        reads += 1
        if let failure { throw failure }
        return document
    }
    func compareAndSwap(expectedRevision: UInt64?, newState: ProtectedStateDocument) throws -> Bool {
        writes += 1
        throw OwnerStoreStateFailure.assertion("read-only store availability performed a write")
    }
}

/// Exercises the production coordinator with fake ports, without authentication,
/// signing, registry requests, Keychain or automatic first-run mutations.
public enum OwnerStoreStateScenarios {
    public static func run() async throws -> Int {
        var checks = 0
        func expect(_ condition: Bool, _ message: String) throws {
            guard condition else { throw OwnerStoreStateFailure.assertion(message) }; checks += 1
        }
        let store = OwnerStoreStateFixture()
        let owner = FakeOwner(), registry = FakeRegistry(), credentials = FakeCredentials()
        let coordinator = NativeOwnerCoordinator(store: store, owner: owner, registry: registry, ownerRegistry: registry,
            credentials: credentials, hasher: FakeHasher(), clock: { 1000 })
        let initial = try await coordinator.publicStoreInitialized()
        try expect(!initial, "genuinely absent ledger was not identified")
        try expect(store.document == nil && store.writes == 0, "opening setup initialized an empty ledger")
        try expect(owner.reviews.isEmpty && credentials.creations == 0 && credentials.inventoryReads == 0, "public store state touched owner or credential ports")
        store.document = ProtectedStateDocument(revision: 1)
        let initialized = try await coordinator.publicStoreInitialized()
        try expect(initialized, "valid initialized store was not recognized")
        store.document!.format = 999
        do {
            _ = try await coordinator.publicStoreInitialized()
            throw OwnerStoreStateFailure.assertion("corrupt ledger was treated as absent")
        } catch let actual as HostFailure { try expect(actual == .unavailable, "corrupt state did not fail closed") }
        for failure in [HostFailure.locked, .unavailable] {
            store.failure = failure
            do {
                _ = try await coordinator.publicStoreInitialized()
                throw OwnerStoreStateFailure.assertion("unreadable ledger was treated as absent")
            } catch let actual as HostFailure { try expect(actual == failure, "protected-store read error was swallowed") }
        }
        store.failure = nil; store.document = nil
        credentials.descriptors = [CredentialDescriptor(credentialRef: "retained-held-credential", publicKey: String(repeating: "a", count: 64))]
        let retained = try await coordinator.publicStoreInitialized()
        try expect(!retained, "ledger absence was inferred from credential inventory")
        do {
            try await coordinator.initialize()
            throw OwnerStoreStateFailure.assertion("retained credentials allowed fresh-store reset")
        } catch let actual as HostFailure { try expect(actual == .unavailable, "existing credential initialization guard changed") }
        try expect(owner.reviews.isEmpty && credentials.creations == 0, "display or refused reset authenticated or created a credential")
        try expect(store.writes == 0 && store.document == nil, "setup or refused reset changed protected state")
        try expect(registry.completions == 0 && registry.recoveries == 0, "public store state contacted registry mutation ports")
        return checks
    }
}
