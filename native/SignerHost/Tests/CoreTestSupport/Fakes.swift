import Foundation
import CryptoKit
import SignerContracts
import SignerHostCore

final class FakeStore: ProtectedStateStore {
    private let lock = NSLock()
    var document: ProtectedStateDocument?
    var conflictNext = false
    var failNext = false
    var updates = 0
    init(_ document: ProtectedStateDocument? = nil) { self.document = document }
    func load() throws -> ProtectedStateDocument? { lock.lock(); defer { lock.unlock() }; return document }
    func compareAndSwap(expectedRevision: UInt64?, newState: ProtectedStateDocument) throws -> Bool {
        lock.lock(); defer { lock.unlock() }
        if failNext { failNext = false; throw NSError(domain: "do-not-leak-private-output", code: 1) }
        if conflictNext { conflictNext = false; return false }
        guard document?.revision == expectedRevision,
              document == nil || document!.ledgerID == newState.ledgerID else { return false }
        document = newState; updates += 1; return true
    }
}
final class FakeTicket: OwnerAuthorizationTicket {
    let review: NativeOwnerReview
    private(set) var invalidated = false
    private let now: (() -> Int64)?
    init(_ review: NativeOwnerReview, now: (() -> Int64)? = nil) { self.review = review; self.now = now }
    func validate(_ review: NativeOwnerReview) throws {
        guard !invalidated, self.review == review else { throw HostFailure.cancelled }
        if let now, now() >= review.expiresAt { throw HostFailure.ownerDenied }
    }
    func invalidate() { invalidated = true }
}
final class FakeOwner: OwnerConsent {
    var reviews: [NativeOwnerReview] = []
    var tickets: [FakeTicket] = []
    var now: (() -> Int64)?
    var deny = false
    var hook: (() async throws -> Void)?
    func reviewAndAuthenticate(_ review: NativeOwnerReview) async throws -> any OwnerAuthorizationTicket {
        reviews.append(review)
        try await hook?()
        if deny { throw HostFailure.ownerDenied }
        let ticket=FakeTicket(review,now:now);tickets.append(ticket);return ticket
    }
}
final class FakeHasher: CanonicalHasher {
    func sha256(_ canonical: Data) throws -> String { SHA256.hash(data: canonical).map { String(format: "%02x", $0) }.joined() }
}
final class FakeSigner: SeedSigner {
    var calls: [(String, String, Data)] = []
    var fail = false
    func sign(credentialRef: String, expectedPublicKey: String, canonical: Data, authorization: any OwnerAuthorizationTicket) throws -> Data {
        guard let ticket = authorization as? FakeTicket, ticket.review.credentialRef == credentialRef,
              ticket.review.publicKey == expectedPublicKey, ticket.review.canonical == canonical else { throw HostFailure.ownerDenied }
        calls.append((credentialRef, expectedPublicKey, canonical))
        if fail { throw NSError(domain: "private-provider-detail", code: 1) }
        return Data(repeating: 0, count: 64)
    }
}
final class FakeRegistry: RegistryOwner, NativeOwnerRegistry {
    var identities: [String: RegistryIdentity] = [:]
    var hook: (() async throws -> Void)?
    var completions = 0
    var recoveries = 0
    var registrationIdentity: RegistryIdentity?
    var registrationProofHook: (((any OwnerAuthorizationTicket)) async throws -> Void)?
    var registrationPollHook: (() async throws -> Void)?
    func checkIdentity(domain: String) async throws -> RegistryIdentity {
        try await hook?()
        guard let identity = identities[domain] else { throw HostFailure.unavailable }
        return identity
    }
    final class Preparation: OwnerRegistryPreparation {
        let review: NativeOwnerReview
        init(_ review: NativeOwnerReview) { self.review = review }
    }
    func prepareMutation(_ request: OwnerMutationRequest, operationID: String, sessionID: String, expiresAt: Int64) async throws -> any OwnerRegistryPreparation {
        if request.operation == .register, let descriptor=request.registrationCredential {
            let canonical=Data("native-enrollment-proof".utf8)
            return Preparation(NativeOwnerReview(operationID:operationID,operation:.register,subject:request.subject,
                domain:nil,publicKey:descriptor.publicKey,credentialRef:descriptor.credentialRef,
                bindingRevision:request.bindingRevision ?? request.expectedRevision ?? 0,canonical:canonical,
                canonicalDigest:try FakeHasher().sha256(canonical),expiresAt:expiresAt,sessionID:sessionID))
        }
        guard let link = request.proposed else { throw HostFailure.protocolViolation }
        return Preparation(NativeOwnerReview(operationID: operationID, operation: request.operation, subject: request.subject,
            domain: link.domain, publicKey: link.publicKey, credentialRef: link.credentialRef,
            bindingRevision: request.bindingRevision ?? request.expectedRevision ?? 0, previousDomain: request.previous?.domain, previousPublicKey: request.previous?.publicKey, expiresAt: expiresAt, sessionID: sessionID))
    }
    func completeMutation(_ preparation: any OwnerRegistryPreparation, authorization: any OwnerAuthorizationTicket) async throws -> RegistryIdentity {
        completions += 1
        if preparation.review.operation == .register, let identity=registrationIdentity {
            try await registrationProofHook?(authorization)
            authorization.invalidate()
            try await registrationPollHook?()
            return identity
        }
        guard authorization is FakeTicket, let domain = preparation.review.domain else { throw HostFailure.ownerDenied }
        return try await checkIdentity(domain: domain)
    }
    func recoverMutation(_ operation: ProtectedOwnerOperation) async throws -> RegistryIdentity {
        recoveries += 1
        if operation.operation == .register, let identity=registrationIdentity { return identity }
        guard let domain = operation.proposed?.domain else { throw HostFailure.unavailable }
        return try await checkIdentity(domain: domain)
    }
}
final class FakeCredentials: CredentialProvider {
    var descriptors: [CredentialDescriptor] = []
    var creations = 0
    var failCreation = false
    var inventoryFailure = false
    var inventoryReads = 0
    var inventoryHook: (() throws -> Void)?
    func publicDescriptors() throws -> [CredentialDescriptor] {
        inventoryReads += 1;try inventoryHook?()
        if inventoryFailure { throw HostFailure.locked }
        return descriptors
    }
    func create(operationID: String, authorization: any OwnerAuthorizationTicket) throws -> CredentialDescriptor {
        guard authorization is FakeTicket else { throw HostFailure.ownerDenied }
        creations += 1
        if failCreation { throw HostFailure.unavailable }
        let descriptor = CredentialDescriptor(credentialRef: operationID, publicKey: String(repeating: "c", count: 64))
        descriptors.append(descriptor); return descriptor
    }
}
final class FakeClock { var now: Int64 = 1796454000000 }
