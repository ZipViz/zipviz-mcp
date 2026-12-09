import Foundation
import SignerContracts

// ELU-1252: Buzz Link publishes the co-signed Nostr proof through the signer.
//
// The plugin hands over public data only: which agent, which .viz name, and the
// agent's own signed half (a kind 30388 event Buzz signed with the agent's key).
// The signer then, in order and before any review or Touch ID:
//   1. finds its own protected link for that agent (the name and the key it holds);
//   2. checks the registry still names that key for that name;
//   3. rereads the registry's current statement values and binds them to the
//      exact statement the agent signed (same name, keys, incarnation, revision
//      and generation; inside its own window);
//   4. checks the agent's half (kind, tags, content, author, time, event id).
// Only then does the owner see the exact statement and authenticate. The .viz
// key signs those statement bytes, and both halves go to the registry together.
// The Buzz key never comes here; the .viz key never leaves the vault.

public struct NostrLinkHTTPResponse: Equatable {
    public let status: Int
    public let body: Data
    public init(status: Int, body: Data) { self.status = status; self.body = body }
}

/// The registry's Nostr link routes (zipviz-api docs/nostr-link-flow.md).
public protocol NostrLinkRegistry: AnyObject {
    func challenge(domain: String, nostrPubkey: String, purpose: String) async throws -> NostrLinkHTTPResponse
    func submit(domain: String, nostrPubkey: String, purpose: String, consent: Data) async throws -> NostrLinkHTTPResponse
}

public actor NostrLinkCoordinator {
    private let store: any ProtectedStateStore
    private let owner: any OwnerConsent
    private let identity: any RegistryOwner
    private let registry: any NostrLinkRegistry
    private let signer: any SeedSigner
    private let hasher: any CanonicalHasher
    private let clock: () -> Int64
    private let session: HostSession

    public init(store: any ProtectedStateStore, owner: any OwnerConsent, identity: any RegistryOwner, registry: any NostrLinkRegistry,
                signer: any SeedSigner, hasher: any CanonicalHasher, clock: @escaping () -> Int64, session: HostSession = HostSession()) {
        self.store = store; self.owner = owner; self.identity = identity; self.registry = registry
        self.signer = signer; self.hasher = hasher; self.clock = clock; self.session = session
    }

    /// Returns the one public result line for the plugin.
    public func run(_ request: NostrLinkRequest) async throws -> Data {
        // 1. The signer's own link for this agent. The plugin's name is only checked against it.
        let state = try loadState(store)
        guard let link = state.links.first(where: { $0.subject == request.subject }) else { throw HostFailure.unlinked }
        guard request.domain == link.domain else { throw NostrLinkRefusal.wrongIdentity }
        try ensureUnblocked(state, subject: request.subject)
        let expected = NostrLinkExpectation(purpose: request.purpose, domain: link.domain, ed25519Key: link.publicKey,
                                            nostrPubkey: request.subject.platformAgentRef)
        // 2. The registry still names this key for this name.
        try requireIdentity(try await identity.checkIdentity(domain: link.domain), link: link)
        // 3. The current statement values, bound to what the agent signed.
        let fresh = try await readChallenge(expected)
        let challenge = try request.rawEvent.map { _ in try NostrLinkChecks.bind(fresh: fresh, statement: request.nostrEvent!.content, nowMs: clock()) } ?? fresh
        // 4. The agent's half, including its event id.
        let event = try NostrLinkChecks.event(request.rawEvent, challenge: challenge, nowMs: clock(), sha256: { [hasher] in try hasher.sha256($0) })

        // Review and Touch ID, then the .viz half over the exact statement bytes.
        let canonical = Data(challenge.statement.utf8)
        let expiresAt = min(challenge.expiresAt, try deadline(clock()))
        let review = NativeOwnerReview(operationID: UUID().uuidString, operation: request.purpose == "link" ? .nostrLink : .nostrRevoke,
                                       subject: request.subject, domain: link.domain, publicKey: link.publicKey, credentialRef: link.credentialRef,
                                       bindingRevision: link.revision, canonical: canonical, canonicalDigest: try checkedDigest(hasher, canonical),
                                       expiresAt: expiresAt, sessionID: session.id)
        let ticket = try await owner.reviewAndAuthenticate(review)
        defer { ticket.invalidate() }
        try Task.checkCancellation()
        try ticket.validate(review)
        try requireIdentity(try await identity.checkIdentity(domain: link.domain), link: link)
        let latest = try loadState(store)
        guard latest.ledgerID == state.ledgerID, latest.links.first(where: { $0.subject == request.subject }) == link else { throw HostFailure.bindingChanged }
        try ensureUnblocked(latest, subject: request.subject)
        guard clock() < expiresAt else { throw NostrLinkRefusal.expired }
        try ticket.validate(review)
        let signature = try signer.sign(credentialRef: link.credentialRef, expectedPublicKey: link.publicKey, canonical: canonical, authorization: ticket)
        ticket.invalidate()
        guard signature.count == 64 else { throw HostFailure.unavailable }
        let consent = try NostrLinkChecks.consent(statement: challenge.statement,
                                                  ed25519SignatureHex: signature.map { String(format: "%02x", $0) }.joined(), event: event)

        // Both halves to the registry; it checks them again and stores the exact bytes.
        let response = try await registry.submit(domain: link.domain, nostrPubkey: expected.nostrPubkey, purpose: request.purpose, consent: consent)
        guard response.status == (request.purpose == "link" ? 201 : 200) else { throw HostFailure.unavailable }
        // The registry's exact answer (ELU-724). A revoke answer carries no generation, so the
        // result reports the generation this signer bound and signed.
        let body = try StrictJSON.object(response.body, maxBytes: 4096)
        let status = request.purpose == "link" ? "active" : "revoked"
        guard NostrLinkChecks.submitted(body, purpose: request.purpose, domain: link.domain, nostrPubkey: expected.nostrPubkey,
                                        generation: challenge.generation) else { throw HostFailure.protocolViolation }
        return try NostrLinkChecks.result(purpose: request.purpose, domain: link.domain, nostrPubkey: expected.nostrPubkey,
                                          generation: challenge.generation, status: status)
    }

    private func readChallenge(_ expected: NostrLinkExpectation) async throws -> NostrLinkChallenge {
        let response = try await registry.challenge(domain: expected.domain, nostrPubkey: expected.nostrPubkey, purpose: expected.purpose)
        guard response.status == 200 else { throw HostFailure.unavailable }
        let object: [String: Any]
        do { object = try StrictJSON.object(response.body, maxBytes: NostrLinkContract.maxChallengeBytes) } catch { throw NostrLinkRefusal.shape }
        return try NostrLinkChecks.challenge(object, expected: expected, nowMs: clock())
    }
}
