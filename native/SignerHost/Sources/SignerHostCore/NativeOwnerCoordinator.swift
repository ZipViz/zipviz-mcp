import Foundation
import SignerContracts

/// Native owner plane only. No method here is reachable through agent JSON.
public actor NativeOwnerCoordinator {
    private let store: any ProtectedStateStore
    private let owner: any OwnerConsent
    private let registry: any RegistryOwner
    private let ownerRegistry: any NativeOwnerRegistry
    private let credentials: any CredentialProvider
    private let hasher: any CanonicalHasher
    private let clock: () -> Int64
    private let session: HostSession
    public init(store: any ProtectedStateStore, owner: any OwnerConsent, registry: any RegistryOwner,
                ownerRegistry: any NativeOwnerRegistry, credentials: any CredentialProvider, hasher: any CanonicalHasher,
                clock: @escaping () -> Int64, session: HostSession = HostSession()) {
        self.store=store;self.owner=owner;self.registry=registry;self.ownerRegistry=ownerRegistry
        self.credentials=credentials;self.hasher=hasher;self.clock=clock;self.session=session
    }
    /// Read-only first-run distinction. Only actual absence is uninitialized;
    /// locked, unreadable or corrupt protected state never becomes a reset hint.
    public func publicStoreInitialized() throws -> Bool {
        let document = try store.load(); try document?.validate(); return document != nil
    }
    public func publicLinks() throws -> [PublicAgentLink] { try loadState(store).links.map(PublicAgentLink.init) }
    public func pendingOwnerOperations() throws -> [ProtectedOwnerOperation] { try loadState(store).ownerOperations }
    public func pendingMessageRecoveries() throws -> [PublicMessageRecovery] {
        try loadState(store).pending.filter {$0.phase == .committing}.map(PublicMessageRecovery.init)
    }
    public func bindingRevision(subject: AgentSubject) throws -> Int { try loadState(store).bindingRevisions.first(where:{$0.subject==subject})?.revision ?? 0 }
    public func initialize() async throws {
        guard try store.load()==nil, try credentials.publicDescriptors().isEmpty else { throw HostFailure.unavailable }
        let review=NativeOwnerReview(operationID:newID(),operation:.initialize,subject:nil,domain:nil,publicKey:nil,
                                    credentialRef:nil,bindingRevision:0,expiresAt:try deadline(clock()),sessionID:session.id)
        let ticket=try await owner.reviewAndAuthenticate(review);defer {ticket.invalidate()}
        try Task.checkCancellation();try ticket.validate(review)
        guard clock()<review.expiresAt, try store.load()==nil, try credentials.publicDescriptors().isEmpty else { throw HostFailure.unavailable }
        let state=ProtectedStateDocument(revision:1);try state.validate()
        try ticket.validate(review)
        guard try store.compareAndSwap(expectedRevision:nil,newState:state) else { throw HostFailure.bindingChanged }
    }
    public func mutate(_ request: OwnerMutationRequest) async throws -> PublicAgentLink? {
        guard isValidAgentSubject(request.subject), [.link,.register,.rebind,.unlink,.revoke].contains(request.operation) else { throw HostFailure.protocolViolation }
        let initial=try loadState(store), previous=initial.links.first(where:{$0.subject==request.subject})
        guard previous?.revision==request.expectedRevision else { throw HostFailure.bindingChanged }
        try ensureUnblocked(initial,subject:request.subject)
        if request.operation == .register { return try await register(request,initial:initial) }
        if request.operation == .unlink || request.operation == .revoke {
            guard let previous=previous else { throw HostFailure.unlinked }
            let review=reviewFor(operation:request.operation,id:newID(),subject:request.subject,link:previous,previous:previous)
            let ticket=try await owner.reviewAndAuthenticate(review);defer {ticket.invalidate()}
            try Task.checkCancellation();try ticket.validate(review)
            let latest=try unchanged(initial,subject:request.subject,previous:previous);try ensureUnblocked(latest,subject:request.subject)
            guard clock()<review.expiresAt else { throw HostFailure.timeout }
            var updated=latest;updated.links.removeAll {$0.subject==request.subject};updated.pending.removeAll {$0.subject==request.subject}
            _ = try advanceBinding(&updated,subject:request.subject)
            appendRecovery(&updated,id:review.operationID,subject:request.subject,operation:request.operation,status:"completed",now:clock())
            try ticket.validate(review);try saveState(store,previous:latest,updated:updated);return nil
        }
        guard let proposed=request.proposed, proposed.subject==request.subject, isValidAgentLink(proposed),
              safeReference(proposed.credentialRef) else { throw HostFailure.protocolViolation }
        let selectedCredential=CredentialDescriptor(credentialRef:proposed.credentialRef,publicKey:proposed.publicKey)
        try requireTrustedCredential(selectedCredential,state:initial)
        if request.operation == .rebind { guard previous != nil else { throw HostFailure.unlinked } }
        else { guard previous==nil else { throw HostFailure.bindingChanged } }
        let enriched=OwnerMutationRequest(operation:request.operation,subject:request.subject,proposed:proposed,
                                         expectedRevision:request.expectedRevision,registrationDetails:request.registrationDetails,previous:previous,bindingRevision:retainedRevision(initial,request.subject))
        let operationID=newID(), expiry=try deadline(clock())
        let prepared=try await ownerRegistry.prepareMutation(enriched,operationID:operationID,sessionID:session.id,expiresAt:expiry)
        let review=prepared.review
        guard review.operationID==operationID,review.operation==request.operation,review.subject==request.subject,
              review.domain==proposed.domain,review.publicKey==proposed.publicKey,review.credentialRef==proposed.credentialRef,
              review.bindingRevision==retainedRevision(initial,request.subject),review.previousDomain==previous?.domain,
              review.previousPublicKey==previous?.publicKey,review.sessionID==session.id,review.expiresAt<=expiry,clock()<review.expiresAt else { throw HostFailure.protocolViolation }
        if let canonical=review.canonical { guard review.canonicalDigest == (try checkedDigest(hasher,canonical)) else { throw HostFailure.protocolViolation } }
        let ticket=try await owner.reviewAndAuthenticate(review);defer {ticket.invalidate()}
        try Task.checkCancellation();try ticket.validate(review)
        let current=try unchanged(initial,subject:request.subject,previous:previous);try ensureUnblocked(current,subject:request.subject)
        guard current.ownerOperations.count<8,clock()<review.expiresAt else { throw HostFailure.timeout }
        let intent=ProtectedOwnerOperation(id:operationID,sessionID:session.id,operation:request.operation,subject:request.subject,
                                          proposed:proposed,previous:previous,expiresAt:review.expiresAt,credentialRef:proposed.credentialRef,
                                          registrationDetails:request.registrationDetails,requestedDomain:proposed.domain,previousBindingRevision:retainedRevision(initial,request.subject))
        var reserved=current;reserved.ownerOperations.append(intent);reserved.pending.removeAll {$0.subject==request.subject}
        try ticket.validate(review);try saveState(store,previous:current,updated:reserved)
        // An exception after this point leaves the durable intent. Never resubmit a proof automatically.
        try ticket.validate(review)
        let identity=try await ownerRegistry.completeMutation(prepared,authorization:ticket)
        try ticket.validate(review);try Task.checkCancellation();try requireIdentity(identity,link:proposed)
        let live=try await registry.checkIdentity(domain:proposed.domain);try requireIdentity(live,link:proposed)
        try ticket.validate(review)
        let latest=try unchanged(initial,subject:request.subject,previous:previous)
        guard latest.ownerOperations.contains(intent),clock()<review.expiresAt else { throw HostFailure.bindingChanged }
        try ensureUnblocked(latest,subject:request.subject,excludingOwnerID:operationID)
        var completed=latest
        // A late private Keychain item is adopted only after fresh consent,
        // native ownership proof and the live registry/key checks above.
        try requireTrustedCredential(selectedCredential,state:latest)
        if !completed.credentials.contains(selectedCredential) { completed.credentials.append(selectedCredential) }
        let linked=try setLink(&completed,proposed:proposed);completed.ownerOperations.removeAll {$0.id==operationID}
        appendRecovery(&completed,id:operationID,subject:request.subject,operation:request.operation,status:"completed",now:clock())
        try ticket.validate(review);try saveState(store,previous:latest,updated:completed);return PublicAgentLink(linked)
    }
    public func createCredential(subject: AgentSubject,domain: String? = nil) async throws -> CredentialDescriptor {
        guard isValidAgentSubject(subject),domain == nil || validDomain(domain!) else { throw HostFailure.protocolViolation }
        let initial=try loadState(store);try ensureUnblocked(initial,subject:subject)
        let id=newID(),expiry=try deadline(clock())
        let review=NativeOwnerReview(operationID:id,operation:.createCredential,subject:subject,domain:domain,publicKey:nil,
                                    credentialRef:id,bindingRevision:retainedRevision(initial,subject),
                                    expiresAt:expiry,sessionID:session.id)
        let ticket=try await owner.reviewAndAuthenticate(review);defer {ticket.invalidate()}
        try ticket.validate(review);try Task.checkCancellation()
        let latest=try unchanged(initial,subject:subject,previous:initial.links.first(where:{$0.subject==subject}));try ensureUnblocked(latest,subject:subject)
        guard latest.ownerOperations.count<8,latest.credentials.count<256,clock()<expiry else { throw HostFailure.timeout }
        let intent=ProtectedOwnerOperation(id:id,sessionID:session.id,operation:.createCredential,subject:subject,proposed:nil,
                                          previous:latest.links.first(where:{$0.subject==subject}),expiresAt:expiry,credentialRef:id,requestedDomain:domain,previousBindingRevision:retainedRevision(initial,subject))
        var reserved=latest;reserved.ownerOperations.append(intent)
        try ticket.validate(review);try saveState(store,previous:latest,updated:reserved)
        try ticket.validate(review)
        let descriptor=try credentials.create(operationID:id,authorization:ticket)
        try validateCredential(descriptor);guard descriptor.credentialRef==id else { throw HostFailure.unavailable }
        try ticket.validate(review)
        let current=try loadState(store)
        guard current.ledgerID==initial.ledgerID,current.ownerOperations.contains(intent),!current.credentials.contains(where:{$0.credentialRef==id}) else { throw HostFailure.bindingChanged }
        var completed=current;completed.credentials.append(descriptor);completed.ownerOperations.removeAll {$0.id==id}
        appendRecovery(&completed,id:id,subject:subject,operation:.createCredential,status:"completed",now:clock())
        try ticket.validate(review);try saveState(store,previous:current,updated:completed);return descriptor
    }
    public func recoverInterrupted(operationID: String,subject: AgentSubject) async throws {
        let initial=try loadState(store)
        if let pending=initial.pending.first(where:{$0.id==operationID && $0.subject==subject}) {
            guard retainedRevision(initial,subject)==pending.link.revision else { throw HostFailure.bindingChanged }
            let review=NativeOwnerReview(operationID:operationID,operation:.recover,subject:subject,domain:pending.link.domain,
                                        publicKey:pending.link.publicKey,credentialRef:pending.link.credentialRef,bindingRevision:pending.link.revision,
                                        canonicalDigest:pending.canonicalDigest,expiresAt:try deadline(clock()),sessionID:session.id)
            let ticket=try await owner.reviewAndAuthenticate(review);defer {ticket.invalidate()}
            try ticket.validate(review)
            let latest=try loadState(store)
            guard latest.ledgerID==initial.ledgerID,retainedRevision(latest,subject)==retainedRevision(initial,subject),latest.pending.contains(pending),clock()<review.expiresAt else { throw HostFailure.bindingChanged }
            var recovered=latest;recovered.pending.removeAll {$0.id==operationID}
            appendRecovery(&recovered,id:operationID,subject:subject,operation:.recover,status:"unknown-signature-abandoned",now:clock())
            try ticket.validate(review);try saveState(store,previous:latest,updated:recovered);return
        }
        guard let intent=initial.ownerOperations.first(where:{$0.id==operationID && $0.subject==subject}) else { throw HostFailure.cancelled }
        guard retainedRevision(initial,subject)==intent.previousBindingRevision else { throw HostFailure.bindingChanged }
        if intent.operation == .register {
            // Status reconciliation is read-only. It cannot re-sign or resubmit enrollment.
            let actual=try await ownerRegistry.recoverMutation(intent)
            try await retainRegistrationIdentity(operationID:operationID,subject:subject,identity:actual)
            _ = try await bindRegistration(operationID:operationID,subject:subject,identity:actual)
            return
        }
        let descriptor: CredentialDescriptor?
        if intent.operation == .createCredential { descriptor=try credentials.publicDescriptors().first(where:{$0.credentialRef==intent.credentialRef}) }
        else { descriptor=nil }
        let reviewedLink=intent.proposed ?? intent.previous
        let review=NativeOwnerReview(operationID:operationID,operation:.recover,subject:subject,domain:intent.requestedDomain ?? reviewedLink?.domain,
                                    publicKey:descriptor?.publicKey ?? reviewedLink?.publicKey,credentialRef:intent.credentialRef,
                                    bindingRevision:retainedRevision(initial,subject),expiresAt:try deadline(clock()),sessionID:session.id)
        let ticket=try await owner.reviewAndAuthenticate(review);defer {ticket.invalidate()};try ticket.validate(review)
        if intent.operation == .createCredential {
            guard let descriptor=descriptor else { throw HostFailure.unavailable };try validateCredential(descriptor)
        } else {
            guard let link=intent.proposed else { throw HostFailure.unavailable }
            let identity=try await ownerRegistry.recoverMutation(intent);try requireIdentity(identity,link:link)
            let live=try await registry.checkIdentity(domain:link.domain);try requireIdentity(live,link:link)
        }
        try ticket.validate(review)
        let latest=try loadState(store)
        guard latest.ledgerID==initial.ledgerID,retainedRevision(latest,subject)==retainedRevision(initial,subject),latest.ownerOperations.contains(intent),latest.links.first(where:{$0.subject==subject})==intent.previous,
              clock()<review.expiresAt else { throw HostFailure.bindingChanged }
        try ensureUnblocked(latest,subject:subject,excludingOwnerID:operationID)
        var completed=latest
        if let descriptor=descriptor {
            guard !completed.credentials.contains(where:{$0.credentialRef==descriptor.credentialRef}) else { throw HostFailure.bindingChanged };completed.credentials.append(descriptor)
        } else { _ = try setLink(&completed,proposed:intent.proposed!) }
        completed.ownerOperations.removeAll {$0.id==operationID}
        appendRecovery(&completed,id:operationID,subject:subject,operation:.recover,status:"reconciled",now:clock())
        try ticket.validate(review);try saveState(store,previous:latest,updated:completed)
    }
    public func abandonOwnerOperation(operationID: String,subject: AgentSubject) async throws {
        let initial=try loadState(store)
        guard let intent=initial.ownerOperations.first(where:{$0.id==operationID && $0.subject==subject}) else { throw HostFailure.cancelled }
        let creation=intent.operation == .createCredential
        if creation { try requireCreationAbsent(intent) }
        let link=intent.proposed ?? intent.previous
        let review=NativeOwnerReview(operationID:operationID,operation:.recover,subject:subject,domain:intent.requestedDomain ?? link?.domain,
                                    publicKey:link?.publicKey,credentialRef:intent.credentialRef,bindingRevision:retainedRevision(initial,subject),
                                    message:creation ? "No matching private credential is currently visible. Confirm clearing only this creation intent after another inventory check. A late key remains available for fresh owner-approved recovery; no key or binding will be removed or replaced." : "Abandon only the local recovery intent. The external operation may have completed; no proof, registration, key or binding will be retried or removed.",
                                    expiresAt:try deadline(clock()),sessionID:session.id)
        let ticket=try await owner.reviewAndAuthenticate(review);defer {ticket.invalidate()};try ticket.validate(review)
        try Task.checkCancellation()
        if creation { try requireCreationAbsent(intent) }
        let latest=try loadState(store)
        guard latest.ledgerID==initial.ledgerID,retainedRevision(latest,subject)==retainedRevision(initial,subject),latest.ownerOperations.contains(intent),clock()<review.expiresAt else { throw HostFailure.bindingChanged }
        var updated=latest;updated.ownerOperations.removeAll {$0.id==operationID}
        appendRecovery(&updated,id:operationID,subject:subject,operation:.recover,status:creation ? "no-key-observed" : "explicitly-abandoned",now:clock())
        try ticket.validate(review);try saveState(store,previous:latest,updated:updated)
    }
    private func requireCreationAbsent(_ intent: ProtectedOwnerOperation) throws {
        guard intent.credentialRef==intent.id,safeReference(intent.id) else { throw HostFailure.unavailable }
        // Read failures are failures, never proof of absence. No seed data is read.
        guard !(try credentials.publicDescriptors()).contains(where:{$0.credentialRef==intent.id}) else { throw HostFailure.unavailable }
    }
    private func requireTrustedCredential(_ selected: CredentialDescriptor,state: ProtectedStateDocument) throws {
        try validateCredential(selected)
        if let recorded=state.credentials.first(where:{$0.credentialRef==selected.credentialRef}) {
            guard recorded==selected else { throw HostFailure.bindingChanged };return
        }
        guard state.credentials.count<256 else { throw HostFailure.unavailable }
        // Only the protected native provider can attest an unrecorded local item.
        // A proposed descriptor or public settings/cache is not inventory authority.
        guard try credentials.publicDescriptors().contains(selected) else { throw HostFailure.protocolViolation }
    }
    private func register(_ request: OwnerMutationRequest,initial: ProtectedStateDocument) async throws -> PublicAgentLink {
        guard request.proposed == nil,initial.links.first(where:{$0.subject==request.subject}) == nil,
              let credential=request.registrationCredential,
              let details=request.registrationDetails,!details.name.isEmpty,details.name.utf8.count<=253,
              !details.ownerEmail.isEmpty,details.ownerEmail.utf8.count<=512,!details.runtime.isEmpty,details.runtime.utf8.count<=128 else { throw HostFailure.protocolViolation }
        try requireTrustedCredential(credential,state:initial)
        let id=newID(),expiry=try deadline(clock()),counter=retainedRevision(initial,request.subject)
        let enriched=OwnerMutationRequest(operation:.register,subject:request.subject,proposed:nil,expectedRevision:nil,
                                         registrationDetails:details,bindingRevision:counter,registrationCredential:credential)
        let prepared=try await ownerRegistry.prepareMutation(enriched,operationID:id,sessionID:session.id,expiresAt:expiry)
        let review=prepared.review
        guard review.operationID==id,review.operation == .register,review.subject==request.subject,review.domain==nil,
              review.publicKey==credential.publicKey,review.credentialRef==credential.credentialRef,
              review.bindingRevision==counter,review.previousDomain==nil,review.previousPublicKey==nil,
              review.sessionID==session.id,review.expiresAt<=expiry,clock()<review.expiresAt,
              let canonical=review.canonical,review.canonicalDigest == (try checkedDigest(hasher,canonical)) else { throw HostFailure.protocolViolation }
        let ticket=try await owner.reviewAndAuthenticate(review);defer {ticket.invalidate()}
        try Task.checkCancellation();try ticket.validate(review)
        let current=try unchanged(initial,subject:request.subject,previous:nil);try ensureUnblocked(current,subject:request.subject)
        guard current.ownerOperations.count<8,clock()<review.expiresAt else { throw HostFailure.timeout }
        let intent=ProtectedOwnerOperation(id:id,sessionID:session.id,operation:.register,subject:request.subject,proposed:nil,
                                          previous:nil,expiresAt:review.expiresAt,credentialRef:credential.credentialRef,
                                          registrationDetails:details,previousBindingRevision:counter,registrationCredential:credential)
        var reserved=current;reserved.ownerOperations.append(intent);reserved.pending.removeAll {$0.subject==request.subject}
        try ticket.validate(review);try saveState(store,previous:current,updated:reserved)
        try ticket.validate(review)
        let actual=try await ownerRegistry.completeMutation(prepared,authorization:ticket)
        // Proof authorization ended at submission. Browser approval and live
        // reads do not extend it or make it authority for the actual binding.
        ticket.invalidate()
        try Task.checkCancellation()
        try await retainRegistrationIdentity(operationID:id,subject:request.subject,identity:actual)
        try Task.checkCancellation()
        return try await bindRegistration(operationID:id,subject:request.subject,identity:actual)
    }
    private func registrationIntent(_ state: ProtectedStateDocument,operationID: String,subject: AgentSubject) throws -> ProtectedOwnerOperation {
        guard let intent=state.ownerOperations.first(where:{$0.id==operationID && $0.subject==subject}),intent.operation == .register,
              intent.proposed==nil,let credential=intent.registrationCredential,
              intent.registrationDetails != nil else { throw HostFailure.unavailable }
        try requireTrustedCredential(credential,state:state)
        guard retainedRevision(state,subject)==intent.previousBindingRevision,state.links.first(where:{$0.subject==subject})==nil else { throw HostFailure.bindingChanged }
        try ensureUnblocked(state,subject:subject,excludingOwnerID:operationID);return intent
    }
    private func retainRegistrationIdentity(operationID: String,subject: AgentSubject,identity: RegistryIdentity) async throws {
        let initial=try loadState(store),intent=try registrationIntent(initial,operationID:operationID,subject:subject)
        let credential=intent.registrationCredential!
        guard validDomain(identity.domain),identity.publicKey==credential.publicKey else { throw HostFailure.bindingChanged }
        let actualLink=AgentLink(subject:subject,domain:identity.domain,publicKey:credential.publicKey,credentialRef:credential.credentialRef,revision:1)
        let live=try await registry.checkIdentity(domain:identity.domain);try requireIdentity(live,link:actualLink)
        try Task.checkCancellation()
        let latest=try loadState(store),current=try registrationIntent(latest,operationID:operationID,subject:subject)
        guard latest.ledgerID==initial.ledgerID,current==intent else { throw HostFailure.bindingChanged }
        if current.assignedDomain != identity.domain {
            var updated=latest;updated.ownerOperations[updated.ownerOperations.firstIndex(where:{$0.id==operationID})!].assignedDomain=identity.domain
            try saveState(store,previous:latest,updated:updated)
        }
    }
    private func bindRegistration(operationID: String,subject: AgentSubject,identity: RegistryIdentity) async throws -> PublicAgentLink {
        let initial=try loadState(store),intent=try registrationIntent(initial,operationID:operationID,subject:subject)
        let credential=intent.registrationCredential!
        guard intent.assignedDomain==identity.domain,identity.publicKey==credential.publicKey else { throw HostFailure.bindingChanged }
        let review=NativeOwnerReview(operationID:operationID,operation:.link,subject:subject,domain:identity.domain,
                                    publicKey:credential.publicKey,credentialRef:credential.credentialRef,bindingRevision:intent.previousBindingRevision,
                                    message:"Confirm the registry-assigned identity for this existing agent. Enrollment has already been submitted; no agent or key will be replaced.",
                                    expiresAt:try deadline(clock()),sessionID:session.id)
        let ticket=try await owner.reviewAndAuthenticate(review);defer {ticket.invalidate()}
        try Task.checkCancellation();try ticket.validate(review)
        let candidate=AgentLink(subject:subject,domain:identity.domain,publicKey:credential.publicKey,credentialRef:credential.credentialRef,revision:1)
        let live=try await registry.checkIdentity(domain:identity.domain);try requireIdentity(live,link:candidate)
        try ticket.validate(review)
        let latest=try loadState(store),current=try registrationIntent(latest,operationID:operationID,subject:subject)
        guard latest.ledgerID==initial.ledgerID,current==intent,clock()<review.expiresAt else { throw HostFailure.bindingChanged }
        var completed=latest
        // An unrecorded private credential becomes authoritative only with the
        // enrollment proof, live key checks and this fresh actual-domain consent.
        try requireTrustedCredential(credential,state:latest)
        if !completed.credentials.contains(credential) { completed.credentials.append(credential) }
        let link=try setLink(&completed,proposed:candidate);completed.ownerOperations.removeAll {$0.id==operationID}
        appendRecovery(&completed,id:operationID,subject:subject,operation:.register,status:"completed",now:clock())
        try ticket.validate(review);try saveState(store,previous:latest,updated:completed);return PublicAgentLink(link)
    }
    private func unchanged(_ initial: ProtectedStateDocument,subject: AgentSubject,previous: AgentLink?) throws -> ProtectedStateDocument {
        let current=try loadState(store)
        guard current.ledgerID==initial.ledgerID,retainedRevision(current,subject)==retainedRevision(initial,subject),current.links.first(where:{$0.subject==subject})==previous else { throw HostFailure.bindingChanged };return current
    }
    private func newID() -> String { UUID().uuidString.lowercased() }
    private func reviewFor(operation: OwnerOperation,id: String,subject: AgentSubject,link: AgentLink,previous: AgentLink?) -> NativeOwnerReview {
        NativeOwnerReview(operationID:id,operation:operation,subject:subject,domain:link.domain,publicKey:link.publicKey,
                          credentialRef:link.credentialRef,bindingRevision:previous?.revision ?? 0,previousDomain:previous?.domain,
                          previousPublicKey:previous?.publicKey,expiresAt:(try? deadline(clock())) ?? clock(),sessionID:session.id)
    }
}
private func advanceBinding(_ state: inout ProtectedStateDocument,subject: AgentSubject) throws -> Int {
    let current=state.bindingRevisions.first(where:{$0.subject==subject})?.revision ?? 0
    guard current<maximumBindingRevision else { throw HostFailure.unavailable }
    let revision=current+1
    if let index=state.bindingRevisions.firstIndex(where:{$0.subject==subject}) { state.bindingRevisions[index].revision=revision }
    else { state.bindingRevisions.append(BindingRevision(subject:subject,revision:revision)) }
    return revision
}
private func setLink(_ state: inout ProtectedStateDocument,proposed: AgentLink) throws -> AgentLink {
    let revision=try advanceBinding(&state,subject:proposed.subject)
    let link=AgentLink(subject:proposed.subject,domain:proposed.domain,publicKey:proposed.publicKey,credentialRef:proposed.credentialRef,revision:revision)
    state.links.removeAll {$0.subject==proposed.subject};state.links.append(link);state.pending.removeAll {$0.subject==proposed.subject}
    return link
}

private func retainedRevision(_ state: ProtectedStateDocument,_ subject: AgentSubject) -> Int {
    state.bindingRevisions.first(where:{$0.subject==subject})?.revision ?? 0
}
