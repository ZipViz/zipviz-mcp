import Foundation
import SignerContracts

/// Closed agent plane. Private material never crosses the SeedSigner port.
public actor NativeSignerHost {
    private struct LocalOperation {
        let ledgerID: String
        let canonical: Data
        let review: NativeOwnerReview
        var authorization: (any OwnerAuthorizationTicket)?
    }
    private let store: any ProtectedStateStore
    private let owner: any OwnerConsent
    private let registry: any RegistryOwner
    private let signer: any SeedSigner
    private let hasher: any CanonicalHasher
    private let clock: () -> Int64
    private let session: HostSession
    private var local: [String:LocalOperation] = [:]
    private var closed = false
    public init(store: any ProtectedStateStore, owner: any OwnerConsent, registry: any RegistryOwner, signer: any SeedSigner,
                hasher: any CanonicalHasher, clock: @escaping () -> Int64, session: HostSession = HostSession()) {
        self.store=store;self.owner=owner;self.registry=registry;self.signer=signer;self.hasher=hasher;self.clock=clock;self.session=session
    }
    public func publicLinks() throws -> [PublicAgentLink] { try loadState(store).links.map(PublicAgentLink.init) }
    public func handle(_ data: Data) async -> Data {
        var id = "invalid"
        if let object = try? StrictJSON.object(data,maxBytes:SignerPolicy.maxFrameBytes),
           let candidate = object["id"] as? String, schemaPropertyMatches(candidate,definition:"Prepare",property:"id") { id=candidate }
        do {
            guard !closed else { throw HostFailure.cancelled }
            try Task.checkCancellation()
            let request = try SignerRequest.decode(data)
            let result: [String:Any]
            switch request.op {
            case "prepare-message": result = try await prepare(request)
            case "commit-message": result = try await commit(request)
            case "cancel-message": result = try cancel(request)
            default: throw HostFailure.protocolViolation
            }
            let response = try JSONSerialization.data(withJSONObject:["protocol":1,"id":request.id,"result":result])
            try validateSignerResponse(response); return response
        } catch {
            let code: HostFailure
            if let failure = error as? HostFailure { code=failure }
            else if error is CancellationError { code = .cancelled }
            else if error is SignerContractError { code = .protocolViolation }
            else { code = .unavailable }
            return (try? JSONSerialization.data(withJSONObject:["protocol":1,"id":id,"error":["code":code.rawValue]])) ?? Data()
        }
    }
    private func validateLive(_ request: SignerRequest) throws {
        guard let message=request.message, let timestamp=request.timestamp,
              schemaPropertyMatches(message,definition:"Prepare",property:"message"),
              isLiveSignerTimestamp(timestamp,now:clock()) else { throw HostFailure.protocolViolation }
    }
    private func prepare(_ request: SignerRequest) async throws -> [String:Any] {
        try validateLive(request)
        let state = try loadState(store)
        guard let link = state.links.first(where: {$0.subject == request.subject}) else { throw HostFailure.unlinked }
        guard request.expectedDomain == nil || request.expectedDomain == link.domain else { throw HostFailure.ineligible }
        try ensureUnblocked(state,subject:request.subject)
        var reserved=state
        let expired=reserved.pending.filter {$0.phase != .committing && $0.expiresAt <= clock()}.map(\.id)
        reserved.pending.removeAll { expired.contains($0.id) }
        guard reserved.pending.count < SignerPolicy.maxPending else { throw HostFailure.protocolViolation }
        let pendingID=UUID().uuidString, expiry=try deadline(clock())
        let canonical=try canonicalMessageV1(from:link.domain,message:request.message!,timestamp:request.timestamp!)
        let digest=try checkedDigest(hasher,canonical)
        let operation=ProtectedPending(id:pendingID,sessionID:session.id,subject:request.subject,link:link,timestamp:request.timestamp!,
                                       canonicalDigest:digest,messageBytes:request.message!.utf8.count,expiresAt:expiry,phase:.reviewing)
        reserved.pending.append(operation)
        try saveState(store,previous:state,updated:reserved)
        for id in expired { local.removeValue(forKey:id)?.authorization?.invalidate() }
        let review=NativeOwnerReview(operationID:pendingID,operation:.signMessage,subject:request.subject,domain:link.domain,
                                    publicKey:link.publicKey,credentialRef:link.credentialRef,bindingRevision:link.revision,
                                    message:request.message,canonical:canonical,canonicalDigest:digest,expiresAt:expiry,sessionID:session.id)
        local[pendingID]=LocalOperation(ledgerID:state.ledgerID,canonical:canonical,review:review,authorization:nil)
        var ticket: (any OwnerAuthorizationTicket)?
        do {
            ticket=try await owner.reviewAndAuthenticate(review)
            try Task.checkCancellation()
            guard !closed, local[pendingID] != nil else { throw HostFailure.cancelled }
            try ticket!.validate(review)
            let identity=try await registry.checkIdentity(domain:link.domain)
            try Task.checkCancellation();try ticket!.validate(review)
            guard !closed, local[pendingID] != nil else { throw HostFailure.cancelled }
            try requireIdentity(identity,link:link)
            let latest=try loadState(store)
            guard latest.ledgerID == state.ledgerID, latest.links.first(where:{$0.subject==request.subject}) == link,
                  latest.pending.first(where:{$0.id==pendingID}) == operation else { throw HostFailure.bindingChanged }
            guard clock() < expiry, isLiveSignerTimestamp(request.timestamp!,now:clock()) else { throw HostFailure.timeout }
            try ensureUnblocked(latest,subject:request.subject)
            var ready=latest
            ready.pending[ready.pending.firstIndex(where:{$0.id==pendingID})!].phase = .ready
            try ticket!.validate(review)
            try saveState(store,previous:latest,updated:ready)
            local[pendingID]?.authorization=ticket
            return ["state":"ready","pendingId":pendingID,"subject":subjectJSON(request.subject),"viz_domain":link.domain,
                    "timestamp":request.timestamp!,"expiresAt":expiry,"bindingRevision":link.revision]
        } catch {
            ticket?.invalidate();local.removeValue(forKey:pendingID)
            try? removePending(pendingID,subject:request.subject)
            throw error
        }
    }
    private func currentOperation(_ id: String, subject: AgentSubject, state: ProtectedStateDocument) throws -> ProtectedPending {
        guard let operation=state.pending.first(where:{$0.id==id}) else { throw HostFailure.cancelled }
        guard operation.subject==subject,operation.sessionID==session.id else { throw HostFailure.ineligible }
        return operation
    }
    private func commit(_ request: SignerRequest) async throws -> [String:Any] {
        let id=request.pendingId!, state=try loadState(store)
        let operation=try currentOperation(id,subject:request.subject,state:state)
        guard operation.phase != .committing else { throw HostFailure.unavailable }
        guard operation.phase == .ready, let cached=local[id],let ticket=cached.authorization else { throw HostFailure.cancelled }
        var consumedCapability=false, delivered=false
        defer {
            if !delivered {
                ticket.invalidate();local.removeValue(forKey:id)
                if !consumedCapability { try? removePending(id,subject:request.subject) }
            }
        }
        if clock() >= operation.expiresAt || !isLiveSignerTimestamp(operation.timestamp,now:clock()) {
            ticket.invalidate();local.removeValue(forKey:id);try removePending(id,subject:request.subject);throw HostFailure.timeout
        }
        guard cached.ledgerID==state.ledgerID, try checkedDigest(hasher,cached.canonical)==operation.canonicalDigest else { throw HostFailure.bindingChanged }
        try ensureUnblocked(state,subject:request.subject);try ticket.validate(cached.review)
        let identity=try await registry.checkIdentity(domain:operation.link.domain)
        try Task.checkCancellation();try ticket.validate(cached.review)
        guard !closed else { throw HostFailure.cancelled }
        try requireIdentity(identity,link:operation.link)
        let latest=try loadState(store)
        guard latest.ledgerID==state.ledgerID, try currentOperation(id,subject:request.subject,state:latest)==operation,
              latest.links.first(where:{$0.subject==request.subject})==operation.link else { throw HostFailure.bindingChanged }
        guard clock()<operation.expiresAt,isLiveSignerTimestamp(operation.timestamp,now:clock()) else { throw HostFailure.timeout }
        try ensureUnblocked(latest,subject:request.subject)
        var consumed=latest
        consumed.pending[consumed.pending.firstIndex(where:{$0.id==id})!].phase = .committing
        try ticket.validate(cached.review)
        try saveState(store,previous:latest,updated:consumed) // one process wins before any seed retrieval
        consumedCapability=true
        local.removeValue(forKey:id)
        defer { ticket.invalidate() }
        do {
            try ticket.validate(cached.review)
            let signature=try signer.sign(credentialRef:operation.link.credentialRef,expectedPublicKey:operation.link.publicKey,
                                          canonical:cached.canonical,authorization:ticket)
            guard signature.count==64 else { throw HostFailure.unavailable }
            try ticket.validate(cached.review);try Task.checkCancellation()
            let completing=try loadState(store)
            guard completing.ledgerID==state.ledgerID,
                  completing.pending.first(where:{$0.id==id})?.phase == .committing,
                  completing.links.first(where:{$0.subject==request.subject})==operation.link else { throw HostFailure.unavailable }
            var completed=completing;completed.pending.removeAll {$0.id==id}
            appendRecovery(&completed,id:id,subject:request.subject,operation:.signMessage,status:"completed",now:clock())
            try saveState(store,previous:completing,updated:completed)
            delivered=true
            return ["viz_domain":operation.link.domain,"signature":signature.base64EncodedString(),"timestamp":operation.timestamp,"signing_version":1]
        } catch {
            // The durable committing record remains an unknown outcome. Never sign it again.
            throw HostFailure.unavailable
        }
    }
    private func cancel(_ request: SignerRequest) throws -> [String:Any] {
        try removePending(request.pendingId!,subject:request.subject)
        local.removeValue(forKey:request.pendingId!)?.authorization?.invalidate()
        return ["state":"cancelled"]
    }
    private func removePending(_ id: String, subject: AgentSubject) throws {
        let state=try loadState(store)
        guard let operation=state.pending.first(where:{$0.id==id}) else { return }
        guard operation.subject==subject,operation.sessionID==session.id else { throw HostFailure.ineligible }
        guard operation.phase != .committing else { throw HostFailure.unavailable }
        var updated=state;updated.pending.removeAll {$0.id==id}
        try saveState(store,previous:state,updated:updated)
    }
    public func closeSession() throws {
        closed=true
        for operation in local.values { operation.authorization?.invalidate() };local.removeAll()
        let state=try loadState(store)
        var updated=state;updated.pending.removeAll {$0.sessionID==session.id && $0.phase != .committing}
        if updated != state { try saveState(store,previous:state,updated:updated) }
    }
}
private func subjectJSON(_ subject: AgentSubject) -> [String:String] {
    ["platformId":subject.platformId,"platformOwnerRef":subject.platformOwnerRef,"platformAgentRef":subject.platformAgentRef]
}
