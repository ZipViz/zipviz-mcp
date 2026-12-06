import Foundation
import SignerContracts

let maximumBindingRevision = 9_007_199_254_740_991
func safeReference(_ value: String) -> Bool { value.range(of: "^[A-Za-z0-9._-]{1,128}$", options: .regularExpression) != nil }
func validPublicKey(_ value: String) -> Bool { value.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil }
func validDigest(_ value: String) -> Bool { validPublicKey(value) }
func validDomain(_ value: String) -> Bool { schemaPropertyMatches(value, definition: "Prepare", property: "expectedDomain") }
func validateCredential(_ value: CredentialDescriptor) throws {
    guard safeReference(value.credentialRef), validPublicKey(value.publicKey) else { throw HostFailure.protocolViolation }
}
public extension ProtectedStateDocument {
    func validate() throws {
        guard format == 1, UUID(uuidString: ledgerID) != nil, revision > 0,
              links.count <= 256, bindingRevisions.count <= 512, credentials.count <= 256,
              pending.count <= SignerPolicy.maxPending, ownerOperations.count <= 8, recoveries.count <= 64,
              Set(links.map(\.subject)).count == links.count,
              Set(bindingRevisions.map(\.subject)).count == bindingRevisions.count,
              Set(credentials.map(\.credentialRef)).count == credentials.count,
              Set(pending.map(\.id)).count == pending.count, Set(ownerOperations.map(\.id)).count == ownerOperations.count else { throw HostFailure.unavailable }
        for credential in credentials { try validateCredential(credential) }
        for binding in bindingRevisions {
            guard isValidAgentSubject(binding.subject), binding.revision > 0, binding.revision <= maximumBindingRevision else { throw HostFailure.unavailable }
        }
        for link in links {
            guard isValidAgentLink(link), link.revision > 0, link.revision <= maximumBindingRevision,
                  safeReference(link.credentialRef), bindingRevisions.first(where: {$0.subject == link.subject})?.revision == link.revision,
                  credentials.contains(CredentialDescriptor(credentialRef: link.credentialRef,publicKey: link.publicKey)) else { throw HostFailure.unavailable }
        }
        for operation in pending {
            guard safeReference(operation.id), UUID(uuidString: operation.sessionID) != nil, isValidAgentSubject(operation.subject),
                  operation.link.subject == operation.subject, isValidAgentLink(operation.link), operation.link.revision > 0,
                  canonicalTimestampMilliseconds(operation.timestamp) != nil, validDigest(operation.canonicalDigest),
                  operation.messageBytes >= 0, operation.messageBytes <= SignerPolicy.maxMessageBytes else { throw HostFailure.unavailable }
        }
        for operation in ownerOperations {
            guard safeReference(operation.id), UUID(uuidString: operation.sessionID) != nil, isValidAgentSubject(operation.subject),
                  operation.previousBindingRevision >= 0, operation.previousBindingRevision <= maximumBindingRevision,
                  [.link,.register,.rebind,.createCredential].contains(operation.operation) else { throw HostFailure.unavailable }
            if let proposed = operation.proposed { guard isValidAgentLink(proposed), proposed.subject == operation.subject else { throw HostFailure.unavailable } }
            if operation.operation == .register {
                guard operation.proposed==nil,operation.registrationDetails != nil,let credential=operation.registrationCredential,
                      operation.credentialRef==credential.credentialRef else { throw HostFailure.unavailable }
                try validateCredential(credential)
                if let recorded=credentials.first(where:{$0.credentialRef==credential.credentialRef}) {
                    guard recorded==credential else { throw HostFailure.unavailable }
                }
                if let assigned=operation.assignedDomain { guard validDomain(assigned) else { throw HostFailure.unavailable } }
            }
        }
    }
}
func loadState(_ store: any ProtectedStateStore) throws -> ProtectedStateDocument {
    guard let state = try store.load() else { throw HostFailure.unavailable }; try state.validate(); return state
}
func saveState(_ store: any ProtectedStateStore, previous: ProtectedStateDocument, updated: ProtectedStateDocument) throws {
    guard previous.ledgerID == updated.ledgerID else { throw HostFailure.bindingChanged }
    let (next, overflow) = previous.revision.addingReportingOverflow(1)
    guard !overflow else { throw HostFailure.unavailable }
    var replacement = updated; replacement.revision = next; try replacement.validate()
    guard try store.compareAndSwap(expectedRevision: previous.revision,newState: replacement) else { throw HostFailure.bindingChanged }
}
func deadline(_ now: Int64) throws -> Int64 {
    let (value, overflow) = now.addingReportingOverflow(SignerPolicy.pendingLifetimeMs)
    guard !overflow else { throw HostFailure.timeout }; return value
}
func checkedDigest(_ hasher: any CanonicalHasher, _ data: Data) throws -> String {
    let digest = try hasher.sha256(data); guard validDigest(digest) else { throw HostFailure.unavailable }; return digest
}
func requireIdentity(_ identity: RegistryIdentity, link: AgentLink) throws {
    guard identity.domain == link.domain, identity.publicKey == link.publicKey, validDomain(identity.domain), validPublicKey(identity.publicKey) else { throw HostFailure.bindingChanged }
}
func ensureUnblocked(_ state: ProtectedStateDocument, subject: AgentSubject, excludingOwnerID: String? = nil) throws {
    guard !state.pending.contains(where: {$0.subject == subject && $0.phase == .committing}),
          !state.ownerOperations.contains(where: {$0.subject == subject && $0.id != excludingOwnerID}) else { throw HostFailure.bindingChanged }
}
func appendRecovery(_ state: inout ProtectedStateDocument,id: String,subject: AgentSubject,operation: OwnerOperation,status: String,now: Int64) {
    state.recoveries.append(OperationRecovery(id:id,subject:subject,operation:operation,status:status,at:now))
    if state.recoveries.count > 64 { state.recoveries.removeFirst(state.recoveries.count-64) }
}
