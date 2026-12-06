import Foundation
import SignerContracts

public enum PendingPhase: String, Codable { case reviewing, ready, committing }
public struct BindingRevision: Codable, Equatable {
    public let subject: AgentSubject
    public var revision: Int
    public init(subject: AgentSubject, revision: Int) { self.subject=subject; self.revision=revision }
}
public struct ProtectedPending: Codable, Equatable {
    public let id: String
    public let sessionID: String
    public let subject: AgentSubject
    public let link: AgentLink
    public let timestamp: String
    public let canonicalDigest: String
    public let messageBytes: Int
    public let expiresAt: Int64
    public var phase: PendingPhase
    public init(id: String, sessionID: String, subject: AgentSubject, link: AgentLink, timestamp: String, canonicalDigest: String,
                messageBytes: Int, expiresAt: Int64, phase: PendingPhase) {
        self.id=id; self.sessionID=sessionID; self.subject=subject; self.link=link; self.timestamp=timestamp
        self.canonicalDigest=canonicalDigest; self.messageBytes=messageBytes; self.expiresAt=expiresAt; self.phase=phase
    }
}
public struct ProtectedOwnerOperation: Codable, Equatable {
    public let id: String
    public let sessionID: String
    public let operation: OwnerOperation
    public let subject: AgentSubject
    public let proposed: AgentLink?
    public let previous: AgentLink?
    public let expiresAt: Int64
    public let credentialRef: String?
    public let registrationDetails: OwnerRegistrationDetails?
    public let requestedDomain: String?
    public let previousBindingRevision: Int
    public let registrationCredential: CredentialDescriptor?
    public var assignedDomain: String?
    public init(id: String, sessionID: String, operation: OwnerOperation, subject: AgentSubject, proposed: AgentLink?, previous: AgentLink?,
                expiresAt: Int64, credentialRef: String?, registrationDetails: OwnerRegistrationDetails? = nil, requestedDomain: String? = nil, previousBindingRevision: Int = 0, registrationCredential: CredentialDescriptor? = nil, assignedDomain: String? = nil) {
        self.id=id; self.sessionID=sessionID; self.operation=operation; self.subject=subject; self.proposed=proposed
        self.previous=previous; self.expiresAt=expiresAt; self.credentialRef=credentialRef; self.registrationDetails=registrationDetails; self.requestedDomain=requestedDomain; self.previousBindingRevision=previousBindingRevision; self.registrationCredential=registrationCredential; self.assignedDomain=assignedDomain
    }
}
public struct OperationRecovery: Codable, Equatable {
    public let id: String
    public let subject: AgentSubject
    public let operation: OwnerOperation
    public let status: String
    public let at: Int64
    public init(id: String, subject: AgentSubject, operation: OwnerOperation, status: String, at: Int64) {
        self.id=id; self.subject=subject; self.operation=operation; self.status=status; self.at=at
    }
}
public struct ProtectedStateDocument: Codable, Equatable {
    public var format: Int
    public let ledgerID: String
    public var revision: UInt64
    public var links: [AgentLink]
    public var bindingRevisions: [BindingRevision]
    public var pending: [ProtectedPending]
    public var ownerOperations: [ProtectedOwnerOperation]
    public var recoveries: [OperationRecovery]
    public var credentials: [CredentialDescriptor]
    public init(revision: UInt64, ledgerID: String = UUID().uuidString, links: [AgentLink] = [], bindingRevisions: [BindingRevision] = [],
                pending: [ProtectedPending] = [], ownerOperations: [ProtectedOwnerOperation] = [], recoveries: [OperationRecovery] = [], credentials: [CredentialDescriptor] = []) {
        format=1; self.ledgerID=ledgerID; self.revision=revision; self.links=links; self.bindingRevisions=bindingRevisions
        self.pending=pending; self.ownerOperations=ownerOperations; self.recoveries=recoveries; self.credentials=credentials
    }
}
