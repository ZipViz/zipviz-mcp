import Foundation
import SignerContracts

public enum HostFailure: String, Error, Codable {
    case unavailable = "E_SIGNER_UNAVAILABLE", ineligible = "E_CALLER_INELIGIBLE"
    case ownerDenied = "E_OWNER_DENIED", locked = "E_LOCKED", unlinked = "E_UNLINKED"
    case bindingChanged = "E_BINDING_CHANGED", cancelled = "E_CANCELLED", timeout = "E_TIMEOUT"
    case protocolViolation = "E_PROTOCOL"
}
/// Process-owned native authentication capability. Never Codable or accepted over IPC.
public protocol OwnerAuthorizationTicket: AnyObject {
    func validate(_ review: NativeOwnerReview) throws
    func invalidate()
}
public enum OwnerOperation: String, Codable {
    case initialize, signMessage = "sign-message", link, register, createCredential, unlink, rebind, revoke, recover
    /// ELU-1252: the .viz half of the co-signed Buzz link, and its revoke.
    case nostrLink = "nostr-link", nostrRevoke = "nostr-revoke"
}
public struct NativeOwnerReview: Equatable {
    public let operationID: String
    public let operation: OwnerOperation
    public let subject: AgentSubject?
    public let domain: String?
    public let publicKey: String?
    public let credentialRef: String?
    public let bindingRevision: Int
    public let previousDomain: String?
    public let previousPublicKey: String?
    public let message: String?
    public let canonical: Data?
    public let canonicalDigest: String?
    public let expiresAt: Int64
    public let sessionID: String
    public var messageBytes: Int { message?.utf8.count ?? 0 }
    public var visibleMessage: String { visibleSignerMessage(message ?? "") }
    public init(operationID: String, operation: OwnerOperation, subject: AgentSubject?, domain: String?, publicKey: String?,
                credentialRef: String?, bindingRevision: Int, previousDomain: String? = nil, previousPublicKey: String? = nil,
                message: String? = nil, canonical: Data? = nil, canonicalDigest: String? = nil, expiresAt: Int64, sessionID: String) {
        self.operationID=operationID; self.operation=operation; self.subject=subject; self.domain=domain; self.publicKey=publicKey
        self.credentialRef=credentialRef; self.bindingRevision=bindingRevision; self.previousDomain=previousDomain
        self.previousPublicKey=previousPublicKey; self.message=message; self.canonical=canonical
        self.canonicalDigest=canonicalDigest; self.expiresAt=expiresAt; self.sessionID=sessionID
    }
}
public protocol OwnerConsent: AnyObject {
    func reviewAndAuthenticate(_ review: NativeOwnerReview) async throws -> any OwnerAuthorizationTicket
}
public struct CredentialDescriptor: Codable, Equatable {
    public let credentialRef: String
    public let publicKey: String
    public init(credentialRef: String, publicKey: String) { self.credentialRef=credentialRef; self.publicKey=publicKey }
}
public protocol CredentialProvider: AnyObject {
    func publicDescriptors() throws -> [CredentialDescriptor]
    func create(operationID: String, authorization: any OwnerAuthorizationTicket) throws -> CredentialDescriptor
}
public protocol SeedSigner: AnyObject {
    /// The provider retrieves/wipes a seed within its synchronous closure. Only public signature bytes return.
    func sign(credentialRef: String, expectedPublicKey: String, canonical: Data, authorization: any OwnerAuthorizationTicket) throws -> Data
}
public protocol CanonicalHasher: AnyObject { func sha256(_ canonical: Data) throws -> String }
public struct RegistryIdentity: Equatable {
    public let domain: String
    public let publicKey: String
    public init(domain: String, publicKey: String) { self.domain=domain; self.publicKey=publicKey }
}
public protocol RegistryOwner: AnyObject { func checkIdentity(domain: String) async throws -> RegistryIdentity }
public struct HostSession: Equatable {
    public let id: String
    public init() { id=UUID().uuidString }
}
public protocol ProtectedStateStore: AnyObject {
    func load() throws -> ProtectedStateDocument?
    /// nil is initial owner-reviewed creation only. Existing writes use ledger ID + monotonic revision CAS.
    func compareAndSwap(expectedRevision: UInt64?, newState: ProtectedStateDocument) throws -> Bool
}
public struct PublicAgentLink: Codable, Equatable {
    public let subject: AgentSubject
    public let domain: String
    public let publicKey: String
    public let revision: Int
    public init(_ link: AgentLink) { subject=link.subject; domain=link.domain; publicKey=link.publicKey; revision=link.revision }
}
public struct OwnerRegistrationDetails: Codable, Equatable {
    public let name: String
    public let ownerEmail: String
    public let runtime: String
    public let introducedBy: String?
    /// ELU-1247: set only for a sign-up started by a hint. Nil keeps today's request.
    public let reported: SignUpReport?
    public init(name: String, ownerEmail: String, runtime: String, introducedBy: String? = nil, reported: SignUpReport? = nil) {
        self.name=name; self.ownerEmail=ownerEmail; self.runtime=runtime; self.introducedBy=introducedBy; self.reported=reported
    }
}
/// A public platform reference (ELU-1244 PlatformRef). Unverified, no proof weight.
public struct SignUpPlatformRef: Codable, Equatable {
    public let kind: String
    public let value: String
    public init(kind: String, value: String) { self.kind=kind; self.value=value }
}
/// The ELU-1244 AskFields the signer reports in a sign-up. The registry repeats
/// them, worded reported, and cannot prove them.
public struct SignUpReport: Codable, Equatable {
    public let platform: String
    public let platformRef: SignUpPlatformRef
    public let custody: String
    public init(platform: String, platformRef: SignUpPlatformRef, custody: String) {
        self.platform=platform; self.platformRef=platformRef; self.custody=custody
    }
    public var askFields: [String: Any] {
        ["platform": platform, "platform_ref": ["kind": platformRef.kind, "value": platformRef.value], "custody_reported": custody]
    }
}
public struct OwnerMutationRequest: Equatable {
    public let operation: OwnerOperation
    public let subject: AgentSubject
    public let proposed: AgentLink?
    public let expectedRevision: Int?
    public let registrationDetails: OwnerRegistrationDetails?
    public let previous: AgentLink?
    public let bindingRevision: Int?
    public let registrationCredential: CredentialDescriptor?
    public init(operation: OwnerOperation, subject: AgentSubject, proposed: AgentLink?, expectedRevision: Int?, registrationDetails: OwnerRegistrationDetails? = nil, previous: AgentLink? = nil, bindingRevision: Int? = nil, registrationCredential: CredentialDescriptor? = nil) {
        self.operation=operation; self.subject=subject; self.proposed=proposed; self.expectedRevision=expectedRevision; self.registrationDetails=registrationDetails; self.previous=previous; self.bindingRevision=bindingRevision; self.registrationCredential=registrationCredential
    }
}
public protocol OwnerRegistryPreparation: AnyObject { var review: NativeOwnerReview { get } }
public protocol NativeOwnerRegistry: AnyObject {
    func prepareMutation(_ request: OwnerMutationRequest, operationID: String, sessionID: String, expiresAt: Int64) async throws -> any OwnerRegistryPreparation
    func completeMutation(_ preparation: any OwnerRegistryPreparation, authorization: any OwnerAuthorizationTicket) async throws -> RegistryIdentity
    /// Read/reconcile the existing operation only; never sign or submit its proof again.
    func recoverMutation(_ operation: ProtectedOwnerOperation) async throws -> RegistryIdentity
}

/// Public recovery metadata only; no canonical payload, authorization or credential reference.
public struct PublicMessageRecovery: Codable, Equatable {
    public let id: String
    public let subject: AgentSubject
    public let domain: String
    public let publicKey: String
    public let bindingRevision: Int
    public let canonicalDigest: String
    public let messageBytes: Int
    public let expiresAt: Int64
    public let phase: PendingPhase
    public init(id: String, subject: AgentSubject, domain: String, publicKey: String, bindingRevision: Int,
                canonicalDigest: String, messageBytes: Int, expiresAt: Int64, phase: PendingPhase) {
        self.id=id;self.subject=subject;self.domain=domain;self.publicKey=publicKey;self.bindingRevision=bindingRevision
        self.canonicalDigest=canonicalDigest;self.messageBytes=messageBytes;self.expiresAt=expiresAt;self.phase=phase
    }
    public init(_ operation: ProtectedPending) {
        id=operation.id;subject=operation.subject;domain=operation.link.domain;publicKey=operation.link.publicKey
        bindingRevision=operation.link.revision;canonicalDigest=operation.canonicalDigest;messageBytes=operation.messageBytes
        expiresAt=operation.expiresAt;phase=operation.phase
    }
}
