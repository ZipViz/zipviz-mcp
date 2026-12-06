import Foundation

/// Contract test model only: no Keychain, IPC, UI, signing or registry implementation.
/// The future native host must supply protected storage, trusted client principals,
/// immutable native review and fresh LocalAuthentication; a caller cannot supply them.
public protocol OwnerAuthenticator: AnyObject {
    func reviewAndAuthenticate(_ review: OwnerReview) throws -> Bool
}
public struct OwnerReview: Equatable {
    public let operation: String
    public let subject: AgentSubject
    public let domain: String
    public let publicKey: String
    public let revision: Int
    public let previousDomain: String?
    public let previousPublicKey: String?
    public let message: String?
    public let messageBytes: Int
    public let visibleMessage: String
}
public enum OwnerMutation: String, CaseIterable {
    case link, register, unlink, rebind, revoke, createCredential
}
public struct AgentLink: Codable, Equatable {
    public let subject: AgentSubject
    public let domain: String
    public let publicKey: String
    public let credentialRef: String
    public let revision: Int
    public init(subject: AgentSubject, domain: String, publicKey: String, credentialRef: String, revision: Int) {
        self.subject = subject; self.domain = domain; self.publicKey = publicKey
        self.credentialRef = credentialRef; self.revision = revision
    }
}
public struct ReadyMessage {
    public let pendingId: String
    public let subject: AgentSubject
    public let domain: String
    public let timestamp: String
    public let bindingRevision: Int
    public let expiresAt: Int64
}
public struct AuthorizedMessage {
    public let domain: String
    public let canonical: Data
    let credentialRef: String // stays inside native boundary; never a wire receipt
}

public final class NativePolicyModel {
    private struct Pending {
        let ready: ReadyMessage
        let link: AgentLink
        let requester: String
        let canonical: Data
    }
    private let owner: OwnerAuthenticator
    private let lock = NSLock()
    private var links: [AgentSubject: AgentLink]
    private var pending: [String: Pending] = [:]
    private var count = 0
    public init(owner: OwnerAuthenticator, initialLinks: [AgentLink] = []) {
        self.owner = owner
        self.links = Dictionary(uniqueKeysWithValues: initialLinks.map { ($0.subject, $0) })
    }
    public var authorizedCount: Int { locked { count } }
    public var pendingCount: Int { locked { pending.count } }
    public func publicLinks() -> [AgentLink] { locked { Array(links.values) } }
    public func publicStatus(_ subject: AgentSubject) -> AgentLink? { locked { links[subject] } }

    public func mutate(_ operation: OwnerMutation, proposed: AgentLink, expectedRevision: Int?) throws {
        try locked {
            guard isValidAgentLink(proposed) else { throw SignerContractError.invalidRequest }
            let current = links[proposed.subject]
            guard current?.revision == expectedRevision else { throw SignerContractError.bindingChanged }
            switch operation {
            case .link, .register: guard current == nil else { throw SignerContractError.bindingChanged }
            case .unlink, .rebind, .revoke: guard current != nil else { throw SignerContractError.unlinked }
            case .createCredential: throw SignerContractError.unauthorized // separate future native credential flow
            }
            let reviewed = (operation == .unlink || operation == .revoke) ? current! : proposed
            let review = OwnerReview(operation: operation.rawValue, subject: proposed.subject, domain: reviewed.domain,
                                     publicKey: reviewed.publicKey, revision: current?.revision ?? 0,
                                     previousDomain: current?.domain, previousPublicKey: current?.publicKey, message: nil, messageBytes: 0, visibleMessage: "")
            guard try owner.reviewAndAuthenticate(review) else { throw SignerContractError.ownerDenied }
            pending = pending.filter { $0.value.link.subject != proposed.subject }
            switch operation {
            case .unlink, .revoke: links.removeValue(forKey: proposed.subject)
            default:
                links[proposed.subject] = AgentLink(subject: proposed.subject, domain: proposed.domain, publicKey: proposed.publicKey,
                                                   credentialRef: proposed.credentialRef, revision: (current?.revision ?? 0) + 1)
            }
        }
    }

    /// Native review/authentication completes before a ready capability is returned.
    /// No signature/key material is produced at this stage.
    public func prepare(subject: AgentSubject, message: String, timestamp: String, expectedDomain: String?,
                        requester: String, now: Int64) throws -> ReadyMessage {
        try locked {
            guard isValidAgentSubject(subject),
                  schemaPropertyMatches(message, definition: "Prepare", property: "message"),
                  isLiveSignerTimestamp(timestamp, now: now),
                  expectedDomain == nil || schemaPropertyMatches(expectedDomain!, definition: "Prepare", property: "expectedDomain") else {
                throw SignerContractError.invalidRequest
            }
            guard let link = links[subject] else { throw SignerContractError.unlinked }
            guard isValidAgentLink(link), !requester.isEmpty, expectedDomain == nil || expectedDomain == link.domain else {
                throw SignerContractError.unauthorized
            }
            // Reject malformed input before any queue change or owner prompt.
            // Only a valid request may reclaim expired protected pending state.
            pending = pending.filter { $0.value.ready.expiresAt > now }
            guard pending.count < SignerWireSchema.metadata["maxPending"] as! Int else {
                throw SignerContractError.invalidRequest
            }
            let review = OwnerReview(operation: "sign-message", subject: subject, domain: link.domain, publicKey: link.publicKey,
                                     revision: link.revision, previousDomain: nil, previousPublicKey: nil, message: message, messageBytes: message.utf8.count,
                                     visibleMessage: visibleSignerMessage(message))
            guard try owner.reviewAndAuthenticate(review) else { throw SignerContractError.ownerDenied }
            let ready = ReadyMessage(pendingId: UUID().uuidString.replacingOccurrences(of: "-", with: "_"),
                                     subject: subject, domain: link.domain, timestamp: timestamp, bindingRevision: link.revision,
                                     expiresAt: now + Int64(SignerWireSchema.metadata["pendingLifetimeMs"] as! Int))
            pending[ready.pendingId] = Pending(ready: ready, link: link, requester: requester,
                                              canonical: try canonicalMessageV1(from: link.domain, message: message, timestamp: timestamp))
            return ready
        }
    }

    /// Caller revalidation happens between prepare and commit in the shared TS
    /// client. Native state still independently checks protected mapping, client,
    /// expiry and one-use capability; no approved flag is accepted.
    public func commit(pendingId: String, subject: AgentSubject, requester: String, now: Int64) throws -> AuthorizedMessage {
        try locked {
            guard let operation = pending[pendingId] else { throw SignerContractError.cancelled }
            guard operation.requester == requester, operation.link.subject == subject else { throw SignerContractError.unauthorized }
            pending.removeValue(forKey: pendingId) // consume before every terminal outcome
            guard now < operation.ready.expiresAt else { throw SignerContractError.timeout }
            guard isLiveSignerTimestamp(operation.ready.timestamp, now: now) else { throw SignerContractError.timeout }
            guard links[subject] == operation.link else { throw SignerContractError.bindingChanged }
            count += 1
            return AuthorizedMessage(domain: operation.link.domain, canonical: operation.canonical,
                                     credentialRef: operation.link.credentialRef)
        }
    }
    public func cancel(pendingId: String, subject: AgentSubject, requester: String) throws {
        try locked {
            guard let operation = pending[pendingId] else { return }
            guard operation.requester == requester, operation.link.subject == subject else { throw SignerContractError.unauthorized }
            pending.removeValue(forKey: pendingId)
        }
    }
    private func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock(); defer { lock.unlock() }; return try body()
    }
}

public func isLiveSignerTimestamp(_ timestamp: String, now: Int64) -> Bool {
    guard let signedAt = canonicalTimestampMilliseconds(timestamp) else { return false }
    let (delta, overflow) = signedAt.subtractingReportingOverflow(now)
    let skew = Int64(SignerWireSchema.metadata["maxClockSkewMs"] as! Int)
    return !overflow && delta >= -skew && delta <= skew
}

public func isValidAgentLink(_ link: AgentLink) -> Bool {
    guard isValidAgentSubject(link.subject),
          schemaPropertyMatches(link.domain, definition: "Prepare", property: "expectedDomain"),
          link.publicKey.utf8.count == 64,
          link.publicKey.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          !link.credentialRef.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
          link.credentialRef.utf8.count <= 512 else { return false }
    return true
}

public func visibleSignerMessage(_ value: String) -> String {
    value.unicodeScalars.map { scalar in
        if scalar.value < 0x20 || (0x7f...0x9f).contains(scalar.value) || scalar.value == 0x061c ||
           (0x2028...0x202e).contains(scalar.value) || (0x2066...0x2069).contains(scalar.value) ||
           scalar.value == 0x200e || scalar.value == 0x200f {
            return String(format: "<U+%04X>", scalar.value)
        }
        return String(scalar)
    }.joined()
}

public struct KeychainCustodyPolicy {
    public let accessGroup: String
    public let dataProtectionKeychain: Bool
    public let accessibility: String
    public let seedRequiresUserPresence: Bool
    public let publicReadRequiresUserPresence: Bool
    public let mutationRequiresReviewAndLAContext: Bool
    public init(teamID: String) throws {
        guard teamID.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil else { throw SignerContractError.unauthorized }
        let policy = SignerWireSchema.metadata["custody"] as! [String: Any]
        accessGroup = teamID + (policy["accessGroupSuffix"] as! String)
        dataProtectionKeychain = policy["dataProtectionKeychain"] as! Bool
        accessibility = policy["accessibility"] as! String
        seedRequiresUserPresence = policy["seedRequiresUserPresence"] as! Bool
        publicReadRequiresUserPresence = policy["publicReadRequiresUserPresence"] as! Bool
        mutationRequiresReviewAndLAContext = policy["mutationRequiresReviewAndLAContext"] as! Bool
    }
}
