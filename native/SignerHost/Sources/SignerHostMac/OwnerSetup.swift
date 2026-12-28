import Foundation
import SignerContracts
import SignerHostCore

/// The selected existing agent stays fixed even if presentation fields change.
/// A launch route is untrusted context; only the coordinator can authorize changes.
public struct OwnerManagerRouting {
    public let route: OwnerAgentRoute?
    public init(route: OwnerAgentRoute?) { self.route = route }
    public func subject(form: AgentSubject) throws -> AgentSubject {
        if let route { return route.subject }
        guard isValidAgentSubject(form) else { throw HostFailure.protocolViolation }; return form
    }
    public func includes(_ subject: AgentSubject) -> Bool { route == nil || route?.subject == subject }
}

/// Public descriptors only. Opening or refreshing the chooser selects nothing.
public struct OwnerCredentialSelection {
    public private(set) var descriptors: [CredentialDescriptor] = []
    public private(set) var selected: CredentialDescriptor?
    public init() {}
    public mutating func refresh(_ values: [CredentialDescriptor]) throws {
        guard values.count <= 256, Set(values.map(\.credentialRef)).count == values.count else {
            descriptors = []; selected = nil; throw HostFailure.unavailable
        }
        descriptors = values
        if let selected, !values.contains(selected) { self.selected = nil }
    }
    public mutating func clear() { selected = nil }
    public mutating func select(index: Int) throws {
        guard descriptors.indices.contains(index) else { selected = nil; throw HostFailure.unlinked }
        selected = descriptors[index]
    }
}

/// Read-only owner display endpoint. It has no authentication, credential,
/// signing or registry ports and never initializes or updates a ledger.
public struct OwnerStatusReader {
    private let store: any ProtectedStateStore
    public init(store: any ProtectedStateStore) { self.store = store }
    public func read(subject: AgentSubject) throws -> Data {
        guard isValidAgentSubject(subject) else { throw HostFailure.protocolViolation }
        let document = try store.load()
        try document?.validate()
        let link = document?.links.first { $0.subject == subject }.map(PublicAgentLink.init)
        let publicLink: Any
        if let link {
            publicLink = ["viz_domain": link.domain, "publicKey": link.publicKey, "bindingRevision": link.revision] as [String: Any]
        } else { publicLink = NSNull() }
        let object: [String: Any] = [
            "protocol": OwnerSetupContract.protocolVersion,
            "subject": ["platformId": subject.platformId, "platformOwnerRef": subject.platformOwnerRef,
                        "platformAgentRef": subject.platformAgentRef],
            "state": document == nil ? "uninitialized" : link == nil ? "unlinked" : "linked",
            "link": publicLink,
        ]
        guard isValidOwnerSetupStatus(object) else { throw HostFailure.unavailable }
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        guard data.count <= OwnerSetupContract.maxStatusBytes else { throw HostFailure.unavailable }
        return data
    }
}

/// Presentation hints only. Initialization and identity operations retain their
/// independent native authorization and protected-state checks.
public enum OwnerStorePresentation: Equatable {
    case ready, initializeEmptyStore, recoverMissingStore
    public init(initialized: Bool, hasHeldCredentials: Bool) {
        self = initialized ? .ready : hasHeldCredentials ? .recoverMissingStore : .initializeEmptyStore
    }
    public var canInitialize: Bool { self == .initializeEmptyStore }
    public var canMutate: Bool { self == .ready }
    public func display(operationStatus: String?) -> String {
        guard let operationStatus, !operationStatus.isEmpty else { return guidance }
        return self == .ready ? operationStatus : operationStatus + "\n" + guidance
    }
    public var guidance: String {
        switch self {
        case .ready:
            return "Protected store ready. Choose an existing credential explicitly. Link or Register requires native review and authentication."
        case .initializeEmptyStore:
            return "No protected store yet. Choose Initialize store, then review and authenticate creating the empty store. No key or .viz identity is created. Additional credentials need a separate explicit owner action."
        case .recoverMissingStore:
            return "Protected state is missing but held credentials remain. Explicit state recovery is required; do not reset or replace credentials. No identity operation is available."
        }
    }
}
