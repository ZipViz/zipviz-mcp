import Foundation
import SignerContracts
import SignerHostCore

/// Read-only UI selection. No payload, credential reference or authorization.
public struct OwnerRecoveryChoice: Equatable {
    public let id: String
    public let subject: AgentSubject
    public let label: String
    public let canAbandon: Bool
}
public enum OwnerRecoverySelector {
    public static func choices(ownerOperations: [ProtectedOwnerOperation], messageRecoveries: [PublicMessageRecovery]) -> [OwnerRecoveryChoice] {
        let owner = ownerOperations.map { operation in
            OwnerRecoveryChoice(id: operation.id, subject: operation.subject,
                label: operation.operation.rawValue + " " + (operation.assignedDomain ?? operation.proposed?.domain ?? "(unbound)") + " " + operation.id,
                // This offers an attempt; the coordinator authenticates and
                // checks private inventory before a creation intent can clear.
                canAbandon: true)
        }
        let messages = messageRecoveries.filter { $0.phase == .committing }.map { message in
            OwnerRecoveryChoice(id: message.id, subject: message.subject,
                label: "message " + message.domain + " " + message.id,
                canAbandon: false)
        }
        return owner + messages
    }
}
