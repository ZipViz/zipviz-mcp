import Foundation
import SignerContracts
import SignerHostCore

/// Public selected-agent routing only; this is never an authorization capability.
public struct OwnerAgentRoute: Equatable {
    public let subject: AgentSubject
    public let action: String
    public init(subject: AgentSubject, action: String) throws {
        guard isValidAgentSubject(subject), OwnerSetupContract.actions.contains(action) else {
            throw HostFailure.protocolViolation
        }
        self.subject = subject; self.action = action
    }
}

public enum OwnerCommand: Equatable {
    case manager, stdio, help
    case ownerAgent(OwnerAgentRoute)
    case ownerStatus(AgentSubject)
    /// ELU-1247: start-hint bytes from a plugin. Honored only when the bundle
    /// switches sign-up start on; parsed as untrusted public data.
    case signUpStart(Data)
    /// ELU-1252: the plugin's public hand-off for the Buzz link. Honored only
    /// when the bundle switches it on; every check runs before any review.
    case nostrLink(NostrLinkRequest)

    public var agentRoute: OwnerAgentRoute? {
        if case .ownerAgent(let route) = self { return route }; return nil
    }

    public static func parse(_ arguments: [String]) throws -> OwnerCommand {
        switch arguments {
        case []: return .manager
        case ["--stdio"]: return .stdio
        case ["--help"]: return .help
        default:
            if arguments.count == 5, arguments[0] == OwnerSetupContract.agentArgument {
                let subject = try parseSubject(Array(arguments[1...3]))
                return .ownerAgent(try OwnerAgentRoute(subject: subject, action: arguments[4]))
            }
            if arguments.count == 2, arguments[0] == SignUpStartLink.argument {
                return .signUpStart(try SignUpStartLink.hintBytes(encoded: arguments[1]))
            }
            if arguments.count == 2, arguments[0] == NostrLinkContract.signerArgument {
                do { return .nostrLink(try NostrLinkRequest(encoded: arguments[1])) } catch { throw HostFailure.protocolViolation }
            }
            if arguments.count == 4, arguments[0] == OwnerSetupContract.statusArgument {
                return .ownerStatus(try parseSubject(Array(arguments[1...3])))
            }
            throw HostFailure.protocolViolation
        }
    }
    private static func parseSubject(_ values: [String]) throws -> AgentSubject {
        let subject = AgentSubject(platformId: values[0], platformOwnerRef: values[1], platformAgentRef: values[2])
        guard isValidAgentSubject(subject) else { throw HostFailure.protocolViolation }; return subject
    }
    public static let helpText = """
    ZipVizSigner
    Usage: zipviz-signer [--stdio | --help]
           zipviz-signer --owner-agent <platform> <owner-public-ref> <agent-public-ref> <link|register|choose>
           zipviz-signer --owner-status <platform> <owner-public-ref> <agent-public-ref>
           zipviz-signer --start-hint <base64url start hint>   (off unless this build turns it on)
           zipviz-signer --nostr-link <base64url link request>  (off unless this build turns it on)
    With no arguments, opens the native owner manager.
    Owner arguments route public context only. All changes require native owner review.

    """
}
