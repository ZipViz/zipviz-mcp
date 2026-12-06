import Foundation
import SignerContracts
import SignerHostCore
import SignerHostMac

public enum OwnerSetupFailure: Error { case assertion(String) }

private final class SetupStateStore: ProtectedStateStore {
    var document: ProtectedStateDocument?
    var failure: HostFailure?
    var reads = 0
    var writes = 0
    init(_ document: ProtectedStateDocument? = nil) { self.document = document }
    func load() throws -> ProtectedStateDocument? {
        reads += 1
        if let failure { throw failure }
        return document
    }
    func compareAndSwap(expectedRevision: UInt64?, newState: ProtectedStateDocument) throws -> Bool {
        writes += 1
        throw OwnerSetupFailure.assertion("public owner setup performed a write")
    }
}

/// Exact production status and UI-routing models with an in-memory ledger.
/// No credential, authentication, GUI, filesystem or network provider is used.
public enum OwnerSetupScenarios {
    public static func status() throws -> Int {
        var checks = 0
        func expect(_ condition: Bool, _ message: String) throws {
            guard condition else { throw OwnerSetupFailure.assertion(message) }; checks += 1
        }
        let first = AgentSubject(platformId: "buzz", platformOwnerRef: "public-owner", platformAgentRef: "first-agent")
        let second = AgentSubject(platformId: "buzz", platformOwnerRef: "public-owner", platformAgentRef: "second-agent")
        let key = String(repeating: "a", count: 64)
        let held = CredentialDescriptor(credentialRef: "private-credential-reference", publicKey: key)
        let other = CredentialDescriptor(credentialRef: "second-private-reference", publicKey: String(repeating: "b", count: 64))
        let firstLink = AgentLink(subject: first, domain: "first.example.viz", publicKey: held.publicKey, credentialRef: held.credentialRef, revision: 7)
        let secondLink = AgentLink(subject: second, domain: "second.example.viz", publicKey: other.publicKey, credentialRef: other.credentialRef, revision: 2)
        let store = SetupStateStore()
        func read(_ subject: AgentSubject) throws -> [String: Any] {
            let data = try OwnerStatusReader(store: store).read(subject: subject)
            try expect(data.count <= 8192, "status exceeds its public bound")
            let object = try JSONSerialization.jsonObject(with: data) as! [String: Any]
            try expect(isValidOwnerSetupStatus(object), "status does not conform to the shared public contract")
            try expect(Set(object.keys) == ["protocol", "subject", "state", "link"], "status returned extra fields")
            let text = String(decoding: data, as: UTF8.self)
            try expect(!text.contains("private-credential-reference") && !text.contains("second-private-reference"), "credential references escaped")
            return object
        }
        var reply = try read(first)
        try expect(reply["state"] as? String == "uninitialized" && reply["link"] is NSNull, "missing ledger was silently initialized")
        try expect(store.document == nil && store.writes == 0 && store.reads == 1, "first-run status mutated the ledger")
        store.document = ProtectedStateDocument(revision: 1, links: [firstLink, secondLink],
            bindingRevisions: [BindingRevision(subject: first, revision: 7), BindingRevision(subject: second, revision: 2)],
            credentials: [held, other])
        reply = try read(first)
        let publicLink = reply["link"] as? [String: Any]
        try expect(reply["state"] as? String == "linked", "selected agent lost its protected link")
        try expect(publicLink?["viz_domain"] as? String == "first.example.viz", "another agent's identity leaked into status")
        try expect(publicLink?["bindingRevision"] as? Int == 7 && publicLink?["publicKey"] as? String == key, "link projection changed")
        try expect(Set(publicLink!.keys) == ["viz_domain", "publicKey", "bindingRevision"], "private link fields escaped")
        try expect(!String(describing: reply).contains("second.example.viz"), "unrelated identity was listed")
        let noLink = AgentSubject(platformId: "buzz", platformOwnerRef: "another-owner", platformAgentRef: "first-agent")
        reply = try read(noLink)
        try expect(reply["state"] as? String == "unlinked" && reply["link"] is NSNull, "agent public key alone selected a link")
        for failure in [HostFailure.locked, .unavailable] {
            store.failure = failure
            do {
                _ = try OwnerStatusReader(store: store).read(subject: first)
                throw OwnerSetupFailure.assertion("unavailable ledger was converted into unlinked")
            } catch let actual as HostFailure { try expect(actual == failure, "status hid protected-store failure") }
        }
        store.failure = nil
        store.document!.format = 999
        do {
            _ = try OwnerStatusReader(store: store).read(subject: first)
            throw OwnerSetupFailure.assertion("corrupt ledger was projected")
        } catch let actual as HostFailure { try expect(actual == .unavailable, "corrupt ledger status did not fail closed") }
        let reads = store.reads
        do {
            _ = try OwnerStatusReader(store: store).read(subject: AgentSubject(platformId: "", platformOwnerRef: "owner", platformAgentRef: "agent"))
            throw OwnerSetupFailure.assertion("invalid subject reached storage")
        } catch let actual as HostFailure { try expect(actual == .protocolViolation && store.reads == reads, "invalid subject queried protected state") }
        try expect(store.writes == 0, "public status changed protected state")
        return checks
    }

    public static func selection() throws -> Int {
        var checks = 0
        func expect(_ condition: Bool, _ message: String) throws {
            guard condition else { throw OwnerSetupFailure.assertion(message) }; checks += 1
        }
        let first = CredentialDescriptor(credentialRef: "first-held", publicKey: String(repeating: "a", count: 64))
        let second = CredentialDescriptor(credentialRef: "second-held", publicKey: String(repeating: "b", count: 64))
        var selection = OwnerCredentialSelection()
        try selection.refresh([first, second])
        try expect(selection.selected == nil, "first credential was selected without owner choice")
        try selection.select(index: 1)
        try expect(selection.selected == second, "explicit credential choice was not preserved")
        try selection.refresh([second, first])
        try expect(selection.selected == second, "refresh selected a different key by row index")
        try selection.refresh([first])
        try expect(selection.selected == nil, "removed credential fell back to the first available key")
        try selection.refresh([first, second])
        try expect(selection.selected == nil, "returned credential was silently reselected")
        try selection.select(index: 0)
        try selection.refresh([CredentialDescriptor(credentialRef: first.credentialRef, publicKey: second.publicKey), second])
        try expect(selection.selected == nil, "changed key under the same reference retained stale selection")
        do {
            try selection.select(index: 50)
            throw OwnerSetupFailure.assertion("out-of-range credential choice accepted")
        } catch let actual as HostFailure { try expect(actual == .unlinked, "missing credential did not refuse") }
        try expect(selection.selected == nil, "invalid selection left an old key selected")
        do {
            try selection.refresh([first, first])
            throw OwnerSetupFailure.assertion("ambiguous references accepted")
        } catch let actual as HostFailure { try expect(actual == .unavailable, "ambiguous chooser did not fail closed") }
        return checks
    }

    public static func routing() throws -> Int {
        var checks = 0
        func expect(_ condition: Bool, _ message: String) throws {
            guard condition else { throw OwnerSetupFailure.assertion(message) }; checks += 1
        }
        let subject = AgentSubject(platformId: "buzz", platformOwnerRef: "public-owner", platformAgentRef: "existing-agent")
        let spoofedForm = AgentSubject(platformId: "buzz", platformOwnerRef: "another-owner", platformAgentRef: "another-agent")
        for action in ["link", "register", "choose"] {
            let route = try OwnerAgentRoute(subject: subject, action: action)
            let routing = OwnerManagerRouting(route: route)
            try expect(try routing.subject(form: spoofedForm) == subject, "selected-agent launch accepted edited subject fields")
            try expect(routing.route?.action == action, "owner setup intent was lost")
        }
        let standalone = OwnerManagerRouting(route: nil)
        try expect(try standalone.subject(form: subject) == subject, "standalone owner manager lost manual existing-agent entry")
        do {
            _ = try standalone.subject(form: AgentSubject(platformId: "", platformOwnerRef: "owner", platformAgentRef: "agent"))
            throw OwnerSetupFailure.assertion("invalid manual subject accepted")
        } catch let actual as HostFailure { try expect(actual == .protocolViolation, "manual subject was not schema validated") }
        return checks
    }
}
