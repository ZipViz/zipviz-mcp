#if os(macOS)
import AppKit
import Foundation
import SignerContracts
import SignerHostCore

@MainActor public final class AppKitRegistrationPresenter: NSObject, RegistryApprovalPresenting, NSWindowDelegate {
    private struct PanelRecord { let panel: NSPanel; let button: NSButton }
    private var panels: [String: PanelRecord] = [:]
    private var links: [ObjectIdentifier: URL] = [:]
    public override init() { super.init() }
    public func show(_ approval: NativeRegistrationApproval) {
        dismiss(signupID: approval.signupID)
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 560, height: 230),
                            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        panel.title = "Approve ZipViz registration"
        let text = NSTextField(wrappingLabelWithString: "Identity: \(approval.domain)\nApproval code: \(approval.userCode)\n\(approval.approvalURL.absoluteString)\n\nApprove in your browser, then return here. No identity is linked until the registry confirms this exact key. A timed-out operation remains available for explicit recovery.")
        let open = NSButton(title: "Open approval page", target: self, action: #selector(openApproval(_:)))
        links[ObjectIdentifier(open)] = approval.approvalURL
        let stack = NSStackView(views: [text, open]); stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false
        let content = NSView(); panel.contentView = content; content.addSubview(stack)
        NSLayoutConstraint.activate([stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -20)])
        panel.isReleasedWhenClosed = false; panel.delegate = self
        panels[approval.signupID] = PanelRecord(panel: panel, button: open)
        panel.center(); panel.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
    }
    @objc private func openApproval(_ sender: NSButton) {
        guard let url = links[ObjectIdentifier(sender)], url.scheme == "https", url.host == "zipviz.ai",
              url.path.hasPrefix("/approve/"), url.query == nil, url.fragment == nil else { return }
        NSWorkspace.shared.open(url)
    }
    public func dismiss(signupID: String) {
        guard let record = panels.removeValue(forKey: signupID) else { return }
        links.removeValue(forKey: ObjectIdentifier(record.button))
        record.panel.close()
    }
    public func windowWillClose(_ notification: Notification) {
        guard let panel = notification.object as? NSPanel,
              let id = panels.first(where: { $0.value.panel === panel })?.key,
              let record = panels.removeValue(forKey: id) else { return }
        links.removeValue(forKey: ObjectIdentifier(record.button))
    }
    public func closeAll() { for id in Array(panels.keys) { dismiss(signupID: id) } }

}

@MainActor public final class OwnerManagerController: NSObject, NSWindowDelegate {
    private let coordinator: NativeOwnerCoordinator
    private let credentials: any CredentialProvider
    private let consent: MacOwnerConsent
    private let onClose: () -> Void
    private var routing: OwnerManagerRouting
    private var gate: SignUpStartGate
    private var signUp: SignUpStartRoute?
    private let notice = NSTextField(wrappingLabelWithString: "")
    private let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 800, height: 770),
                                  styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
    private let platform = NSTextField(string: "buzz")
    private let owner = NSTextField(string: "")
    private let agent = NSTextField(string: "")
    private let domain = NSTextField(string: "")
    private let credential = NSPopUpButton()
    private let signupName = NSTextField(string: "")
    private let email = NSTextField(string: "")
    private let runtime = NSPopUpButton()
    private let introducedBy = NSTextField(string: "")
    private let recovery = NSPopUpButton()
    private let status = NSTextField(wrappingLabelWithString: "Public descriptors and links load without authentication.")
    private let listing = NSTextView()
    private var credentialSelection = OwnerCredentialSelection()
    private var storePresentation: OwnerStorePresentation?
    private var retained: [OwnerRecoveryChoice] = []
    private var task: Task<Void, Never>?
    private var buttons: [NSButton] = []

    public init(coordinator: NativeOwnerCoordinator, credentials: any CredentialProvider, consent: MacOwnerConsent, route: OwnerAgentRoute? = nil,
                signUp: SignUpStartRoute? = nil, onClose: @escaping () -> Void) {
        self.coordinator = coordinator; self.credentials = credentials; self.consent = consent; self.onClose = onClose
        self.routing = OwnerManagerRouting(route: signUp?.owner ?? route)
        self.gate = SignUpStartGate(fixed: signUp == nil ? route : nil)
        super.init()
        if let signUp { _ = gate.offer(signUp, busy: false, formTouched: false); self.signUp = signUp }
        let fixedRoute = routing.route
        window.title = "ZipViz owner manager"; window.delegate = self; window.isReleasedWhenClosed = false
        runtime.addItems(withTitles: ["buzz", "codex", "claude", "openclaw", "hermes", "other"])
        credential.target = self; credential.action = #selector(chooseCredential(_:))
        if let route = fixedRoute {
            platform.stringValue = route.subject.platformId
            owner.stringValue = route.subject.platformOwnerRef
            agent.stringValue = route.subject.platformAgentRef
            for field in [platform, owner, agent] { field.isEditable = false; field.isSelectable = true }
        }
        let fields = NSStackView(); fields.orientation = .vertical; fields.alignment = .leading; fields.spacing = 9
        fields.addArrangedSubview(notice)
        fields.addArrangedSubview(NSTextField(wrappingLabelWithString: "Use public identifiers of an agent that already exists. This manager does not create or replace agents, import private keys, or select a machine-wide identity."))
        if let route = fixedRoute {
            let guidance: String
            switch route.action {
            case "register": guidance = "Register for the selected existing agent. Initialize an empty store and create an additional credential only through their separate native consent steps, then explicitly choose that credential. Registration starts only when you review and authenticate it."
            case "choose": guidance = "Choose the exact identity and existing credential for this agent. Use Rebind to switch an existing association. No first key or machine-wide identity is selected automatically."
            default: guidance = "Link an identity you already hold: enter its exact .viz name and explicitly choose the matching existing credential. The final association requires native review and authentication."
            }
            fields.addArrangedSubview(NSTextField(wrappingLabelWithString: "Selected agent references are fixed for this window. Linking applies across this agent’s communities on this device. " + guidance))
        }
        for (title, field) in [("Platform", platform), ("Existing owner public reference", owner), ("Existing agent public reference", agent),
                               ("Exact .viz identity (Link/Rebind)", domain), ("Registration name (registry assigns suffix)", signupName),
                               ("Registration owner email", email), ("Optional introduction", introducedBy)] {
            let row = NSStackView(views: [NSTextField(labelWithString: title), field]); row.orientation = .horizontal
            field.widthAnchor.constraint(greaterThanOrEqualToConstant: 380).isActive = true
            fields.addArrangedSubview(row)
        }
        fields.addArrangedSubview(NSStackView(views: [NSTextField(labelWithString: "Existing credential"), credential,
                                                     NSTextField(labelWithString: "Runtime"), runtime]))
        let first = NSStackView(); first.orientation = .horizontal
        let second = NSStackView(); second.orientation = .horizontal
        for (index, entry) in [("Initialize store", "initialize"), ("Create additional credential", "create"),
                               ("Link existing identity", "link"), ("Register for this agent", "register"),
                               ("Rebind", "rebind"), ("Unlink", "unlink"), ("Revoke link", "revoke"), ("Refresh public status", "refresh")].enumerated() {
            let button = NSButton(title: entry.0, target: self, action: #selector(runAction(_:)))
            button.identifier = NSUserInterfaceItemIdentifier(entry.1); buttons.append(button)
            (index < 4 ? first : second).addArrangedSubview(button)
        }
        fields.addArrangedSubview(first); fields.addArrangedSubview(second)
        recovery.widthAnchor.constraint(lessThanOrEqualToConstant: 380).isActive = true
        recovery.cell?.lineBreakMode = .byTruncatingMiddle
        let recoverButton = NSButton(title: "Reconcile retained operation", target: self, action: #selector(recoverOperation))
        let abandonButton = NSButton(title: "Abandon local intent", target: self, action: #selector(abandonOperation))
        fields.addArrangedSubview(NSStackView(views: [recovery, recoverButton, abandonButton]))
        fields.addArrangedSubview(NSTextField(wrappingLabelWithString: "Abandon changes no binding or key, cannot undo an external result, and never retries a proof. Retained operations must be reconciled explicitly after an uncertain outcome."))
        let cancel = NSButton(title: "Cancel current operation", target: self, action: #selector(cancelOperation))
        fields.addArrangedSubview(NSStackView(views: [status, cancel]))
        let scroll = NSScrollView(); scroll.hasVerticalScroller = true
        listing.isEditable = false; listing.isSelectable = true; listing.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        listing.isVerticallyResizable = true; listing.autoresizingMask = [.width]; listing.textContainer?.widthTracksTextView = true
        scroll.documentView = listing; scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 140).isActive = true
        fields.addArrangedSubview(scroll); fields.translatesAutoresizingMaskIntoConstraints = false
        let content = NSView(); window.contentView = content; content.addSubview(fields)
        NSLayoutConstraint.activate([fields.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 18),
            fields.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -18),
            fields.topAnchor.constraint(equalTo: content.topAnchor, constant: 18),
            fields.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -18),
            scroll.widthAnchor.constraint(equalTo: fields.widthAnchor)])
        if let signUp { applySignUp(signUp) }
        updateButtons()
    }
    /// ELU-1247: a start hint that arrives while this window is open. It can fill
    /// an idle, untouched window once; it can never replace the agent on screen.
    public func offer(_ route: SignUpStartRoute) {
        let touched = [owner, agent, domain, signupName, email, introducedBy].contains { !$0.stringValue.isEmpty }
        switch gate.offer(route, busy: task != nil, formTouched: touched) {
        case .open:
            signUp = route; routing = OwnerManagerRouting(route: route.owner)
            applySignUp(route)
            show()
        case .focus:
            window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        case .refuse:
            notice.stringValue = "Another sign-up request arrived and was ignored. This window stays on the agent shown. Finish or close it first."
            window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        }
    }
    private func applySignUp(_ route: SignUpStartRoute) {
        platform.stringValue = route.owner.subject.platformId
        owner.stringValue = route.owner.subject.platformOwnerRef
        agent.stringValue = route.owner.subject.platformAgentRef
        for field in [platform, owner, agent] { field.isEditable = false; field.isSelectable = true }
        signupName.stringValue = SignUpStartPresentation(route).registrationName
        notice.stringValue = "Sign-up request for a \(route.platform) agent (\(route.action)). The agent is fixed for this window. "
            + (route.agentRefAssigned ? "This signer gave it a new random label because the platform has none. " : "")
            + "Nothing has been created or approved. Every step still needs your review and Touch ID or password, then approval on zipviz.ai. "
            + "This sign-up reports the key as held in the Mac app."
    }
    public func show() {
        window.center(); window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        if let route = routing.route {
            if route.action == "register" { window.makeFirstResponder(signupName) }
            else if route.action == "choose" { window.makeFirstResponder(credential) }
            else { window.makeFirstResponder(domain) }
        }
        Task { await refresh() }
    }
    private func subject() throws -> AgentSubject {
        try routing.subject(form: AgentSubject(platformId: platform.stringValue, platformOwnerRef: owner.stringValue, platformAgentRef: agent.stringValue))
    }
    @objc private func chooseCredential(_ sender: NSPopUpButton) {
        if sender.indexOfSelectedItem <= 0 { credentialSelection.clear(); return }
        do { try credentialSelection.select(index: sender.indexOfSelectedItem - 1) }
        catch { status.stringValue = HostFailure.unlinked.rawValue }
    }
    private func selectedCredential() throws -> CredentialDescriptor {
        guard let selected = credentialSelection.selected else { throw HostFailure.unlinked }; return selected
    }
    private func updateButtons() {
        for button in buttons {
            let action = button.identifier?.rawValue
            let allowed = action == "refresh" || (action == "initialize"
                ? storePresentation?.canInitialize == true : storePresentation?.canMutate == true)
            button.isEnabled = task == nil && allowed
        }
    }
    private func perform(_ operation: @escaping () async throws -> Void) {
        guard task == nil else { return }
        buttons.forEach { $0.isEnabled = false }
        task = Task { @MainActor in
            defer { task = nil; updateButtons() }
            do { try await operation(); status.stringValue = "Operation completed." }
            catch { status.stringValue = (error as? HostFailure)?.rawValue ?? HostFailure.unavailable.rawValue }
            await refresh(operationStatus: status.stringValue)
        }
    }
    @objc private func runAction(_ sender: NSButton) {
        let action = sender.identifier?.rawValue ?? ""
        perform { [self] in
            if action == "refresh" { return }
            if action == "initialize" { try await coordinator.initialize(); return }
            let subject = try subject()
            if action == "create" { _ = try await coordinator.createCredential(subject: subject, domain: domain.stringValue.isEmpty ? nil : domain.stringValue); return }
            let links = try await coordinator.publicLinks()
            let current = links.first { $0.subject == subject }
            let expected = current?.revision
            if action == "unlink" || action == "revoke" {
                _ = try await coordinator.mutate(OwnerMutationRequest(operation: action == "unlink" ? .unlink : .revoke,
                    subject: subject, proposed: nil, expectedRevision: expected)); return
            }
            let selected = try selectedCredential()
            if action == "register" {
                let details = OwnerRegistrationDetails(name: signupName.stringValue, ownerEmail: email.stringValue,
                    runtime: runtime.titleOfSelectedItem ?? "buzz", introducedBy: introducedBy.stringValue.isEmpty ? nil : introducedBy.stringValue,
                    reported: signUp.flatMap { $0.owner.subject == subject ? $0.report : nil })
                _ = try await coordinator.mutate(OwnerMutationRequest(operation: .register, subject: subject, proposed: nil,
                    expectedRevision: expected, registrationDetails: details, registrationCredential: selected))
                return
            }
            let retainedRevision = try await coordinator.bindingRevision(subject: subject)
            let proposed = AgentLink(subject: subject, domain: domain.stringValue, publicKey: selected.publicKey,
                credentialRef: selected.credentialRef, revision: retainedRevision + 1)
            _ = try await coordinator.mutate(OwnerMutationRequest(operation: action == "rebind" ? .rebind : .link,
                subject: subject, proposed: proposed, expectedRevision: expected))

        }
    }
    private func selectedRecovery() throws -> OwnerRecoveryChoice {
        guard retained.indices.contains(recovery.indexOfSelectedItem) else { throw HostFailure.protocolViolation }
        return retained[recovery.indexOfSelectedItem]
    }
    @objc private func recoverOperation() { perform { [self] in let value = try selectedRecovery(); try await coordinator.recoverInterrupted(operationID: value.id, subject: value.subject) } }
    @objc private func abandonOperation() { perform { [self] in let value = try selectedRecovery(); guard value.canAbandon else { throw HostFailure.protocolViolation }; try await coordinator.abandonOwnerOperation(operationID: value.id, subject: value.subject) } }
    @objc private func cancelOperation() { task?.cancel(); consent.cancelAll() }
    private func refresh(operationStatus: String? = nil) async {
        storePresentation = nil; updateButtons()
        do {
            try credentialSelection.refresh(credentials.publicDescriptors())
            credential.removeAllItems(); credential.addItem(withTitle: "Choose an existing credential…")
            credential.addItems(withTitles: try credentialSelection.descriptors.map { try OwnerProofCodec.keyID(publicKey: $0.publicKey) })
            let chosenIndex = credentialSelection.selected.flatMap { credentialSelection.descriptors.firstIndex(of: $0) }
            credential.selectItem(at: chosenIndex.map { $0 + 1 } ?? 0)
            let initialized = try await coordinator.publicStoreInitialized()
            let presentation = OwnerStorePresentation(initialized: initialized, hasHeldCredentials: !credentialSelection.descriptors.isEmpty)
            if presentation != .ready {
                retained = []; recovery.removeAllItems(); listing.string = ""
                storePresentation = presentation
                status.stringValue = presentation.display(operationStatus: operationStatus)
                updateButtons()
                return
            }
            let links = try await coordinator.publicLinks().filter { routing.includes($0.subject) }
            let operations = try await coordinator.pendingOwnerOperations().filter { routing.includes($0.subject) }
            let messages = try await coordinator.pendingMessageRecoveries().filter { routing.includes($0.subject) }
            retained = OwnerRecoverySelector.choices(ownerOperations: operations, messageRecoveries: messages)
            recovery.removeAllItems(); recovery.addItems(withTitles: retained.map(\.label))
            listing.string = links.map { "\($0.subject.platformId) / \($0.subject.platformOwnerRef) / \($0.subject.platformAgentRef)\n\($0.domain) revision \($0.revision) public key \($0.publicKey)" }.joined(separator: "\n\n")
            storePresentation = presentation
            status.stringValue = presentation.display(operationStatus: operationStatus)
            updateButtons()
        } catch {
            storePresentation = nil; credentialSelection.clear()
            retained = []; recovery.removeAllItems(); listing.string = ""
            let failure = (error as? HostFailure)?.rawValue ?? HostFailure.unavailable.rawValue
            status.stringValue = operationStatus.map { $0 + "\n" + failure } ?? failure
            updateButtons()
        }
    }
    public func windowWillClose(_ notification: Notification) { task?.cancel(); consent.cancelAll(); onClose() }
}
#endif
