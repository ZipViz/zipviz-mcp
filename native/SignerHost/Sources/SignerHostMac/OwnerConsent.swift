import Foundation
import SignerHostCore
import SignerContracts

public enum OwnerReviewRenderer {
    public static func visible(_ value: String) -> String {
        value.unicodeScalars.map { scalar in
            let code = scalar.value
            if code < 0x20 || (0x7f...0x9f).contains(code) || code == 0x061c || code == 0x200b ||
                (0x200c...0x200f).contains(code) || (0x2028...0x202e).contains(code) ||
                (0x2060...0x2069).contains(code) || code == 0xfeff {
                return String(format: "[U+%04X]", code)
            }
            return String(scalar)
        }.joined()
    }
    public static func text(_ review: NativeOwnerReview) -> String {
        var lines = [
            "Operation: " + visible(review.operation.rawValue),
            "Operation ID: " + visible(review.operationID),
            "Identity: " + visible(review.domain ?? "(no identity selected)"),
            "Binding revision: " + String(review.bindingRevision),
            "Session: " + visible(review.sessionID),
            "Expires at (epoch milliseconds): " + String(review.expiresAt)
        ]
        if let subject = review.subject {
            lines += ["Platform: " + visible(subject.platformId), "Owner reference: " + visible(subject.platformOwnerRef),
                      "Existing agent reference: " + visible(subject.platformAgentRef)]
        }
        if let key = review.publicKey {
            lines.append("Public key: " + visible(key))
            #if canImport(CryptoKit)
            if let fingerprint = try? OwnerProofCodec.keyID(publicKey: key) { lines.append("Public fingerprint: " + fingerprint) }
            #endif
        }
        if let previous = review.previousDomain { lines.append("Previous identity: " + visible(previous)) }
        if let previous = review.previousPublicKey { lines.append("Previous public key: " + visible(previous)) }
        if let message = review.message {
            lines += ["", "Exact message UTF-8 byte count: " + String(message.utf8.count),
                      "Exact message (controls and direction markers shown explicitly):", visible(message)]
        }
        if let canonical = review.canonical {
            lines += ["", "Canonical payload UTF-8 byte count: " + String(canonical.count),
                      "Canonical payload:", visible(String(decoding: canonical, as: UTF8.self))]
        }
        if let digest = review.canonicalDigest { lines.append("Payload SHA-256: " + visible(digest)) }
        if review.operation == .nostrLink || review.operation == .nostrRevoke {
            // ELU-1252: say plainly what the .viz half does, and only claim what this Mac checked.
            // The Buzz half's BIP-340 signature is checked by the registry, not here.
            lines += ["", review.operation == .nostrLink
                ? "This signs the .viz half of a public proof that this Buzz agent's key and this name belong together. The Buzz half came from the plugin. This Mac checked its statement, author and event ID; the registry checks its signature together with the .viz signature before anything is linked."
                : "This signs the .viz half of revoking that public proof. A revoked link never comes back; linking again needs a new proof."]
        }
        lines += ["", "Review applies only to this immutable operation. It does not replace this agent or another credential."]
        return lines.joined(separator: "\n")
    }
}

/// UI phase bookkeeping only; the native authorization ticket remains authority.
@MainActor public final class OwnerReviewPhases {
    private var current: [String: NativeOwnerReview] = [:]
    public init() {}
    public func begin(_ review: NativeOwnerReview) -> Bool {
        guard current[review.operationID] != review else { return false }
        current[review.operationID] = review; return true
    }
    public func isActive(_ review: NativeOwnerReview) -> Bool { current[review.operationID] == review }
    @discardableResult public func finish(_ review: NativeOwnerReview) -> Bool {
        guard isActive(review) else { return false }
        current.removeValue(forKey: review.operationID); return true
    }
    public func clear() { current.removeAll() }
}

@MainActor public protocol OwnerReviewPresenting: AnyObject {
    func present(_ review: NativeOwnerReview) async -> Bool
    func finish(operationID: String)
    func cancel(operationID: String)
    func cancelAll()
}
@MainActor public protocol OwnerAuthenticating: AnyObject {
    func authenticate(_ review: NativeOwnerReview) async throws -> any OwnerAuthorizationTicket
    func cancel(operationID: String)
    func cancelAll()
}

/// This composition accepts UI/authentication providers for unit tests. Production
/// always uses the native presenter and a fresh LocalAuthentication context.
public final class MacOwnerConsent: OwnerConsent {
    private let presenter: any OwnerReviewPresenting
    private let authentication: any OwnerAuthenticating
    public init(presenter: any OwnerReviewPresenting, authentication: any OwnerAuthenticating) {
        self.presenter = presenter; self.authentication = authentication
    }
    public func reviewAndAuthenticate(_ review: NativeOwnerReview) async throws -> any OwnerAuthorizationTicket {
        try await withTaskCancellationHandler(operation: {
            try Task.checkCancellation()
            guard await presenter.present(review) else {
                await presenter.finish(operationID: review.operationID); throw HostFailure.ownerDenied
            }
            try Task.checkCancellation()
            do { return try await authentication.authenticate(review) }
            catch { await presenter.finish(operationID: review.operationID); throw error }
        }, onCancel: {
            Task { @MainActor in self.presenter.cancel(operationID: review.operationID); self.authentication.cancel(operationID: review.operationID) }
        })
    }
    @MainActor public func cancelAll() { presenter.cancelAll(); authentication.cancelAll() }
}

#if os(macOS)
import AppKit
import LocalAuthentication

@MainActor public final class AppKitOwnerReviewPresenter: OwnerReviewPresenting {
    private var panels: [String: ReviewPanel] = [:]
    private let phases = OwnerReviewPhases()
    var onCancellation: ((String) -> Void)?
    func isActive(review: NativeOwnerReview) -> Bool { phases.isActive(review) }
    public init() {}
    public func present(_ review: NativeOwnerReview) async -> Bool {
        if let previous = panels[review.operationID] {
            guard previous.review != review else { return false }
            finish(review: previous.review)
        }
        guard phases.begin(review) else { return false }
        return await withCheckedContinuation { continuation in
            let panel = ReviewPanel(review: review, completion: { continuation.resume(returning: $0) }, cancelled: { [weak self] in
                guard self?.phases.finish(review) == true else { return }
                self?.panels.removeValue(forKey: review.operationID)
                self?.onCancellation?(review.operationID)
            })
            panels[review.operationID] = panel
            panel.show()
        }
    }
    func finish(review: NativeOwnerReview) {
        guard phases.finish(review) else { return }
        panels.removeValue(forKey: review.operationID)?.finish()
    }
    public func finish(operationID: String) { if let review = panels[operationID]?.review { finish(review: review) } }
    public func cancel(operationID: String) { onCancellation?(operationID); finish(operationID: operationID) }
    public func cancelAll() {
        let current = panels.values; panels.removeAll(); phases.clear()
        for panel in current { panel.finish() }
    }
}

@MainActor private final class ReviewPanel: NSObject, NSWindowDelegate {
    let review: NativeOwnerReview
    private let panel: NSPanel
    private var completion: ((Bool) -> Void)?
    private let cancelled: () -> Void
    private let reviewButton: NSButton
    private let cancelButton: NSButton
    init(review: NativeOwnerReview, completion: @escaping (Bool) -> Void, cancelled: @escaping () -> Void) {
        self.review = review; self.completion = completion; self.cancelled = cancelled
        panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 760, height: 600),
                        styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
        panel.title = "Review ZipViz operation"
        reviewButton = NSButton(title: "Review and authenticate", target: nil, action: nil)
        cancelButton = NSButton(title: "Cancel", target: nil, action: nil)
        super.init()
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true; scroll.hasHorizontalScroller = false
        let text = NSTextView()
        text.isEditable = false; text.isSelectable = true
        text.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        text.string = OwnerReviewRenderer.text(review)
        text.minSize = NSSize(width: 0, height: 0); text.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        text.isVerticallyResizable = true; text.isHorizontallyResizable = false
        text.autoresizingMask = [.width]
        text.textContainer?.widthTracksTextView = true
        scroll.documentView = text
        reviewButton.target = self; reviewButton.action = #selector(accept)
        cancelButton.target = self; cancelButton.action = #selector(cancel)
        let buttons = NSStackView(views: [cancelButton, reviewButton]); buttons.orientation = .horizontal; buttons.alignment = .centerY
        let stack = NSStackView(views: [scroll, buttons]); stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        let content = NSView(); panel.contentView = content; content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 16),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -16),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 16),
            stack.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -16),
            scroll.widthAnchor.constraint(equalTo: stack.widthAnchor),
            scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 200)
        ])
        panel.delegate = self; panel.isReleasedWhenClosed = false
    }
    func show() { panel.center(); NSApp.activate(ignoringOtherApps: true); panel.makeKeyAndOrderFront(nil) }
    @objc private func accept() {
        reviewButton.isEnabled = false
        reviewButton.title = "Awaiting authenticated operation"
        let callback = completion; completion = nil; callback?(true)
        // Keep the complete immutable review visible until the native ticket ends.
    }
    @objc private func cancel() { cancelled(); finish() }
    func windowShouldClose(_ sender: NSWindow) -> Bool { cancelled(); finish(); return false }
    func finish() {
        let callback = completion; completion = nil; callback?(false)
        panel.orderOut(nil); panel.close()
    }
}

@MainActor public final class MacOwnerAuthentication: OwnerAuthenticating {
    private var contexts: [String: LAContext] = [:]
    private final class WeakTicket {
        weak var value: MacOwnerAuthorizationTicket?
        init(_ value: MacOwnerAuthorizationTicket) { self.value = value }
    }
    private var tickets: [String: WeakTicket] = [:]
    private weak var presenter: AppKitOwnerReviewPresenter?
    public init(presenter: AppKitOwnerReviewPresenter) {
        self.presenter = presenter
        presenter.onCancellation = { [weak self] id in self?.cancel(operationID: id) }
    }
    public func authenticate(_ review: NativeOwnerReview) async throws -> any OwnerAuthorizationTicket {
        guard presenter?.isActive(review: review) == true else { throw HostFailure.cancelled }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedCancelTitle = "Cancel"
        contexts[review.operationID] = context
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            contexts.removeValue(forKey: review.operationID); context.invalidate(); throw HostFailure.ownerDenied
        }
        do {
            guard try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Authenticate the ZipViz operation you reviewed") else {
                throw HostFailure.ownerDenied
            }
            try Task.checkCancellation()
            let operationID = review.operationID
            // Cleanup is attached before this native capability is published.
            let ticket = MacOwnerAuthorizationTicket(review: review, context: context, completion: { [weak self, context] in
                await MainActor.run {
                    if self?.contexts[operationID] === context {
                        self?.contexts.removeValue(forKey: operationID)
                        self?.tickets.removeValue(forKey: operationID)
                    }
                    self?.presenter?.finish(review: review)
                }
            })
            tickets[operationID] = WeakTicket(ticket)
            return ticket
        } catch {
            contexts.removeValue(forKey: review.operationID); context.invalidate()
            throw error is CancellationError ? HostFailure.cancelled : HostFailure.ownerDenied
        }
    }
    public func cancel(operationID: String) {
        tickets.removeValue(forKey: operationID)?.value?.invalidate()
        contexts.removeValue(forKey: operationID)?.invalidate()
    }
    public func cancelAll() { for id in Array(contexts.keys) { cancel(operationID: id) } }
}
#endif
