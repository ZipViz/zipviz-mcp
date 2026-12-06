import CryptoKit
import Foundation
import LocalAuthentication
import SignerHostCore

enum MacAuthorizationScope { case sign, createCredential, stateMutation }

/// Only trusted native UI in this module constructs a ticket after full review
/// and fresh authentication. No protocol field, agent Boolean or setting can do so.
final class MacOwnerAuthorizationTicket: OwnerAuthorizationTicket {
    let operationID: String
    let scope: MacAuthorizationScope
    let credentialRef: String?
    let expectedPublicKey: String?
    let canonicalDigest: String?
    let bindingRevision: Int?
    let expiresAtMilliseconds: Int64
    let sessionID: String
    private let operation: OwnerOperation?
    private let reviewedOperation: NativeOwnerReview?
    private let context: any MacAuthenticationContext
    private let lock = NSLock()
    private var secretClaimed = false
    private var stateClaimed = false
    private var invalidated = false
    private var completion: (() -> Void)?

    convenience init(review: NativeOwnerReview, context: LAContext) {
        let scope: MacAuthorizationScope = review.operation == .signMessage ? .sign :
            (review.operation == .createCredential ? .createCredential : .stateMutation)
        self.init(operationID: review.operationID, scope: scope, credentialRef: review.credentialRef,
                  expectedPublicKey: review.publicKey, canonicalDigest: review.canonicalDigest,
                  bindingRevision: review.bindingRevision, expiresAtMilliseconds: review.expiresAt,
                  sessionID: review.sessionID, authenticationContext: SystemAuthenticationContext(context),
                  operation: review.operation, reviewedOperation: review)
    }
    convenience init(operationID: String, scope: MacAuthorizationScope, credentialRef: String?, expectedPublicKey: String?,
                     canonicalDigest: String?, bindingRevision: Int?, expiresAtMilliseconds: Int64, sessionID: String,
                     context: LAContext) {
        self.init(operationID: operationID, scope: scope, credentialRef: credentialRef, expectedPublicKey: expectedPublicKey,
                  canonicalDigest: canonicalDigest, bindingRevision: bindingRevision, expiresAtMilliseconds: expiresAtMilliseconds,
                  sessionID: sessionID, authenticationContext: SystemAuthenticationContext(context))
    }
    init(operationID: String, scope: MacAuthorizationScope, credentialRef: String?, expectedPublicKey: String?,
         canonicalDigest: String?, bindingRevision: Int?, expiresAtMilliseconds: Int64, sessionID: String,
         authenticationContext: any MacAuthenticationContext, operation: OwnerOperation? = nil,
         reviewedOperation: NativeOwnerReview? = nil) {
        self.operationID = operationID; self.scope = scope; self.credentialRef = credentialRef
        self.expectedPublicKey = expectedPublicKey; self.canonicalDigest = canonicalDigest
        self.bindingRevision = bindingRevision; self.expiresAtMilliseconds = expiresAtMilliseconds
        self.sessionID = sessionID; self.context = authenticationContext
        self.reviewedOperation = reviewedOperation
        self.operation = operation ?? (scope == .sign ? .signMessage : scope == .createCredential ? .createCredential : nil)
    }
    func validate(_ review: NativeOwnerReview) throws {
        lock.lock(); defer { lock.unlock() }
        guard !invalidated, reviewedOperation == review,
              Int64(Date().timeIntervalSince1970 * 1000) < expiresAtMilliseconds else {
            throw HostFailure.ownerDenied
        }
    }
    func setCompletion(_ value: @escaping () -> Void) {
        lock.lock()
        if invalidated { lock.unlock(); value(); return }
        if completion == nil { completion = value; lock.unlock() }
        else { lock.unlock(); value() }
    }
    func invalidate() {
        lock.lock()
        if invalidated { lock.unlock(); return }
        invalidated = true
        let value = completion; completion = nil
        lock.unlock()
        context.invalidate()
        value?()
    }
    deinit { invalidate() }
    private func claim(credential: String?, publicKey: String?, canonical: Data?, now: Int64,
                       requiredScope: MacAuthorizationScope, ownerProof: Bool = false) throws -> AnyObject {
        lock.lock(); defer { lock.unlock() }
        guard !invalidated, !secretClaimed else { throw HostFailure.cancelled }
        guard now < expiresAtMilliseconds else { throw HostFailure.timeout }
        guard scope == requiredScope else { throw HostFailure.ownerDenied }
        if ownerProof {
            guard operation == .link || operation == .register || operation == .rebind else { throw HostFailure.ownerDenied }
        }
        if let canonical {
            let digest = SHA256.hash(data: canonical).map { String(format: "%02x", $0) }.joined()
            guard credentialRef == credential, expectedPublicKey == publicKey,
                  canonicalDigest == digest else { throw HostFailure.ownerDenied }
        }
        secretClaimed = true
        context.interactionNotAllowed = true
        return context.secItemValue
    }
    func claimSigning(credential: String, publicKey: String, canonical: Data, now: Int64, ownerProof: Bool = false) throws -> AnyObject {
        try claim(credential: credential, publicKey: publicKey, canonical: canonical, now: now,
                  requiredScope: ownerProof ? .stateMutation : .sign, ownerProof: ownerProof)
    }
    func claimCreation(operationID: String, now: Int64) throws -> AnyObject {
        guard self.operationID == operationID else { throw HostFailure.ownerDenied }
        return try claim(credential: nil, publicKey: nil, canonical: nil, now: now, requiredScope: .createCredential)
    }
    func claimStateMutation(review: NativeOwnerReview, now: Int64) throws {
        lock.lock(); defer { lock.unlock() }
        guard !invalidated, !stateClaimed, scope == .stateMutation, now < expiresAtMilliseconds,
              operationID == review.operationID, operation == review.operation, sessionID == review.sessionID,
              bindingRevision == review.bindingRevision, canonicalDigest == review.canonicalDigest,
              credentialRef == review.credentialRef, expectedPublicKey == review.publicKey else { throw HostFailure.ownerDenied }
        stateClaimed = true
    }
    func finishSecretAccess() { context.invalidate() }
}
