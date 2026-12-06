import Foundation
import CryptoKit
import SignerContracts
import SignerHostCore
@testable import SignerHostMac

/// Actual native ticket policy with a fake authentication context and clock.
public func runTicketClockChecks() async throws -> Int {
    final class Clock { var now: Int64 = 1000 }
    let clock = Clock(), context = FakeAuthenticationContext()
    let subject = AgentSubject(platformId: "buzz", platformOwnerRef: "owner", platformAgentRef: "agent")
    let canonical = Data("public proof bytes".utf8)
    let digest = SHA256.hash(data: canonical).map { String(format: "%02x", $0) }.joined()
    let review = NativeOwnerReview(operationID: "operation", operation: .register, subject: subject, domain: nil,
        publicKey: String(repeating: "a", count: 64), credentialRef: "credential", bindingRevision: 0,
        canonical: canonical, canonicalDigest: digest, expiresAt: 2000, sessionID: "session")
    let ticket = MacOwnerAuthorizationTicket(operationID: review.operationID, scope: .stateMutation,
        credentialRef: review.credentialRef, expectedPublicKey: review.publicKey, canonicalDigest: digest,
        bindingRevision: 0, expiresAtMilliseconds: review.expiresAt, sessionID: review.sessionID,
        authenticationContext: context, operation: .register, reviewedOperation: review, now: { clock.now })
    var checks = 0
    func check(_ value: Bool, _ label: String) throws { guard value else { throw NSError(domain: "Ticket clock: " + label, code: 1) }; checks += 1 }
    clock.now = 1999
    try ticket.validate(review); checks += 1
    clock.now = 2000
    do { try ticket.validate(review); throw NSError(domain: "expired ticket passed", code: 2) }
    catch let failure as HostFailure { try check(failure == .ownerDenied, "native validation uses injected expiry clock") }
    do {
        _ = try ticket.claimSigning(credential: "credential", publicKey: review.publicKey!, canonical: canonical, now: clock.now, ownerProof: true)
        throw NSError(domain: "expired proof claimed a key", code: 2)
    } catch let failure as HostFailure { try check(failure == .timeout, "expiry still blocks private proof access") }
    let freshReview = NativeOwnerReview(operationID: review.operationID, operation: .link, subject: subject, domain: "owner.example.viz",
        publicKey: review.publicKey, credentialRef: review.credentialRef, bindingRevision: 0, expiresAt: 3000, sessionID: "session")
    let fresh = MacOwnerAuthorizationTicket(operationID: freshReview.operationID, scope: .stateMutation,
        credentialRef: freshReview.credentialRef, expectedPublicKey: freshReview.publicKey, canonicalDigest: nil,
        bindingRevision: 0, expiresAtMilliseconds: freshReview.expiresAt, sessionID: freshReview.sessionID,
        authenticationContext: FakeAuthenticationContext(), operation: .link, reviewedOperation: freshReview, now: { clock.now })
    try fresh.validate(freshReview); checks += 1
    var completions = 0
    ticket.setAsyncCompletion { await Task.yield(); completions += 1 }
    async let first: Void = ticket.invalidateAndDismiss()
    async let second: Void = ticket.invalidateAndDismiss()
    _ = await (first, second)
    try check(completions == 1 && context.invalidations == 1, "concurrent termination awaits exactly one context and UI cleanup")
    await ticket.invalidateAndDismiss()
    try check(completions == 1 && context.invalidations == 1, "termination remains idempotent")
    fresh.invalidate()
    return checks
}
