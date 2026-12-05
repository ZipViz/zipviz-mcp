import Foundation
import XCTest
@testable import SignerContracts

private final class FakeOwner: OwnerAuthenticator {
    var reviews: [OwnerReview] = []
    var allow = true
    func reviewAndAuthenticate(_ review: OwnerReview) throws -> Bool {
        reviews.append(review)
        return allow
    }
}

final class PolicyTests: XCTestCase {
    let alice = AgentSubject(platformId: "buzz", platformOwnerRef: "owner", platformAgentRef: "alice")
    let bob = AgentSubject(platformId: "buzz", platformOwnerRef: "owner", platformAgentRef: "bob")
    func link(_ subject: AgentSubject, _ domain: String = "fixture.smc.viz") -> AgentLink {
        AgentLink(subject: subject, domain: domain, publicKey: String(repeating: "a", count: 64),
                  credentialRef: "opaque-credential", revision: 1)
    }
    func testReadOnlyStatusAndListingNeverAuthenticate() throws {
        let owner = FakeOwner()
        let model = NativePolicyModel(owner: owner, initialLinks: [link(alice)])
        XCTAssertEqual(model.publicLinks().count, 1)
        XCTAssertEqual(model.publicStatus(alice)?.domain, "fixture.smc.viz")
        XCTAssertEqual(owner.reviews.count, 0)
    }
    func testEveryStateMutationNeedsFreshNativeReviewAndAuthentication() throws {
        let owner = FakeOwner()
        let model = NativePolicyModel(owner: owner)
        try model.mutate(.link, proposed: link(alice), expectedRevision: nil)
        try model.mutate(.register, proposed: link(bob, "second.smc.viz"), expectedRevision: nil)
        try model.mutate(.rebind, proposed: link(alice, "new.smc.viz"), expectedRevision: 1)
        try model.mutate(.unlink, proposed: link(bob), expectedRevision: 1)
        XCTAssertEqual(owner.reviews.map(\.operation), ["link", "register", "rebind", "unlink"])
        owner.allow = false
        XCTAssertThrowsError(try model.mutate(.unlink, proposed: link(alice), expectedRevision: 2))
        XCTAssertEqual(model.publicStatus(alice)?.domain, "new.smc.viz")
    }
    func testPrepareOnlyReturnsReadyAndCommitConsumesAfterRevalidation() throws {
        let owner = FakeOwner()
        let model = NativePolicyModel(owner: owner, initialLinks: [link(alice)])
        let ready = try model.prepare(subject: alice, message: "exact\u{202E}\nmessage", timestamp: "2026-12-05T07:00:00Z",
                                      expectedDomain: nil, requester: "principal-a", now: 1000)
        XCTAssertEqual(owner.reviews.last?.message, "exact\u{202E}\nmessage")
        XCTAssertEqual(owner.reviews.last?.messageBytes, Data("exact\u{202E}\nmessage".utf8).count)
        XCTAssertTrue(owner.reviews.last!.visibleMessage.contains("<U+202E>"))
        XCTAssertEqual(model.authorizedCount, 0)
        let authorized = try model.commit(pendingId: ready.pendingId, subject: alice, requester: "principal-a", now: 1001)
        XCTAssertEqual(authorized.domain, "fixture.smc.viz")
        XCTAssertEqual(model.authorizedCount, 1)
        XCTAssertThrowsError(try model.commit(pendingId: ready.pendingId, subject: alice, requester: "principal-a", now: 1001))
    }
    func testAgentAndRequesterIsolationCancelAndExpiry() throws {
        let model = NativePolicyModel(owner: FakeOwner(), initialLinks: [link(alice), link(bob, "second.smc.viz")])
        let first = try model.prepare(subject: alice, message: "hello", timestamp: "2026-12-05T07:00:00Z",
                                      expectedDomain: nil, requester: "principal-a", now: 1000)
        XCTAssertThrowsError(try model.commit(pendingId: first.pendingId, subject: bob, requester: "principal-a", now: 1001))
        XCTAssertThrowsError(try model.commit(pendingId: first.pendingId, subject: alice, requester: "principal-b", now: 1001))
        try model.cancel(pendingId: first.pendingId, subject: alice, requester: "principal-a")
        XCTAssertThrowsError(try model.commit(pendingId: first.pendingId, subject: alice, requester: "principal-a", now: 1001))
        let next = try model.prepare(subject: bob, message: "hello", timestamp: "2026-12-05T07:00:00Z",
                                     expectedDomain: nil, requester: "principal-a", now: 1000)
        XCTAssertThrowsError(try model.commit(pendingId: next.pendingId, subject: bob, requester: "principal-a", now: next.expiresAt))
        XCTAssertEqual(model.authorizedCount, 0)
    }
    func testBindingMutationInvalidatesPendingAndRevisionCAS() throws {
        let owner = FakeOwner()
        let model = NativePolicyModel(owner: owner, initialLinks: [link(alice)])
        let ready = try model.prepare(subject: alice, message: "hello", timestamp: "2026-12-05T07:00:00Z",
                                      expectedDomain: nil, requester: "principal", now: 1000)
        XCTAssertThrowsError(try model.mutate(.rebind, proposed: link(alice, "next.smc.viz"), expectedRevision: 0))
        try model.mutate(.rebind, proposed: link(alice, "next.smc.viz"), expectedRevision: 1)
        XCTAssertThrowsError(try model.commit(pendingId: ready.pendingId, subject: alice, requester: "principal", now: 1001))
        XCTAssertEqual(model.publicStatus(alice)?.revision, 2)
        XCTAssertEqual(model.publicStatus(alice)?.credentialRef, "opaque-credential")
    }
    func testUnlinkedDeniedAndWrongDomainNeverCreatePendingOrSign() throws {
        let owner = FakeOwner()
        let model = NativePolicyModel(owner: owner, initialLinks: [link(alice)])
        XCTAssertThrowsError(try model.prepare(subject: bob, message: "hello", timestamp: "2026-12-05T07:00:00Z",
                                               expectedDomain: nil, requester: "principal", now: 1000))
        XCTAssertThrowsError(try model.prepare(subject: alice, message: "hello", timestamp: "2026-12-05T07:00:00Z",
                                               expectedDomain: "other.smc.viz", requester: "principal", now: 1000))
        owner.allow = false
        XCTAssertThrowsError(try model.prepare(subject: alice, message: "hello", timestamp: "2026-12-05T07:00:00Z",
                                               expectedDomain: nil, requester: "principal", now: 1000))
        XCTAssertEqual(model.pendingCount, 0)
        XCTAssertEqual(model.authorizedCount, 0)
    }
    func testPrivateKeyCustodyPolicyHasNoPromptForPublicReads() throws {
        let policy = try KeychainCustodyPolicy(teamID: "ABCDEFGHIJ")
        XCTAssertEqual(policy.accessGroup, "ABCDEFGHIJ.ai.zipviz.signer")
        XCTAssertTrue(policy.dataProtectionKeychain)
        XCTAssertEqual(policy.accessibility, "WhenUnlockedThisDeviceOnly")
        XCTAssertTrue(policy.seedRequiresUserPresence)
        XCTAssertFalse(policy.publicReadRequiresUserPresence)
        XCTAssertTrue(policy.mutationRequiresReviewAndLAContext)
        XCTAssertThrowsError(try KeychainCustodyPolicy(teamID: ""))
    }
}
