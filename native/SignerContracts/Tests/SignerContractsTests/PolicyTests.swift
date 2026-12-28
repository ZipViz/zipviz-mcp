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
    let now: Int64 = 1796454000000
    func stamp(_ offset: Int64 = 0) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: Date(timeIntervalSince1970: Double(now + offset) / 1000))
    }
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
        let ready = try model.prepare(subject: alice, message: "exact\u{202E}\nmessage", timestamp: "2026-12-05T07:00:00.000Z",
                                      expectedDomain: nil, requester: "principal-a", now: now)
        XCTAssertEqual(owner.reviews.last?.message, "exact\u{202E}\nmessage")
        XCTAssertEqual(owner.reviews.last?.messageBytes, Data("exact\u{202E}\nmessage".utf8).count)
        XCTAssertTrue(owner.reviews.last!.visibleMessage.contains("<U+202E>"))
        XCTAssertEqual(model.authorizedCount, 0)
        let authorized = try model.commit(pendingId: ready.pendingId, subject: alice, requester: "principal-a", now: now + 1)
        XCTAssertEqual(authorized.domain, "fixture.smc.viz")
        XCTAssertEqual(model.authorizedCount, 1)
        XCTAssertThrowsError(try model.commit(pendingId: ready.pendingId, subject: alice, requester: "principal-a", now: now + 1))
    }
    func testAgentAndRequesterIsolationCancelAndExpiry() throws {
        let model = NativePolicyModel(owner: FakeOwner(), initialLinks: [link(alice), link(bob, "second.smc.viz")])
        let first = try model.prepare(subject: alice, message: "hello", timestamp: "2026-12-05T07:00:00.000Z",
                                      expectedDomain: nil, requester: "principal-a", now: now)
        XCTAssertThrowsError(try model.commit(pendingId: first.pendingId, subject: bob, requester: "principal-a", now: now + 1))
        XCTAssertThrowsError(try model.commit(pendingId: first.pendingId, subject: alice, requester: "principal-b", now: now + 1))
        try model.cancel(pendingId: first.pendingId, subject: alice, requester: "principal-a")
        XCTAssertThrowsError(try model.commit(pendingId: first.pendingId, subject: alice, requester: "principal-a", now: now + 1))
        let next = try model.prepare(subject: bob, message: "hello", timestamp: "2026-12-05T07:00:00.000Z",
                                     expectedDomain: nil, requester: "principal-a", now: now)
        XCTAssertThrowsError(try model.commit(pendingId: next.pendingId, subject: bob, requester: "principal-a", now: next.expiresAt))
        XCTAssertEqual(model.authorizedCount, 0)
    }
    func testBindingMutationInvalidatesPendingAndRevisionCAS() throws {
        let owner = FakeOwner()
        let model = NativePolicyModel(owner: owner, initialLinks: [link(alice)])
        let ready = try model.prepare(subject: alice, message: "hello", timestamp: "2026-12-05T07:00:00.000Z",
                                      expectedDomain: nil, requester: "principal", now: now)
        XCTAssertThrowsError(try model.mutate(.rebind, proposed: link(alice, "next.smc.viz"), expectedRevision: 0))
        try model.mutate(.rebind, proposed: link(alice, "next.smc.viz"), expectedRevision: 1)
        XCTAssertThrowsError(try model.commit(pendingId: ready.pendingId, subject: alice, requester: "principal", now: now + 1))
        XCTAssertEqual(model.publicStatus(alice)?.revision, 2)
        XCTAssertEqual(model.publicStatus(alice)?.credentialRef, "opaque-credential")
    }
    func testUnlinkedDeniedAndWrongDomainNeverCreatePendingOrSign() throws {
        let owner = FakeOwner()
        let model = NativePolicyModel(owner: owner, initialLinks: [link(alice)])
        XCTAssertThrowsError(try model.prepare(subject: bob, message: "hello", timestamp: "2026-12-05T07:00:00.000Z",
                                               expectedDomain: nil, requester: "principal", now: now))
        XCTAssertThrowsError(try model.prepare(subject: alice, message: "hello", timestamp: "2026-12-05T07:00:00.000Z",
                                               expectedDomain: "other.example.viz", requester: "principal", now: now))
        owner.allow = false
        XCTAssertThrowsError(try model.prepare(subject: alice, message: "hello", timestamp: "2026-12-05T07:00:00.000Z",
                                               expectedDomain: nil, requester: "principal", now: now))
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

    func testLiveTimestampAndMessageBoundsRejectBeforeOwnerOrStateChanges() throws {
        let owner = FakeOwner()
        let model = NativePolicyModel(owner: owner, initialLinks: [link(alice, "fixture.example.viz")])
        _ = try model.prepare(subject: alice, message: "valid", timestamp: stamp(), expectedDomain: nil, requester: "principal", now: now)
        let invalid = [stamp(-300001), stamp(300001), "2026-12-05T07:00:00Z",
                       "2026-12-05T07:00:00.000+00:00", "2026-02-30T07:00:00.000Z", "not-a-time"]
        for timestamp in invalid {
            XCTAssertThrowsError(try model.prepare(subject: alice, message: "invalid", timestamp: timestamp,
                                                   expectedDomain: nil, requester: "principal", now: now))
            XCTAssertEqual(owner.reviews.count, 1)
            XCTAssertEqual(model.pendingCount, 1)
        }
        XCTAssertThrowsError(try model.prepare(subject: alice, message: String(repeating: "😀", count: 262145), timestamp: stamp(),
                                               expectedDomain: nil, requester: "principal", now: now))
        XCTAssertEqual(owner.reviews.count, 1)
        XCTAssertEqual(model.pendingCount, 1)
        for edge in [-300000, 300000] {
            let edgeModel = NativePolicyModel(owner: FakeOwner(), initialLinks: [link(alice, "fixture.example.viz")])
            XCTAssertNoThrow(try edgeModel.prepare(subject: alice, message: "edge", timestamp: stamp(Int64(edge)),
                                                  expectedDomain: nil, requester: "principal", now: now))
        }
        let maxModel = NativePolicyModel(owner: FakeOwner(), initialLinks: [link(alice, "fixture.example.viz")])
        XCTAssertNoThrow(try maxModel.prepare(subject: alice, message: String(repeating: "😀", count: 262144), timestamp: stamp(),
                                             expectedDomain: nil, requester: "principal", now: now))
    }

    func testEightPendingCapAndExpiryReclaimBeforeOwnerAuthentication() throws {
        let owner = FakeOwner()
        let model = NativePolicyModel(owner: owner, initialLinks: [link(alice, "fixture.example.viz")])
        for _ in 0..<8 {
            _ = try model.prepare(subject: alice, message: "bounded", timestamp: stamp(), expectedDomain: nil, requester: "principal", now: now)
        }
        XCTAssertEqual(owner.reviews.count, 8)
        XCTAssertEqual(model.pendingCount, 8)
        XCTAssertThrowsError(try model.prepare(subject: alice, message: "ninth", timestamp: stamp(), expectedDomain: nil, requester: "principal", now: now))
        XCTAssertEqual(owner.reviews.count, 8)
        XCTAssertEqual(model.pendingCount, 8)
        // Invalid input must not even sweep expired state.
        XCTAssertThrowsError(try model.prepare(subject: alice, message: "invalid", timestamp: "bad", expectedDomain: nil, requester: "principal", now: now + 60000))
        XCTAssertEqual(model.pendingCount, 8)
        _ = try model.prepare(subject: alice, message: "reclaimed", timestamp: stamp(60000), expectedDomain: nil, requester: "principal", now: now + 60000)
        XCTAssertEqual(model.pendingCount, 1)
        XCTAssertEqual(owner.reviews.count, 9)
    }

    func testCommitRechecksLiveClockSkewWithoutRetry() throws {
        let model = NativePolicyModel(owner: FakeOwner(), initialLinks: [link(alice, "fixture.example.viz")])
        let ready = try model.prepare(subject: alice, message: "near edge", timestamp: stamp(-300000),
                                      expectedDomain: nil, requester: "principal", now: now)
        XCTAssertThrowsError(try model.commit(pendingId: ready.pendingId, subject: alice, requester: "principal", now: now + 1))
        XCTAssertThrowsError(try model.commit(pendingId: ready.pendingId, subject: alice, requester: "principal", now: now + 1))
        XCTAssertEqual(model.authorizedCount, 0)
    }

    func testInvalidProposedLinksNeverReachOwnerAuthentication() throws {
        let owner = FakeOwner()
        let model = NativePolicyModel(owner: owner)
        let cases: [(String, String, String)] = [
            ("not-a-domain", String(repeating: "a", count: 64), "opaque"),
            ("UPPER.example.viz", String(repeating: "a", count: 64), "opaque"),
            ("fixture.example.viz", String(repeating: "A", count: 64), "opaque"),
            ("fixture.example.viz", "bad", "opaque"),
            ("fixture.example.viz", String(repeating: "a", count: 64), ""),
            ("fixture.example.viz", String(repeating: "a", count: 64), String(repeating: "a", count: 513))
        ]
        for (domain, publicKey, credentialRef) in cases {
            let proposed = AgentLink(subject: alice, domain: domain, publicKey: publicKey, credentialRef: credentialRef, revision: 1)
            XCTAssertThrowsError(try model.mutate(.link, proposed: proposed, expectedRevision: nil))
            XCTAssertEqual(owner.reviews.count, 0)
            XCTAssertTrue(model.publicLinks().isEmpty)
        }
    }

    func testSubjectsRejectControlsAndBidiOnDirectModelCalls() throws {
        let owner = FakeOwner()
        let forbidden: [UInt32] = Array(0...0x1f) + Array(0x7f...0x9f) + [0x061c, 0x200e, 0x200f] + Array(0x2028...0x202e) + Array(0x2066...0x2069)
        for scalar in forbidden {
            let injected = "name" + String(UnicodeScalar(scalar)!) + "suffix"
            for subject in [AgentSubject(platformId: "buzz", platformOwnerRef: injected, platformAgentRef: "agent"),
                            AgentSubject(platformId: "buzz", platformOwnerRef: "owner", platformAgentRef: injected)] {
                let proposed = link(subject, "fixture.example.viz")
                let model = NativePolicyModel(owner: owner, initialLinks: [proposed])
                XCTAssertThrowsError(try model.prepare(subject: subject, message: "hello", timestamp: stamp(),
                                                       expectedDomain: nil, requester: "principal", now: now))
                XCTAssertThrowsError(try model.mutate(.rebind, proposed: proposed, expectedRevision: 1))
                XCTAssertEqual(model.pendingCount, 0)
            }
        }
        XCTAssertTrue(owner.reviews.isEmpty)
    }

    func testCompleteReviewEscapesEveryControlWithoutChangingMessageBytes() throws {
        let owner = FakeOwner()
        let model = NativePolicyModel(owner: owner, initialLinks: [link(alice, "fixture.example.viz")])
        let message = "café😀" + String(UnicodeScalar(0x85)!) + String(UnicodeScalar(0x061c)!) + String(UnicodeScalar(0x2028)!) + String(UnicodeScalar(0x2029)!)
        _ = try model.prepare(subject: alice, message: message, timestamp: stamp(), expectedDomain: nil, requester: "principal", now: now)
        XCTAssertEqual(owner.reviews.last?.message, message)
        XCTAssertEqual(owner.reviews.last?.messageBytes, message.utf8.count)
        XCTAssertEqual(owner.reviews.last?.visibleMessage, "café😀<U+0085><U+061C><U+2028><U+2029>")
    }

    func testSubjectControlsAtBothEndsRemainInvalid() throws {
        for injected in ["\nname", "name\n", "\rname", "name\r", "\u{202E}name", "name\u{202E}"] {
            for subject in [AgentSubject(platformId: "buzz", platformOwnerRef: injected, platformAgentRef: "agent"),
                            AgentSubject(platformId: "buzz", platformOwnerRef: "owner", platformAgentRef: injected)] {
                let owner = FakeOwner()
                let proposed = link(subject, "fixture.example.viz")
                let model = NativePolicyModel(owner: owner, initialLinks: [proposed])
                XCTAssertThrowsError(try model.prepare(subject: subject, message: "hello", timestamp: stamp(), expectedDomain: nil, requester: "principal", now: now))
                XCTAssertThrowsError(try model.mutate(.rebind, proposed: proposed, expectedRevision: 1))
                XCTAssertTrue(owner.reviews.isEmpty)
            }
        }
    }

}
