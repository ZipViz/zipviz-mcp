import Foundation
import XCTest
import SignerContracts
import SignerHostCore
@testable import SignerHostMac

private let ownerNow: Int64 = 1796529600000
private let ownerID = "11111111-1111-4111-8111-111111111111"
private let ownerKey = String(repeating: "a", count: 64)
private let ownerChallenge = String(repeating: "A", count: 43)
private let ownerIncarnation = String(repeating: "b", count: 32)
private let ownerSubject = AgentSubject(platformId: "buzz", platformOwnerRef: "existing-owner", platformAgentRef: "existing-agent")
private func ownerLink(_ domain: String = "owner.example.viz") -> AgentLink {
    AgentLink(subject: ownerSubject, domain: domain, publicKey: ownerKey, credentialRef: "existing-keychain-reference", revision: 1)
}
private func liveBody(_ domain: String = "owner.example.viz") -> [String: Any] {
    ["domain": domain, "public_key": ownerKey, "incarnation": ownerIncarnation,
     "revision": 1, "status": "registered", "identity_status": "active"]
}
private func issuedBody() -> [String: Any] {
    ["v": 1, "domain": "owner.example.viz", "audience": "api.zipviz.ai", "challenge": ownerChallenge,
     "expires_at_ms": ownerNow + 60000, "signing": ["domain": "ZipViz check v1", "schema_version": "1.0", "type": "zipviz.check.response"]]
}
private func checkedBody() throws -> [String: Any] {
    let date = ISO8601DateFormatter(); date.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let timestamp = date.string(from: Date(timeIntervalSince1970: Double(ownerNow) / 1000))
    return ["v": 1, "verified": true, "domain": "owner.example.viz", "key_fingerprint": try OwnerProofCodec.keyID(publicKey: ownerKey),
            "signature_valid": true, "challenge": ownerChallenge, "signed_at": timestamp, "verified_at": timestamp]
}
private func pendingReceipt(_ domain: String = "example.z.viz") -> [String: Any] {
    ["schema_version": "1.0", "signup_id": ownerID, "state": "pending", "proposed_domain": domain,
     "user_code": "BCDF-GHJK", "approval_url": "https://zipviz.ai/approve/BCDF-GHJK",
     "expires_at_ms": ownerNow + 600000, "poll_interval_ms": 5000]
}
private func signupLive(_ domain: String = "example.z.viz") throws -> [String: Any] {
    ["schema_version": "1.0", "signup_id": ownerID, "state": "live", "domain": domain, "public_key": ownerKey,
     "incarnation": ownerIncarnation, "subject_agent_id": try OwnerProofCodec.subjectID(domain: domain, incarnation: ownerIncarnation),
     "live_at_ms": ownerNow]
}

final class RegistryOwnerFlowTests: XCTestCase {
    func testExistingAgentExistingKeyLinkKeepsProofNativeAndOneUse() async throws {
        let http = FakeRegistryHTTP([try response(liveBody()), try response(issuedBody()), try response(checkedBody()), try response(liveBody())])
        let signer = FakeOwnerSeedSigner()
        let registry = NativeRegistryOwner(http: http, signer: signer, clock: { ownerNow })
        let request = OwnerMutationRequest(operation: .link, subject: ownerSubject, proposed: ownerLink(), expectedRevision: nil)
        let prepared = try await registry.prepareMutation(request, operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
        XCTAssertEqual(prepared.review.subject, ownerSubject)
        XCTAssertEqual(prepared.review.canonical, try OwnerProofCodec.check(domain: "owner.example.viz", challenge: ownerChallenge, signedAtMS: ownerNow))
        let result = try await registry.completeMutation(prepared, authorization: FakeOwnerTicket())
        XCTAssertEqual(result, RegistryIdentity(domain: "owner.example.viz", publicKey: ownerKey))
        XCTAssertEqual(signer.calls, 1)
        XCTAssertEqual(http.requests.map(\.path), ["/v1/agent/owner.example.viz", "/v1/check/challenge", "/v1/check/verify", "/v1/agent/owner.example.viz"])
        let nativeProof = try XCTUnwrap(http.requests[2].body)
        XCTAssertTrue(String(decoding: nativeProof, as: UTF8.self).contains("value_base64url"))
        // The only return is public identity metadata, never the proof.
        XCTAssertFalse(String(describing: result).contains("value_base64url"))
        do { _ = try await registry.completeMutation(prepared, authorization: FakeOwnerTicket()); XCTFail("proof replay") } catch {}
        XCTAssertEqual(signer.calls, 1)
    }

    func testRefusesForgedChallengeBeforeAnyPrivateOperation() async throws {
        for changed in [["domain": "different.example.viz"], ["audience": "evil.example"], ["challenge": "short"]] {
            let body = issuedBody().merging(changed) { _, value in value }
            let signer = FakeOwnerSeedSigner()
            let registry = NativeRegistryOwner(http: FakeRegistryHTTP([try response(liveBody()), try response(body)]), signer: signer, clock: { ownerNow })
            do {
                _ = try await registry.prepareMutation(OwnerMutationRequest(operation: .link, subject: ownerSubject, proposed: ownerLink(), expectedRevision: nil),
                    operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
                XCTFail("forged challenge")
            } catch {}
            XCTAssertEqual(signer.calls, 0)
        }
    }

    func testDeniedCapabilityNeverSignsAndUnknownSubmissionIsNeverRetried() async throws {
        let deniedHTTP = FakeRegistryHTTP([try response(liveBody()), try response(issuedBody())])
        let signer = FakeOwnerSeedSigner()
        let registry = NativeRegistryOwner(http: deniedHTTP, signer: signer, clock: { ownerNow })
        let request = OwnerMutationRequest(operation: .link, subject: ownerSubject, proposed: ownerLink(), expectedRevision: nil)
        let prepared = try await registry.prepareMutation(request, operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
        do { _ = try await registry.completeMutation(prepared, authorization: DeniedOwnerTicket()); XCTFail("denied") } catch {}
        XCTAssertEqual(signer.calls, 0)
        XCTAssertEqual(deniedHTTP.requests.count, 2)

        let uncertainHTTP = FakeRegistryHTTP([try response(liveBody()), try response(issuedBody())])
        let uncertain = NativeRegistryOwner(http: uncertainHTTP, signer: signer, clock: { ownerNow })
        let value = try await uncertain.prepareMutation(request, operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
        do { _ = try await uncertain.completeMutation(value, authorization: FakeOwnerTicket()); XCTFail("missing result") } catch {}
        XCTAssertEqual(uncertainHTTP.requests.filter { $0.path == "/v1/check/verify" }.count, 1)
        XCTAssertEqual(signer.calls, 1)
    }

    @MainActor func testRegisterExistingAgentUsesSameCredentialAndNativeApprovalThenLiveBinding() async throws {
        let http = FakeRegistryHTTP([try response(pendingReceipt()), try response(signupLive()), try response(liveBody("example.z.viz"))])
        let signer = FakeOwnerSeedSigner()
        let approval = FakeApproval()
        let registry = NativeRegistryOwner(http: http, signer: signer, clock: { ownerNow }, approval: approval, wait: { _ in })
        let request = OwnerMutationRequest(operation: .register, subject: ownerSubject, proposed: ownerLink("example.z.viz"), expectedRevision: nil,
            registrationDetails: OwnerRegistrationDetails(name: "example", ownerEmail: " Owner@Example.org ", runtime: "buzz"))
        let prepared = try await registry.prepareMutation(request, operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
        XCTAssertTrue(prepared.review.message?.contains("owner@example.org") == true)
        XCTAssertTrue(prepared.review.message?.contains("example") == true)
        let identity = try await registry.completeMutation(prepared, authorization: FakeOwnerTicket())
        XCTAssertEqual(identity.domain, "example.z.viz")
        XCTAssertEqual(identity.publicKey, ownerKey)
        XCTAssertEqual(approval.values.count, 1)
        XCTAssertEqual(approval.values[0].approvalURL.absoluteString, "https://zipviz.ai/approve/BCDF-GHJK")
        XCTAssertEqual(http.requests.filter { $0.path == "/v1/signup/start" }.count, 1)
        XCTAssertEqual(signer.calls, 1)
    }

    func testRejectsApprovalOriginAndRecoversOnlyKnownSignupWithoutNewProof() async throws {
        var invalid = pendingReceipt(); invalid["approval_url"] = "https://evil.example/approve/BCDF-GHJK"
        let signer = FakeOwnerSeedSigner()
        let badHTTP = FakeRegistryHTTP([try response(invalid)])
        let registry = NativeRegistryOwner(http: badHTTP, signer: signer, clock: { ownerNow }, wait: { _ in })
        let request = OwnerMutationRequest(operation: .register, subject: ownerSubject, proposed: ownerLink("example.z.viz"), expectedRevision: nil,
            registrationDetails: OwnerRegistrationDetails(name: "example", ownerEmail: "owner@example.org", runtime: "buzz"))
        let prepared = try await registry.prepareMutation(request, operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
        do { _ = try await registry.completeMutation(prepared, authorization: FakeOwnerTicket()); XCTFail("wrong approval origin") } catch {}

        let recoverHTTP = FakeRegistryHTTP([try response(signupLive()), try response(liveBody("example.z.viz"))])
        let recover = NativeRegistryOwner(http: recoverHTTP, signer: signer, clock: { ownerNow })
        let retained = ProtectedOwnerOperation(id: ownerID, sessionID: "old-session", operation: .register, subject: ownerSubject,
            proposed: ownerLink("example.z.viz"), previous: nil, expiresAt: ownerNow - 1, credentialRef: "existing-keychain-reference")
        let result = try await recover.recoverMutation(retained, authorization: FakeOwnerTicket())
        XCTAssertEqual(result.domain, "example.z.viz")
        XCTAssertEqual(recoverHTTP.requests.map(\.method), [.get, .get])
        XCTAssertEqual(signer.calls, 1) // Only the original request signed.
    }
}

private final class DeniedOwnerTicket: OwnerAuthorizationTicket {
    func validate(_ review: NativeOwnerReview) throws { throw HostFailure.ownerDenied }
    func invalidate() {}
}
@MainActor private final class FakeApproval: RegistryApprovalPresenting {
    var values: [NativeRegistrationApproval] = []
    func show(_ approval: NativeRegistrationApproval) { values.append(approval) }
}
@MainActor private final class FakeReviewPresenter: OwnerReviewPresenting {
    var allow = false
    var seen: [NativeOwnerReview] = []
    func present(_ review: NativeOwnerReview) async -> Bool { seen.append(review); return allow }
    func finish(operationID: String) {}
    func cancel(operationID: String) {}
    func cancelAll() {}
}
@MainActor private final class FakeOwnerAuthentication: OwnerAuthenticating {
    var calls = 0
    func authenticate(_ review: NativeOwnerReview) async throws -> any OwnerAuthorizationTicket { calls += 1; return FakeOwnerTicket() }
    func cancel(operationID: String) {}
    func cancelAll() {}
}
final class OwnerConsentBoundaryTests: XCTestCase {
    @MainActor func testReviewDenialDoesNotAuthenticate() async throws {
        let presenter = FakeReviewPresenter()
        let authentication = FakeOwnerAuthentication()
        let owner = MacOwnerConsent(presenter: presenter, authentication: authentication)
        let review = NativeOwnerReview(operationID: ownerID, operation: .link, subject: ownerSubject, domain: "owner.example.viz",
            publicKey: ownerKey, credentialRef: "existing-keychain-reference", bindingRevision: 0, expiresAt: ownerNow + 60000, sessionID: "session")
        do { _ = try await owner.reviewAndAuthenticate(review); XCTFail("owner denial") } catch {}
        XCTAssertEqual(authentication.calls, 0)
        XCTAssertEqual(presenter.seen, [review])
        presenter.allow = true
        _ = try await owner.reviewAndAuthenticate(review)
        _ = try await owner.reviewAndAuthenticate(review)
        XCTAssertEqual(authentication.calls, 2) // No authentication caching between operations.
    }
}
