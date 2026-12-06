// The XCTest target and unsigned Apple Swift interpreter run these same scenarios.
import Foundation
public enum OwnerScenarioFailure: Error { case assertion(String) }
private func ownerTrue(_ value: @autoclosure () throws -> Bool, _ message: String = "expected true") throws {
    guard try value() else { throw OwnerScenarioFailure.assertion(message) }
}
private func ownerFalse(_ value: @autoclosure () throws -> Bool, _ message: String = "expected false") throws {
    guard try !value() else { throw OwnerScenarioFailure.assertion(message) }
}
private func ownerEqual<T: Equatable>(_ left: @autoclosure () throws -> T, _ right: @autoclosure () throws -> T, _ message: String = "values differ") throws {
    guard try left() == right() else { throw OwnerScenarioFailure.assertion(message) }
}
private func ownerThrows<T>(_ operation: @autoclosure () throws -> T, _ message: String = "expected refusal") throws {
    do { _ = try operation() } catch { return }
    throw OwnerScenarioFailure.assertion(message)
}
private func ownerUnwrap<T>(_ value: T?) throws -> T {
    guard let value else { throw OwnerScenarioFailure.assertion("missing value") }; return value
}

import Foundation
import SignerContracts
import SignerHostCore
import SignerHostMac

private enum OwnerInterfaceScenarios {
    static func testCommandLineIsClosedAndHelpNeedsNoRuntime() throws {
        try ownerEqual(try OwnerCommand.parse([]), .manager)
        try ownerEqual(try OwnerCommand.parse(["--stdio"]), .stdio)
        try ownerEqual(try OwnerCommand.parse(["--help"]), .help)
        for args in [["--stdio", "--stdio"], ["--help", "--stdio"], ["--key"], ["--domain", "owner.example.viz"], ["--eval", "1"], ["--import-key"]] {
            try ownerThrows(try OwnerCommand.parse(args))
        }
    }

    static func testReviewShowsEntireMessageAndStableBindingWithVisibleControls() throws {
        let message = "BEGIN" + String(repeating: "long exact message 🦊 ", count: 10000) + "\u{0000}\u{061C}\u{0085}\u{2028}\u{2029}\u{202E}END"
        let subject = AgentSubject(platformId: "buzz", platformOwnerRef: "owner-public", platformAgentRef: "agent-public")
        let review = NativeOwnerReview(operationID: "operation", operation: .signMessage, subject: subject, domain: "owner.example.viz",
            publicKey: String(repeating: "a", count: 64), credentialRef: "opaque", bindingRevision: 7,
            message: message, canonical: Data("canonical public payload".utf8), expiresAt: 2000, sessionID: "session")
        let text = OwnerReviewRenderer.text(review)
        try ownerTrue(text.contains("BEGIN"))
        try ownerTrue(text.contains("END"))
        try ownerTrue(text.contains("owner.example.viz"))
        try ownerTrue(text.contains("owner-public"))
        try ownerTrue(text.contains("agent-public"))
        try ownerTrue(text.contains(String(message.utf8.count)))
        for code in ["0000", "061C", "0085", "2028", "2029", "202E"] {
            try ownerTrue(text.contains("U+" + code), code)
        }
        try ownerFalse(text.contains("\u{202E}"))
        try ownerTrue(text.contains("canonical public payload"))
    }

    static func testRegistryPolicyAcceptsOnlyFixedClosedProductionRoutes() throws {
        let request = try RegistryHTTPPolicy.request(path: "/v1/check/challenge", method: .post, body: Data("{}".utf8))
        try ownerEqual(request.url?.absoluteString, "https://api.zipviz.ai/v1/check/challenge")
        try ownerEqual(request.httpMethod, "POST")
        try ownerEqual(request.value(forHTTPHeaderField: "Content-Type"), "application/json")
        for path in ["https://evil.example/v1/check/challenge", "//evil.example/v1/check/challenge", "/v1/check/challenge?origin=evil",
                     "/v1/check/challenge#", "/v1/check/../verify", "/v1/agent/owner.example.viz/../../secret", "/v1/sign", "/v1/signup/not-a-uuid"] {
            try ownerThrows(try RegistryHTTPPolicy.request(path: path, method: .post, body: Data("{}".utf8)), path)
        }
        try ownerThrows(try RegistryHTTPPolicy.request(path: "/v1/check/challenge", method: .get, body: nil))
        try ownerThrows(try RegistryHTTPPolicy.request(path: "/v1/signup/start", method: .post, body: Data(repeating: 0, count: 4097)))
    }

    static func testLiveIdentityLookupRejectsWrongNameKeyStatusAndDuplicateMembers() async throws {
        let domain = "owner.example.viz"
        let key = String(repeating: "a", count: 64)
        let good: [String: Any] = ["domain": domain, "public_key": key, "incarnation": String(repeating: "b", count: 32),
                                  "revision": 1, "status": "registered", "identity_status": "active"]
        let http = FakeRegistryHTTP([try response(good)])
        let registry = NativeRegistryOwner(http: http, signer: FakeOwnerSeedSigner(), clock: { 1000 })
        let actualIdentity = try await registry.checkIdentity(domain: domain)
        try ownerEqual(actualIdentity, RegistryIdentity(domain: domain, publicKey: key))
        try ownerEqual(http.requests.map(\.path), ["/v1/agent/owner.example.viz"])
        for changed in [["domain": "different.example.viz"], ["public_key": "not-key"], ["status": "unregistered"], ["identity_status": "revoked"]] {
            let reply = good.merging(changed) { _, new in new }
            do {
                _ = try await NativeRegistryOwner(http: FakeRegistryHTTP([try response(reply)]), signer: FakeOwnerSeedSigner(), clock: { 1000 }).checkIdentity(domain: domain)
                throw OwnerScenarioFailure.assertion("untrusted identity was accepted")
            } catch { if let assertion = error as? OwnerScenarioFailure { throw assertion } }
        }
        let validJSON = String(decoding: try JSONSerialization.data(withJSONObject: good, options: [.sortedKeys]), as: UTF8.self)
        let duplicate = Data(validJSON.replacingOccurrences(of: "\"domain\":\"owner.example.viz\"",
            with: "\"domain\":\"owner.example.viz\",\"domain\":\"owner.example.viz\"").utf8)
        do {
            _ = try await NativeRegistryOwner(http: FakeRegistryHTTP([RegistryHTTPResponse(status: 200, body: duplicate)]), signer: FakeOwnerSeedSigner(), clock: { 1000 }).checkIdentity(domain: domain)
            throw OwnerScenarioFailure.assertion("duplicate fields were accepted")
        } catch { if let assertion = error as? OwnerScenarioFailure { throw assertion } }
    }
}

struct CapturedRegistryRequest { let path: String; let method: RegistryHTTPMethod; let body: Data? }
final class FakeRegistryHTTP: RegistryHTTP {
    var responses: [RegistryHTTPResponse]
    var requests: [CapturedRegistryRequest] = []
    init(_ responses: [RegistryHTTPResponse]) { self.responses = responses }
    func request(path: String, method: RegistryHTTPMethod, body: Data?) async throws -> RegistryHTTPResponse {
        requests.append(CapturedRegistryRequest(path: path, method: method, body: body))
        guard !responses.isEmpty else { throw HostFailure.unavailable }
        return responses.removeFirst()
    }
}
final class FakeOwnerTicket: OwnerAuthorizationTicket {
    private let review: NativeOwnerReview?
    private let now: (() -> Int64)?
    private let completion: (() -> Void)?
    private(set) var invalidated = false
    private(set) var invalidations = 0
    init(review: NativeOwnerReview? = nil, now: (() -> Int64)? = nil, completion: (() -> Void)? = nil) {
        self.review = review; self.now = now; self.completion = completion
    }
    func validate(_ review: NativeOwnerReview) throws {
        guard !invalidated, self.review == nil || self.review == review else { throw HostFailure.ownerDenied }
        if let now, now() >= review.expiresAt { throw HostFailure.ownerDenied }
    }
    func invalidate() { guard !invalidated else { return }; invalidated = true; invalidations += 1; completion?() }
}
final class FakeOwnerSeedSigner: SeedSigner, OwnerProofSigner {
    var calls = 0
    var canonicals: [Data] = []
    func signOwnerProof(credentialRef: String, expectedPublicKey: String, canonical: Data, authorization: any OwnerAuthorizationTicket) throws -> Data {
        calls += 1; canonicals.append(canonical); return Data(repeating: 1, count: 64)
    }
    func sign(credentialRef: String, expectedPublicKey: String, canonical: Data, authorization: any OwnerAuthorizationTicket) throws -> Data {
        calls += 1
        return Data(repeating: 1, count: 64)
    }
}
func response(_ value: [String: Any], status: Int = 200) throws -> RegistryHTTPResponse {
    RegistryHTTPResponse(status: status, body: try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]))
}

import Foundation
import SignerContracts
import SignerHostCore
import SignerHostMac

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
// Reuse the existing public signup fixture; the signup wire format issues only .z.viz.
// The existing public fixture name plus a synthetic server allocation suffix.
private let allocatedFixtureDomain = "fixture-agent-1234.z.viz"
private func pendingReceipt(_ domain: String = allocatedFixtureDomain) -> [String: Any] {
    ["schema_version": "1.0", "signup_id": ownerID, "state": "pending", "proposed_domain": domain,
     "user_code": "BCDF-GHJK", "approval_url": "https://zipviz.ai/approve/BCDF-GHJK",
     "expires_at_ms": ownerNow + 600000, "poll_interval_ms": 5000]
}
private func signupLive(_ domain: String = allocatedFixtureDomain) throws -> [String: Any] {
    ["schema_version": "1.0", "signup_id": ownerID, "state": "live", "domain": domain, "public_key": ownerKey,
     "incarnation": ownerIncarnation, "subject_agent_id": try OwnerProofCodec.subjectID(domain: domain, incarnation: ownerIncarnation),
     "live_at_ms": ownerNow]
}

private enum RegistryOwnerFlowScenarios {
    @MainActor static func testRegistrationEndsProofConsentAndDismissesApprovalOnEveryExit() async throws {
        for outcome in ["success", "timeout", "cancel", "error"] {
            var now = ownerNow
            let poll: [String: Any] = ["schema_version": "1.0", "signup_id": ownerID, "state": "pending",
                "proposed_domain": allocatedFixtureDomain, "expires_at_ms": ownerNow + 600000, "poll_interval_ms": 5000]
            let replies: [RegistryHTTPResponse]
            switch outcome {
            case "success": replies = [try response(pendingReceipt()), try response(signupLive()), try response(liveBody(allocatedFixtureDomain))]
            case "timeout": replies = [try response(pendingReceipt())] + (0..<10).map { _ in try! response(poll) }
            default: replies = [try response(pendingReceipt()), try response(["code": "E_SIGNUP_UNAVAILABLE"], status: 503)]
            }
            let http = FakeRegistryHTTP(replies), signer = FakeOwnerSeedSigner(), approval = FakeApproval()
            var proofPanelOpen = true
            var ticket: FakeOwnerTicket!
            var polls = 0
            let registry = NativeRegistryOwner(http: http, signer: signer, clock: { now }, approval: approval, wait: { _ in
                try ownerTrue(ticket.invalidated, "proof authorization ends before browser polling")
                try ownerFalse(proofPanelOpen, "phase-one review panel closes before browser polling")
                polls += 1; now += polls == 1 ? 50000 : 5000
                if outcome == "cancel" { throw CancellationError() }
            })
            let request = OwnerMutationRequest(operation: .register, subject: ownerSubject, proposed: nil, expectedRevision: nil,
                registrationDetails: OwnerRegistrationDetails(name: "fixture-agent", ownerEmail: "owner@example.org", runtime: "buzz"),
                registrationCredential: CredentialDescriptor(credentialRef: "existing-keychain-reference", publicKey: ownerKey))
            let prepared = try await registry.prepareMutation(request, operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
            ticket = FakeOwnerTicket(review: prepared.review, now: { now }, completion: { proofPanelOpen = false })
            now += 15000 // Native review and authentication consume part of phase one's deadline.
            do {
                let identity = try await registry.completeMutation(prepared, authorization: ticket)
                try ownerTrue(outcome == "success" && identity.domain == allocatedFixtureDomain)
            } catch {
                if let assertion = error as? OwnerScenarioFailure { throw assertion }
                try ownerTrue(outcome != "success", "browser approval can complete after the proof ticket expires")
            }
            try ownerEqual(ticket.invalidations, 1)
            try ownerEqual(approval.dismissed, [ownerID], "every polling exit dismisses its approval panel")
            try ownerTrue(approval.active.isEmpty, "no native approval panel or link entry is retained")
            try ownerEqual(signer.calls, 1)
        }
    }


    static func testExistingAgentExistingKeyLinkKeepsProofNativeAndOneUse() async throws {
        let http = FakeRegistryHTTP([try response(liveBody()), try response(issuedBody()), try response(checkedBody()), try response(liveBody())])
        let signer = FakeOwnerSeedSigner()
        let registry = NativeRegistryOwner(http: http, signer: signer, clock: { ownerNow })
        let request = OwnerMutationRequest(operation: .link, subject: ownerSubject, proposed: ownerLink(), expectedRevision: nil)
        let prepared = try await registry.prepareMutation(request, operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
        try ownerEqual(prepared.review.subject, ownerSubject)
        try ownerEqual(prepared.review.canonical, try OwnerProofCodec.check(domain: "owner.example.viz", challenge: ownerChallenge, signedAtMS: ownerNow))
        let result = try await registry.completeMutation(prepared, authorization: FakeOwnerTicket())
        try ownerEqual(result, RegistryIdentity(domain: "owner.example.viz", publicKey: ownerKey))
        try ownerEqual(signer.calls, 1)
        try ownerEqual(http.requests.map(\.path), ["/v1/agent/owner.example.viz", "/v1/check/challenge", "/v1/check/verify", "/v1/agent/owner.example.viz"])
        let nativeProof = try ownerUnwrap(http.requests[2].body)
        try ownerTrue(String(decoding: nativeProof, as: UTF8.self).contains("value_base64url"))
        // The only return is public identity metadata, never the proof.
        try ownerFalse(String(describing: result).contains("value_base64url"))
        do { _ = try await registry.completeMutation(prepared, authorization: FakeOwnerTicket()); throw OwnerScenarioFailure.assertion("proof replay") } catch { if let assertion = error as? OwnerScenarioFailure { throw assertion } }
        try ownerEqual(signer.calls, 1)
    }

    static func testRefusesForgedChallengeBeforeAnyPrivateOperation() async throws {
        for changed in [["domain": "different.example.viz"], ["audience": "evil.example"], ["challenge": "short"]] {
            let body = issuedBody().merging(changed) { _, value in value }
            let signer = FakeOwnerSeedSigner()
            let registry = NativeRegistryOwner(http: FakeRegistryHTTP([try response(liveBody()), try response(body)]), signer: signer, clock: { ownerNow })
            do {
                _ = try await registry.prepareMutation(OwnerMutationRequest(operation: .link, subject: ownerSubject, proposed: ownerLink(), expectedRevision: nil),
                    operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
                throw OwnerScenarioFailure.assertion("forged challenge")
            } catch { if let assertion = error as? OwnerScenarioFailure { throw assertion } }
            try ownerEqual(signer.calls, 0)
        }
    }

    static func testDeniedCapabilityNeverSignsAndUnknownSubmissionIsNeverRetried() async throws {
        let deniedHTTP = FakeRegistryHTTP([try response(liveBody()), try response(issuedBody())])
        let signer = FakeOwnerSeedSigner()
        let registry = NativeRegistryOwner(http: deniedHTTP, signer: signer, clock: { ownerNow })
        let request = OwnerMutationRequest(operation: .link, subject: ownerSubject, proposed: ownerLink(), expectedRevision: nil)
        let prepared = try await registry.prepareMutation(request, operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
        do { _ = try await registry.completeMutation(prepared, authorization: DeniedOwnerTicket()); throw OwnerScenarioFailure.assertion("denied") } catch { if let assertion = error as? OwnerScenarioFailure { throw assertion } }
        try ownerEqual(signer.calls, 0)
        try ownerEqual(deniedHTTP.requests.count, 2)

        let uncertainHTTP = FakeRegistryHTTP([try response(liveBody()), try response(issuedBody())])
        let uncertain = NativeRegistryOwner(http: uncertainHTTP, signer: signer, clock: { ownerNow })
        let value = try await uncertain.prepareMutation(request, operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
        do { _ = try await uncertain.completeMutation(value, authorization: FakeOwnerTicket()); throw OwnerScenarioFailure.assertion("missing result") } catch { if let assertion = error as? OwnerScenarioFailure { throw assertion } }
        try ownerEqual(uncertainHTTP.requests.filter { $0.path == "/v1/check/verify" }.count, 1)
        try ownerEqual(signer.calls, 1)
    }

    @MainActor static func testRegisterExistingAgentUsesSameCredentialAndNativeApprovalThenLiveBinding() async throws {
        let http = FakeRegistryHTTP([try response(pendingReceipt()), try response(signupLive()), try response(liveBody(allocatedFixtureDomain))])
        let signer = FakeOwnerSeedSigner()
        let approval = FakeApproval()
        let registry = NativeRegistryOwner(http: http, signer: signer, clock: { ownerNow }, approval: approval, wait: { _ in })
        let request = OwnerMutationRequest(operation: .register, subject: ownerSubject, proposed: nil, expectedRevision: nil,
            registrationDetails: OwnerRegistrationDetails(name: "fixture-agent", ownerEmail: " Owner@Example.org ", runtime: "buzz"),
            registrationCredential: CredentialDescriptor(credentialRef: "existing-keychain-reference", publicKey: ownerKey))
        let prepared = try await registry.prepareMutation(request, operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
        try ownerEqual(prepared.review.domain, nil, "A requested signup name is not an allocated identity")
        try ownerTrue(prepared.review.message?.contains("owner@example.org") == true)
        try ownerTrue(prepared.review.message?.contains("fixture-agent") == true)
        let identity = try await registry.completeMutation(prepared, authorization: FakeOwnerTicket())
        try ownerEqual(identity.domain, allocatedFixtureDomain)
        try ownerEqual(identity.publicKey, ownerKey)
        try ownerEqual(approval.values.count, 1)
        try ownerEqual(approval.values[0].approvalURL.absoluteString, "https://zipviz.ai/approve/BCDF-GHJK")
        try ownerEqual(http.requests.filter { $0.path == "/v1/signup/start" }.count, 1)
        try ownerEqual(signer.calls, 1)
    }

    static func testRejectsApprovalOriginAndRecoversOnlyKnownSignupWithoutNewProof() async throws {
        var invalid = pendingReceipt(); invalid["approval_url"] = "https://evil.example/approve/BCDF-GHJK"
        let signer = FakeOwnerSeedSigner()
        let badHTTP = FakeRegistryHTTP([try response(invalid)])
        let registry = NativeRegistryOwner(http: badHTTP, signer: signer, clock: { ownerNow }, wait: { _ in })
        let request = OwnerMutationRequest(operation: .register, subject: ownerSubject, proposed: nil, expectedRevision: nil,
            registrationDetails: OwnerRegistrationDetails(name: "fixture-agent", ownerEmail: "owner@example.org", runtime: "buzz"),
            registrationCredential: CredentialDescriptor(credentialRef: "existing-keychain-reference", publicKey: ownerKey))
        let prepared = try await registry.prepareMutation(request, operationID: ownerID, sessionID: "session", expiresAt: ownerNow + 60000)
        do { _ = try await registry.completeMutation(prepared, authorization: FakeOwnerTicket()); throw OwnerScenarioFailure.assertion("wrong approval origin") } catch { if let assertion = error as? OwnerScenarioFailure { throw assertion } }

        let recoverHTTP = FakeRegistryHTTP([try response(signupLive()), try response(liveBody(allocatedFixtureDomain))])
        let recover = NativeRegistryOwner(http: recoverHTTP, signer: signer, clock: { ownerNow })
        let retained = ProtectedOwnerOperation(id: ownerID, sessionID: "old-session", operation: .register, subject: ownerSubject,
            proposed: nil, previous: nil, expiresAt: ownerNow - 1, credentialRef: "existing-keychain-reference",
            registrationCredential: CredentialDescriptor(credentialRef: "existing-keychain-reference", publicKey: ownerKey))
        let result = try await recover.recoverMutation(retained)
        try ownerEqual(result.domain, allocatedFixtureDomain)
        try ownerEqual(recoverHTTP.requests.map(\.method), [.get, .get])
        try ownerEqual(signer.calls, 1) // Only the original request signed.
    }
}

private final class DeniedOwnerTicket: OwnerAuthorizationTicket {
    func validate(_ review: NativeOwnerReview) throws { throw HostFailure.ownerDenied }
    func invalidate() {}
}
@MainActor private final class FakeApproval: RegistryApprovalPresenting {
    var values: [NativeRegistrationApproval] = []
    var active: Set<String> = []
    var dismissed: [String] = []
    func show(_ approval: NativeRegistrationApproval) { values.append(approval); active.insert(approval.signupID) }
    func dismiss(signupID: String) { active.remove(signupID); dismissed.append(signupID) }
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
private enum OwnerConsentBoundaryScenarios {
    @MainActor static func testReviewDenialDoesNotAuthenticate() async throws {
        let presenter = FakeReviewPresenter()
        let authentication = FakeOwnerAuthentication()
        let owner = MacOwnerConsent(presenter: presenter, authentication: authentication)
        let review = NativeOwnerReview(operationID: ownerID, operation: .link, subject: ownerSubject, domain: "owner.example.viz",
            publicKey: ownerKey, credentialRef: "existing-keychain-reference", bindingRevision: 0, expiresAt: ownerNow + 60000, sessionID: "session")
        do { _ = try await owner.reviewAndAuthenticate(review); throw OwnerScenarioFailure.assertion("owner denial") } catch { if let assertion = error as? OwnerScenarioFailure { throw assertion } }
        try ownerEqual(authentication.calls, 0)
        try ownerEqual(presenter.seen, [review])
        presenter.allow = true
        _ = try await owner.reviewAndAuthenticate(review)
        _ = try await owner.reviewAndAuthenticate(review)
        try ownerEqual(authentication.calls, 2) // No authentication caching between operations.
    }
}

private enum OwnerTransportScenarios {
    static func testRegistryNeverUsesHTTPOrClientCertificateCredentials() throws {
        try ownerEqual(RegistryHTTPPolicy.challengeDisposition(authenticationMethod: NSURLAuthenticationMethodServerTrust), .performDefaultHandling)
        for method in [NSURLAuthenticationMethodHTTPBasic, NSURLAuthenticationMethodHTTPDigest, NSURLAuthenticationMethodNTLM,
                       NSURLAuthenticationMethodNegotiate, NSURLAuthenticationMethodClientCertificate, NSURLAuthenticationMethodDefault] {
            try ownerEqual(RegistryHTTPPolicy.challengeDisposition(authenticationMethod: method), .cancelAuthenticationChallenge)
        }
    }


    @MainActor static func testRegistrationReviewCompletionCannotCloseAssociationReview() throws {
        let first = NativeOwnerReview(operationID: ownerID, operation: .register, subject: ownerSubject, domain: nil,
            publicKey: ownerKey, credentialRef: "existing-keychain-reference", bindingRevision: 0,
            expiresAt: ownerNow + 60000, sessionID: "session")
        let second = NativeOwnerReview(operationID: ownerID, operation: .link, subject: ownerSubject, domain: allocatedFixtureDomain,
            publicKey: ownerKey, credentialRef: "existing-keychain-reference", bindingRevision: 0,
            expiresAt: ownerNow + 120000, sessionID: "session")
        let phases = OwnerReviewPhases()
        try ownerTrue(phases.begin(first))
        try ownerTrue(phases.begin(second))
        try ownerFalse(phases.finish(first), "completion from the signup proof cannot close the allocated-identity review")
        try ownerTrue(phases.isActive(second))
        try ownerTrue(phases.finish(second))
    }


    static func testEOFAndOverloadRemainResponsiveWhileEightReviewsAreBlocked() throws {
        let limit = SignerPolicy.maxPending
        var completions: [() -> Void] = []
        var reads = 0
        var closes = 0
        try OwnerStdioReader.run(read: {
            reads += 1
            return reads == 1 ? Data(String(repeating: "{}\n", count: limit).utf8) : nil
        }, dispatch: { _, finished in completions.append(finished) }, onClose: { closes += 1 })
        try ownerEqual(completions.count, limit)
        try ownerEqual(reads, 2, "EOF must be observed while every admitted review is still blocked")
        try ownerEqual(closes, 1)
        // The dispatcher never completed any of the eight requests above.
        var overloadDispatches = 0
        var overloadCloses = 0
        var overloadReads = 0
        do {
            try OwnerStdioReader.run(read: {
                overloadReads += 1
                return overloadReads == 1 ? Data(String(repeating: "{}\n", count: limit + 1).utf8) : nil
            },
                dispatch: { _, _ in overloadDispatches += 1 }, onClose: { overloadCloses += 1 })
            throw OwnerScenarioFailure.assertion("overload must close instead of blocking stdin")
        } catch { if let assertion = error as? OwnerScenarioFailure { throw assertion } }
        try ownerEqual(overloadDispatches, limit, "the ninth frame cannot spawn another pending task")
        try ownerEqual(overloadCloses, 1)
    }

    static func testCommittingMessageIsSelectableAlongsideOwnerIntents() throws {
        let message = PublicMessageRecovery(id: ownerID, subject: ownerSubject, domain: "owner.example.viz", publicKey: ownerKey,
            bindingRevision: 3, canonicalDigest: String(repeating: "a", count: 64), messageBytes: 12, expiresAt: ownerNow, phase: .committing)
        let choices = OwnerRecoverySelector.choices(ownerOperations: [], messageRecoveries: [message])
        try ownerEqual(choices.count, 1)
        try ownerEqual(choices[0].id, ownerID)
        try ownerEqual(choices[0].subject, ownerSubject)
        try ownerTrue(choices[0].label.contains("message"))
        try ownerTrue(choices[0].label.contains("owner.example.viz"))
        try ownerFalse(choices[0].canAbandon, "uncertain message records use explicit reconciliation")
        let creation = ProtectedOwnerOperation(id: ownerID, sessionID: "native-session", operation: .createCredential,
            subject: ownerSubject, proposed: nil, previous: nil, expiresAt: ownerNow, credentialRef: ownerID)
        let combined = OwnerRecoverySelector.choices(ownerOperations: [creation], messageRecoveries: [message])
        try ownerEqual(combined.count, 2)
        try ownerTrue(combined[0].canAbandon, "the coordinator, not UI metadata, authenticates and checks private key absence")
        try ownerEqual(combined[0].id, ownerID)
    }
}

@MainActor public enum OwnerScenarios {
    public static func commandLine() async throws { try OwnerInterfaceScenarios.testCommandLineIsClosedAndHelpNeedsNoRuntime() }
    public static func fullReview() async throws { try OwnerInterfaceScenarios.testReviewShowsEntireMessageAndStableBindingWithVisibleControls() }
    public static func fixedRoutes() async throws { try OwnerInterfaceScenarios.testRegistryPolicyAcceptsOnlyFixedClosedProductionRoutes() }
    public static func identityValidation() async throws { try await OwnerInterfaceScenarios.testLiveIdentityLookupRejectsWrongNameKeyStatusAndDuplicateMembers() }
    public static func existingKeyLink() async throws { try await RegistryOwnerFlowScenarios.testExistingAgentExistingKeyLinkKeepsProofNativeAndOneUse() }
    public static func forgedChallenge() async throws { try await RegistryOwnerFlowScenarios.testRefusesForgedChallengeBeforeAnyPrivateOperation() }
    public static func denialAndNoRetry() async throws { try await RegistryOwnerFlowScenarios.testDeniedCapabilityNeverSignsAndUnknownSubmissionIsNeverRetried() }
    public static func registration() async throws { try await RegistryOwnerFlowScenarios.testRegisterExistingAgentUsesSameCredentialAndNativeApprovalThenLiveBinding() }
    public static func recoveryAndOrigin() async throws { try await RegistryOwnerFlowScenarios.testRejectsApprovalOriginAndRecoversOnlyKnownSignupWithoutNewProof() }
    public static func freshConsent() async throws { try await OwnerConsentBoundaryScenarios.testReviewDenialDoesNotAuthenticate() }
    public static func stdioEOF() async throws { try OwnerTransportScenarios.testEOFAndOverloadRemainResponsiveWhileEightReviewsAreBlocked() }
    public static func messageRecoverySelection() async throws { try OwnerTransportScenarios.testCommittingMessageIsSelectableAlongsideOwnerIntents() }
    public static func reviewPhaseIsolation() async throws { try OwnerTransportScenarios.testRegistrationReviewCompletionCannotCloseAssociationReview() }
    public static func registryCredentialIsolation() async throws { try OwnerTransportScenarios.testRegistryNeverUsesHTTPOrClientCertificateCredentials() }
    public static func registrationPresentationLifecycle() async throws { try await RegistryOwnerFlowScenarios.testRegistrationEndsProofConsentAndDismissesApprovalOnEveryExit() }
    public static func run() async throws -> Int {
        try await commandLine()
        try await fullReview()
        try await fixedRoutes()
        try await identityValidation()
        try await existingKeyLink()
        try await forgedChallenge()
        try await denialAndNoRetry()
        try await registration()
        try await recoveryAndOrigin()
        try await freshConsent()
        try await stdioEOF()
        try await messageRecoverySelection()
        try await reviewPhaseIsolation()
        try await registryCredentialIsolation()
        try await registrationPresentationLifecycle()
        return 15
    }
}
