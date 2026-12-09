import CryptoKit
import Foundation
import SignerContracts
import SignerHostCore
import SignerHostMac

// ELU-1247. Registry-side checks for a hinted registration, with the in-memory
// fakes above: no Keychain, network or app. Synthetic public values only.
public enum SignUpStartScenarios {
    private static let now: Int64 = 1796529600000
    private static let id = "22222222-2222-4222-8222-222222222222"
    private static let key = String(repeating: "c", count: 64)

    private static func request(subject: AgentSubject, report: SignUpReport?) -> OwnerMutationRequest {
        OwnerMutationRequest(operation: .register, subject: subject, proposed: nil, expectedRevision: nil,
            registrationDetails: OwnerRegistrationDetails(name: "fixture", ownerEmail: "owner@example.org", runtime: "other", reported: report),
            registrationCredential: CredentialDescriptor(credentialRef: "signer-made-reference", publicKey: key))
    }
    private static func check(_ condition: Bool, _ message: String) throws {
        guard condition else { throw OwnerScenarioFailure.assertion(message) }
    }

    /// A denied native review (Touch ID or password refused) signs nothing and sends nothing.
    public static func deniedReviewNeverSignsOrSubmits(subject: AgentSubject, report: SignUpReport) async throws {
        let http = FakeRegistryHTTP([]), signer = FakeOwnerSeedSigner()
        let registry = NativeRegistryOwner(http: http, signer: signer, clock: { now })
        let prepared = try await registry.prepareMutation(request(subject: subject, report: report), operationID: id,
                                                          sessionID: "session", expiresAt: now + 60000)
        try check(prepared.review.subject == subject, "the review shows the hinted agent")
        try check(prepared.review.message?.contains("mac-app") == true, "the review shows the reported custody")
        try check(prepared.review.message?.contains(report.platform) == true, "the review shows the platform")
        do {
            _ = try await registry.completeMutation(prepared, authorization: RefusedReviewTicket())
            throw OwnerScenarioFailure.assertion("a refused review completed a registration")
        } catch let failure as OwnerScenarioFailure { throw failure } catch {}
        try check(signer.calls == 0, "a refused review signed")
        try check(http.requests.isEmpty, "a refused review reached the registry")
    }

    /// The three AskFields ride in the request and inside the signed bound digest.
    public static func reportedAskFieldsAreSignedAndSent(subject: AgentSubject, report: SignUpReport) async throws {
        let http = FakeRegistryHTTP([try response(["code": "E_SIGNUP_UNAVAILABLE"], status: 503)]), signer = FakeOwnerSeedSigner()
        let registry = NativeRegistryOwner(http: http, signer: signer, clock: { now }, wait: { _ in })
        let prepared = try await registry.prepareMutation(request(subject: subject, report: report), operationID: id,
                                                          sessionID: "session", expiresAt: now + 60000)
        do { _ = try await registry.completeMutation(prepared, authorization: FakeOwnerTicket()) } catch {}
        try check(signer.calls == 1, "signed once")
        try check(http.requests.map(\.path) == ["/v1/signup/start"], "one sign-up request")
        let body = try JSONSerialization.jsonObject(with: http.requests[0].body ?? Data()) as? [String: Any] ?? [:]
        try check(Set(body.keys) == ["proof", "name", "owner_email", "runtime", "introduced_by", "platform", "platform_ref", "custody_reported"],
                  "request carries exactly today's fields plus the three AskFields")
        try check(body["custody_reported"] as? String == "mac-app", "custody is mac-app")
        try check(body["platform"] as? String == report.platform, "platform sent")
        let ref = body["platform_ref"] as? [String: Any] ?? [:]
        try check(Set(ref.keys) == ["kind", "value"] && ref["kind"] as? String == report.platformRef.kind
                  && ref["value"] as? String == report.platformRef.value, "platform reference sent")
        let bound = "{\"custody_reported\":\"mac-app\",\"introduced_by\":null,\"owner_email\":\"owner@example.org\",\"platform\":\""
            + report.platform + "\",\"platform_ref\":{\"kind\":\"" + report.platformRef.kind + "\",\"value\":\"" + report.platformRef.value
            + "\"},\"runtime\":\"other\"}"
        let digest = SHA256.hash(data: Data(bound.utf8)).map { String(format: "%02x", $0) }.joined()
        let proof = body["proof"] as? [String: Any] ?? [:]
        try check(proof["bound_digest"] as? String == digest, "the new key signs the AskFields through bound_digest")
        try check(signer.canonicals.first == prepared.review.canonical, "the signed bytes are the reviewed bytes")

        // Without a report the request is today's exact shape.
        let plainHTTP = FakeRegistryHTTP([try response(["code": "E_SIGNUP_UNAVAILABLE"], status: 503)])
        let plain = NativeRegistryOwner(http: plainHTTP, signer: FakeOwnerSeedSigner(), clock: { now }, wait: { _ in })
        let plainPrepared = try await plain.prepareMutation(request(subject: subject, report: nil), operationID: id,
                                                            sessionID: "session", expiresAt: now + 60000)
        do { _ = try await plain.completeMutation(plainPrepared, authorization: FakeOwnerTicket()) } catch {}
        let plainBody = try JSONSerialization.jsonObject(with: plainHTTP.requests[0].body ?? Data()) as? [String: Any] ?? [:]
        try check(Set(plainBody.keys) == ["proof", "name", "owner_email", "runtime", "introduced_by"], "no report means today's shape")
    }

    public static func invalidReportIsRefusedBeforeSigning(report: SignUpReport) async throws {
        let http = FakeRegistryHTTP([]), signer = FakeOwnerSeedSigner()
        let registry = NativeRegistryOwner(http: http, signer: signer, clock: { now })
        let subject = AgentSubject(platformId: "band", platformOwnerRef: "(none)", platformAgentRef: "agent-1")
        do {
            _ = try await registry.prepareMutation(request(subject: subject, report: report), operationID: id,
                                                   sessionID: "session", expiresAt: now + 60000)
            throw OwnerScenarioFailure.assertion("an invalid report was accepted")
        } catch let failure as OwnerScenarioFailure { throw failure } catch {}
        try check(signer.calls == 0 && http.requests.isEmpty, "an invalid report reached signing or the registry")
    }
}

private final class RefusedReviewTicket: OwnerAuthorizationTicket {
    func validate(_ review: NativeOwnerReview) throws { throw HostFailure.ownerDenied }
    func invalidate() {}
}
