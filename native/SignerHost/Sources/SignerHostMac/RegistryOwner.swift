import Foundation
import CoreFoundation
import SignerContracts
import SignerHostCore

public struct NativeRegistrationApproval {
    public let signupID: String
    public let domain: String
    public let userCode: String
    public let approvalURL: URL
    public let expiresAt: Int64
}
@MainActor public protocol RegistryApprovalPresenting: AnyObject {
    func show(_ approval: NativeRegistrationApproval)
    func dismiss(signupID: String)
}

private enum RegistryValue {
    static func exact(_ object: [String: Any], _ keys: [String]) -> Bool { Set(object.keys) == Set(keys) }
    static func integer(_ value: Any?) -> Int64? {
        guard let value = value as? NSNumber, CFGetTypeID(value) != CFBooleanGetTypeID(),
              value.doubleValue.isFinite, value.doubleValue.rounded() == value.doubleValue,
              value.doubleValue >= 0, value.doubleValue <= 9007199254740991 else { return nil }
        return value.int64Value
    }
    static func bool(_ value: Any?, _ expected: Bool) -> Bool {
        guard let value = value as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID() else { return false }
        return value.boolValue == expected
    }
    static func domain(_ value: String) -> Bool { schemaPropertyMatches(value, definition: "Prepare", property: "expectedDomain") }
    static func matches(_ value: String, _ pattern: String) -> Bool {
        guard let range = value.range(of: pattern, options: .regularExpression) else { return false }
        return range == (value.startIndex..<value.endIndex)
    }
    static func timestamp(_ ms: Int64) -> String {
        let formatter = ISO8601DateFormatter(); formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: Date(timeIntervalSince1970: Double(ms) / 1000))
    }
}
private final class RegistryPreparation: OwnerRegistryPreparation {
    let review: NativeOwnerReview
    let instanceID: UUID
    let request: OwnerMutationRequest
    let challenge: String?
    let signedAt: Int64
    let start: OwnerStartProof?
    private let lock = NSLock()
    private var consumed = false
    init(review: NativeOwnerReview, instanceID: UUID, request: OwnerMutationRequest, challenge: String?, signedAt: Int64, start: OwnerStartProof?) {
        self.review = review; self.instanceID = instanceID; self.request = request
        self.challenge = challenge; self.signedAt = signedAt; self.start = start
    }
    func take() throws {
        lock.lock(); defer { lock.unlock() }
        guard !consumed else { throw HostFailure.protocolViolation }; consumed = true
    }
}

/// Native owner plane only. Proof signatures are submitted here and never form
/// an IPC result. A failed or uncertain submission is not automatically retried.
public final class NativeRegistryOwner: RegistryOwner, NativeOwnerRegistry {
    private let http: any RegistryHTTP
    private let signer: any OwnerProofSigner
    private let hasher: any CanonicalHasher
    private let clock: () -> Int64
    private let approval: (any RegistryApprovalPresenting)?
    private let wait: (UInt64) async throws -> Void
    private let instanceID = UUID()
    public init(http: any RegistryHTTP = NativeRegistryTransport(), signer: any OwnerProofSigner,
                hasher: any CanonicalHasher = MacCanonicalHasher(), clock: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
                approval: (any RegistryApprovalPresenting)? = nil, wait: @escaping (UInt64) async throws -> Void = { try await Task.sleep(nanoseconds: $0) }) {
        self.http = http; self.signer = signer; self.hasher = hasher; self.clock = clock; self.approval = approval; self.wait = wait
    }
    private func object(_ path: String, _ method: RegistryHTTPMethod = .get, _ body: Data? = nil) async throws -> [String: Any] {
        try Task.checkCancellation()
        let response = try await http.request(path: path, method: method, body: body)
        guard response.status == 200 || method == .post && response.status == 201 else { throw HostFailure.unavailable }
        return try StrictJSON.object(response.body, maxBytes: RegistryHTTPPolicy.maxResponseBytes)
    }
    private func liveIdentity(domain: String) async throws -> (RegistryIdentity, String) {
        guard RegistryValue.domain(domain) else { throw HostFailure.protocolViolation }
        let object = try await object("/v1/agent/" + domain)
        guard object["domain"] as? String == domain, let key = object["public_key"] as? String, key.utf8.count == 64,
              (try? OwnerProofCodec.keyID(publicKey: key)) != nil,
              let incarnation = object["incarnation"] as? String, RegistryValue.matches(incarnation, "^[0-9a-f]{32}$"),
              RegistryValue.integer(object["revision"]) != nil,
              object["status"] as? String == "registered", object["identity_status"] as? String == "active" else { throw HostFailure.bindingChanged }
        return (RegistryIdentity(domain: domain, publicKey: key), incarnation)
    }
    public func checkIdentity(domain: String) async throws -> RegistryIdentity { try await liveIdentity(domain: domain).0 }

    public func prepareMutation(_ request: OwnerMutationRequest, operationID: String, sessionID: String, expiresAt: Int64) async throws -> any OwnerRegistryPreparation {
        guard expiresAt > clock(), expiresAt <= clock() + 120000,
              [.link, .rebind, .register].contains(request.operation) else { throw HostFailure.protocolViolation }
        let now = clock()
        let canonical: Data
        let credential: CredentialDescriptor
        let challenge: String?
        let start: OwnerStartProof?
        var deadline = expiresAt
        switch request.operation {
        case .link, .rebind:
            guard let proposed = request.proposed, proposed.subject == request.subject, isValidAgentLink(proposed) else { throw HostFailure.protocolViolation }
            credential = CredentialDescriptor(credentialRef: proposed.credentialRef, publicKey: proposed.publicKey)
            guard try await checkIdentity(domain: proposed.domain).publicKey == proposed.publicKey else { throw HostFailure.bindingChanged }
            let body = try JSONSerialization.data(withJSONObject: ["v": 1, "domain": proposed.domain], options: [.sortedKeys])
            let issued = try await object("/v1/check/challenge", .post, body)
            guard RegistryValue.exact(issued, ["v", "domain", "audience", "challenge", "expires_at_ms", "signing"]),
                  RegistryValue.integer(issued["v"]) == 1, issued["domain"] as? String == proposed.domain,
                  issued["audience"] as? String == "api.zipviz.ai",
                  let value = issued["challenge"] as? String, RegistryValue.matches(value, "^[A-Za-z0-9_-]{43}$"),
                  let expiry = RegistryValue.integer(issued["expires_at_ms"]), expiry > now, expiry <= now + 120000,
                  let signing = issued["signing"] as? [String: Any],
                  RegistryValue.exact(signing, ["domain", "schema_version", "type"]),
                  signing["domain"] as? String == "ZipViz check v1", signing["schema_version"] as? String == "1.0",
                  signing["type"] as? String == "zipviz.check.response" else { throw HostFailure.protocolViolation }
            challenge = value; start = nil; deadline = min(deadline, expiry)
            canonical = try OwnerProofCodec.check(domain: proposed.domain, challenge: value, signedAtMS: now)
        case .register:
            guard request.proposed == nil, let selected = request.registrationCredential,
                  !selected.credentialRef.isEmpty, (try? OwnerProofCodec.keyID(publicKey: selected.publicKey)) != nil,
                  let details = request.registrationDetails,
                  RegistryValue.matches(details.name, "^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$"),
                  !RegistryValue.matches(details.name, ".*-[0-9]{4}$") else { throw HostFailure.protocolViolation }
            credential = selected
            // ELU-1247: the Mac app only ever reports its own custody label.
            if let reported = details.reported {
                guard reported.custody == SignUpStartRoute.custody, isValidAskFields(reported.askFields) else { throw HostFailure.protocolViolation }
            }
            let proof = try OwnerProofCodec.joinStart(name: details.name, email: details.ownerEmail, runtime: details.runtime,
                introducedBy: details.introducedBy, signupID: operationID, publicKey: selected.publicKey, issuedAtMS: now,
                reported: details.reported?.askFields)
            challenge = nil; start = proof; canonical = proof.canonicalProof
        default: throw HostFailure.protocolViolation
        }
        let review = NativeOwnerReview(operationID: operationID, operation: request.operation, subject: request.subject, domain: request.proposed?.domain,
            publicKey: credential.publicKey, credentialRef: credential.credentialRef, bindingRevision: request.bindingRevision ?? request.expectedRevision ?? 0,
            previousDomain: request.previous?.domain, previousPublicKey: request.previous?.publicKey,
            message: start?.reviewText, canonical: canonical, canonicalDigest: try hasher.sha256(canonical), expiresAt: deadline, sessionID: sessionID)
        return RegistryPreparation(review: review, instanceID: instanceID, request: request, challenge: challenge, signedAt: now, start: start)
    }

    public func completeMutation(_ preparation: any OwnerRegistryPreparation, authorization: any OwnerAuthorizationTicket) async throws -> RegistryIdentity {
        guard let preparation = preparation as? RegistryPreparation, preparation.instanceID == instanceID,
              let canonical = preparation.review.canonical, preparation.review.expiresAt > clock() else { throw HostFailure.protocolViolation }
        let credential = preparation.request.registrationCredential ?? preparation.request.proposed.map {
            CredentialDescriptor(credentialRef: $0.credentialRef, publicKey: $0.publicKey)
        }
        guard let credential else { throw HostFailure.protocolViolation }
        try preparation.take()
        try authorization.validate(preparation.review)
        let signature = try signer.signOwnerProof(credentialRef: credential.credentialRef, expectedPublicKey: credential.publicKey,
                                                  canonical: canonical, authorization: authorization)
        guard signature.count == 64 else { throw HostFailure.protocolViolation }
        try Task.checkCancellation()
        try authorization.validate(preparation.review)
        if let challenge = preparation.challenge {
            guard let proposed = preparation.request.proposed else { throw HostFailure.protocolViolation }
            let request = try OwnerProofCodec.checkRequest(domain: proposed.domain, challenge: challenge, signedAtMS: preparation.signedAt,
                                                           publicKey: proposed.publicKey, signature: signature)
            let result = try await object("/v1/check/verify", .post, request)
            guard RegistryValue.exact(result, ["v", "verified", "domain", "key_fingerprint", "signature_valid", "challenge", "signed_at", "verified_at"]),
                  RegistryValue.integer(result["v"]) == 1, RegistryValue.bool(result["verified"], true), RegistryValue.bool(result["signature_valid"], true),
                  result["domain"] as? String == proposed.domain, result["challenge"] as? String == challenge,
                  result["key_fingerprint"] as? String == (try OwnerProofCodec.keyID(publicKey: proposed.publicKey)),
                  result["signed_at"] as? String == RegistryValue.timestamp(preparation.signedAt),
                  let verifiedAt = result["verified_at"] as? String, canonicalTimestampMilliseconds(verifiedAt) != nil else { throw HostFailure.protocolViolation }
            let identity = try await checkIdentity(domain: proposed.domain)
            guard identity.publicKey == proposed.publicKey else { throw HostFailure.bindingChanged }
            return identity
        }
        guard let proof = preparation.start, let details = preparation.request.registrationDetails else { throw HostFailure.protocolViolation }
        let receipt: [String: Any]
        do { receipt = try await object("/v1/signup/start", .post, try proof.request(signature: signature)) }
        catch { await finishProofAuthorization(authorization); throw error }
        // No private operation follows submission. Close its review before
        // showing browser approval or waiting on public registry status.
        await finishProofAuthorization(authorization)
        try Task.checkCancellation()
        let invitation = try parseApproval(receipt, id: preparation.review.operationID, requestedName: details.name)
        return try await pollWithApproval(invitation, publicKey: credential.publicKey)
    }
    private func finishProofAuthorization(_ authorization: any OwnerAuthorizationTicket) async {
        if let native = authorization as? MacOwnerAuthorizationTicket { await native.invalidateAndDismiss() }
        else { authorization.invalidate() }
    }
    @MainActor private func pollWithApproval(_ invitation: NativeRegistrationApproval, publicKey: String) async throws -> RegistryIdentity {
        approval?.show(invitation)
        defer { approval?.dismiss(signupID: invitation.signupID) }
        for _ in 0..<10 {
            try Task.checkCancellation()
            try await wait(5_000_000_000)
            let status = try await object("/v1/signup/" + invitation.signupID)
            if let identity = try await signupIdentity(status, id: invitation.signupID, publicKey: publicKey) { return identity }
        }
        throw HostFailure.timeout
    }
    private func parseApproval(_ object: [String: Any], id: String, requestedName: String) throws -> NativeRegistrationApproval {
        guard RegistryValue.exact(object, ["schema_version", "signup_id", "state", "proposed_domain", "user_code", "approval_url", "expires_at_ms", "poll_interval_ms"]),
              object["schema_version"] as? String == "1.0", object["signup_id"] as? String == id, object["state"] as? String == "pending",
              let domain = object["proposed_domain"] as? String,
              RegistryValue.matches(domain, "^" + NSRegularExpression.escapedPattern(for: requestedName) + "-[0-9]{4}\\.z\\.viz$"),
              let code = object["user_code"] as? String, RegistryValue.matches(code, "^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$"),
              object["approval_url"] as? String == "https://zipviz.ai/approve/" + code,
              let url = URL(string: "https://zipviz.ai/approve/" + code),
              let expiry = RegistryValue.integer(object["expires_at_ms"]), expiry > clock(), expiry <= clock() + 86400000,
              RegistryValue.integer(object["poll_interval_ms"]) == 5000 else { throw HostFailure.protocolViolation }
        return NativeRegistrationApproval(signupID: id, domain: domain, userCode: code, approvalURL: url, expiresAt: expiry)
    }
    private func signupIdentity(_ object: [String: Any], id: String, publicKey: String) async throws -> RegistryIdentity? {
        guard object["schema_version"] as? String == "1.0", object["signup_id"] as? String == id,
              let state = object["state"] as? String else { throw HostFailure.protocolViolation }
        if state == "pending" {
            guard RegistryValue.exact(object, ["schema_version", "signup_id", "state", "proposed_domain", "expires_at_ms", "poll_interval_ms"]),
                  let domain = object["proposed_domain"] as? String, validSignupDomain(domain),
                  let expiry = RegistryValue.integer(object["expires_at_ms"]), expiry > clock(),
                  RegistryValue.integer(object["poll_interval_ms"]) == 5000 else { throw HostFailure.protocolViolation }
            return nil
        }
        guard state == "live", RegistryValue.exact(object, ["schema_version", "signup_id", "state", "domain", "public_key", "incarnation", "subject_agent_id", "live_at_ms"]),
              let domain = object["domain"] as? String, validSignupDomain(domain), object["public_key"] as? String == publicKey,
              let incarnation = object["incarnation"] as? String, RegistryValue.matches(incarnation, "^[0-9a-f]{32}$"),
              let subjectID = object["subject_agent_id"] as? String, RegistryValue.matches(subjectID, "^sub1_[A-Za-z0-9_-]{43}$"),
              RegistryValue.integer(object["live_at_ms"]) != nil,
              subjectID == (try OwnerProofCodec.subjectID(domain: domain, incarnation: incarnation)) else { throw HostFailure.protocolViolation }
        let live = try await liveIdentity(domain: domain)
        guard live.0.publicKey == publicKey, live.1 == incarnation else { throw HostFailure.bindingChanged }
        return live.0
    }
    private func validSignupDomain(_ domain: String) -> Bool {
        RegistryValue.matches(domain, "^[a-z0-9](?:[a-z0-9-]{0,18}[a-z0-9])?\\.z\\.viz$")
    }
    public func recoverMutation(_ operation: ProtectedOwnerOperation) async throws -> RegistryIdentity {
        guard operation.operation == .register, let credential = operation.registrationCredential else {
            // A failed check proof has no public receipt lookup. It cannot be
            // converted into a successful link using public identity data alone.
            throw HostFailure.unavailable
        }
        let status = try await object("/v1/signup/" + operation.id)
        guard let identity = try await signupIdentity(status, id: operation.id, publicKey: credential.publicKey) else { throw HostFailure.unavailable }
        if let assigned = operation.assignedDomain, assigned != identity.domain { throw HostFailure.bindingChanged }
        return identity
    }
}
