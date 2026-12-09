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

    static func request(subject: AgentSubject, report: SignUpReport?) -> OwnerMutationRequest {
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

// ELU-1247: the Mac signer accepts a start hint for any platform in the ELU-1244
// contract. Run by XCTest in CI and by a plain executable where XCTest is absent.
// Fakes and synthetic public fixtures only: no app, Keychain, registry or network.
public enum SignUpStartChecks {
    struct Failed: Error, CustomStringConvertible { let description: String }
    static func truth(_ value: @autoclosure () throws -> Bool, _ message: String = "expected true") throws {
        guard try value() else { throw Failed(description: message) }
    }
    static func falsity(_ value: @autoclosure () throws -> Bool, _ message: String = "expected false") throws {
        guard try !value() else { throw Failed(description: message) }
    }
    static func equal<T: Equatable>(_ left: @autoclosure () throws -> T, _ right: @autoclosure () throws -> T, _ message: String = "") throws {
        let l = try left(), r = try right()
        guard l == r else { throw Failed(description: "\(message) \(l) != \(r)") }
    }
    static func notEqual<T: Equatable>(_ left: @autoclosure () throws -> T, _ right: @autoclosure () throws -> T, _ message: String = "") throws {
        guard try left() != right() else { throw Failed(description: "values equal " + message) }
    }
    static func isNil<T>(_ value: @autoclosure () throws -> T?, _ message: String = "expected nil") throws {
        guard try value() == nil else { throw Failed(description: message) }
    }
    static func throwsError(_ operation: () throws -> Void, _ message: String = "expected refusal") throws {
        do { try operation() } catch { return }
        throw Failed(description: message)
    }
    static func noThrow(_ operation: () throws -> Void, _ message: String = "unexpected refusal") throws {
        do { try operation() } catch { throw Failed(description: message + " \(error)") }
    }

    static let agentKey = String(repeating: "a", count: 64)
    static let ownerKey = String(repeating: "b", count: 64)

    static func hint(_ fields: [String: Any]) -> Data {
        var value: [String: Any] = ["v": 1, "type": "zipviz.signup.hint"]
        for (key, entry) in fields { value[key] = entry }
        return try! JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
    }
    static func counterLabels() -> () -> String {
        var count = 0
        return {
            count += 1
            return "sl1_" + String(repeating: "A", count: 21) + String("ABCDEFGHIJ".map { $0 }[count % 10])
        }
    }
    static func route(_ data: Data, labels: (() -> String)? = nil) throws -> SignUpStartRoute {
        try SignUpStartRoute(hint: data, makeLabel: labels ?? counterLabels())
    }
    static func refusal(_ data: Data) -> HintRefusal? {
        do { _ = try route(data); return nil } catch { return error as? HintRefusal ?? .invalid }
    }

    // MARK: switched off by default

    static func testSignUpStartIsSwitchedOffUnlessTheBundleSaysExactlyTrue() throws {
        try falsity(SignUpStartSwitch.enabled(nil))
        try falsity(SignUpStartSwitch.enabled([:]))
        try falsity(SignUpStartSwitch.enabled([SignUpStartSwitch.infoKey: "true"]))
        try falsity(SignUpStartSwitch.enabled([SignUpStartSwitch.infoKey: NSNumber(value: 1)]))
        try falsity(SignUpStartSwitch.enabled([SignUpStartSwitch.infoKey: false]))
        try truth(SignUpStartSwitch.enabled([SignUpStartSwitch.infoKey: true]))
        // The test process is not a bundle that turns it on.
        try falsity(SignUpStartSwitch.enabled(Bundle.main.infoDictionary))
    }

    // MARK: acceptance 1: a Register hint for mcp, band or langchain opens the review with the agent frozen

    static func testRegisterHintForMcpBandOrLangchainOpensTheReviewWithThatAgentFrozen() throws {
        let cases: [(String, [String: Any], String?)] = [
            ("mcp", ["wanted_name": "fixture"], nil),
            ("band", ["agent_ref": ["kind": "platform-id", "value": "band-agent.example"],
                      "owner_ref": ["kind": "platform-id", "value": "band-owner.example"], "wanted_name": "fixture"], "band-agent.example"),
            ("langchain", ["wanted_name": "fixture"], nil),
            ("langchain", ["agent_ref": ["kind": "platform-id", "value": "lc:graph-1"]], "lc:graph-1"),
        ]
        for (platform, extra, agentID) in cases {
            var fields: [String: Any] = ["platform": platform, "action": "register"]
            for (key, value) in extra { fields[key] = value }
            let started = try route(hint(fields))
            try equal(started.platform, platform)
            try equal(started.owner.action, "register")
            try equal(started.owner.subject.platformId, platform)
            try truth(isValidAgentSubject(started.owner.subject))
            if let agentID {
                try equal(started.agentRef, SignUpPlatformRef(kind: "platform-id", value: agentID))
                try falsity(started.agentRefAssigned)
            } else {
                try equal(started.agentRef.kind, "signer-label", "the signer assigns a label when the platform gives none")
                try truth(isSignerLabel(started.agentRef.value))
                try truth(started.agentRefAssigned)
            }
            try equal(started.owner.subject.platformAgentRef, started.agentRef.value)
            if platform == "band" { try equal(started.owner.subject.platformOwnerRef, "band-owner.example") }
            else { try equal(started.owner.subject.platformOwnerRef, SignUpStartRoute.noOwnerRef) }
            try equal(started.report, SignUpReport(platform: platform, platformRef: started.agentRef, custody: "mac-app"))

            // The review window freezes the agent: a typed form cannot replace it.
            let routing = OwnerManagerRouting(route: started.owner)
            let typed = AgentSubject(platformId: "buzz", platformOwnerRef: ownerKey, platformAgentRef: agentKey)
            try equal(try routing.subject(form: typed), started.owner.subject)
            try falsity(routing.includes(typed))

            let screen = SignUpStartPresentation(started)
            try truth(screen.agentFrozen)
            try isNil(screen.preselectedCredential, "a hint never picks a key")
            try equal(screen.registrationName, extra["wanted_name"] as? String ?? "")
            try truth(screen.requiresNativeReview)

            var gate = SignUpStartGate()
            try equal(gate.offer(started, busy: false, formTouched: false), .open)
            try equal(gate.current, started)
        }
    }

    static func testMcpLabelIsRandomPerHintAndNeverDerivedFromTheMachine() throws {
        let data = hint(["platform": "mcp", "action": "register"])
        let first = try SignUpStartRoute(hint: data, makeLabel: SignerLabel.make)
        let second = try SignUpStartRoute(hint: data, makeLabel: SignerLabel.make)
        try truth(isSignerLabel(first.agentRef.value))
        try notEqual(first.agentRef.value, second.agentRef.value)
        for leak in [ProcessInfo.processInfo.hostName, NSUserName(), ProcessInfo.processInfo.processName] where leak.count >= 3 {
            try falsity(first.agentRef.value.contains(leak))
        }
        // A maker that returns something other than a signer label is refused.
        try throwsError({ _ = try SignUpStartRoute(hint: data, makeLabel: { "host-name" }) })
    }

    // MARK: acceptance 2: an extra or unknown field is refused

    static func testHintWithExtraOrUnknownFieldIsRefused() throws {
        try equal(refusal(hint(["platform": "mcp", "action": "register", "extra": "x"])), .unknownField)
        try equal(refusal(hint(["platform": "mcp", "action": "register", "skip_review": true])), .unknownField)
        try equal(refusal(hint(["platform": "mcp", "action": "register", "touch_id": false])), .unknownField)
        try equal(refusal(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent-1", "note": "x"]])), .unknownField)
        try equal(refusal(hint(["platform": "telegram", "action": "register"])), .platform)
        try equal(refusal(hint(["platform": "ans", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent.example"]])), .invalid, "ANS is link only")
        try equal(refusal(Data("{\"v\":1,\"v\":1}".utf8)), .invalid)
        try equal(refusal(Data(repeating: 0x20, count: 2049)), .invalid)
    }

    // MARK: acceptance 3: a hint cannot pick a key, skip the review or skip Touch ID

    static func testHintCannotPickAKeySetCustodyOrApprove() throws {
        for field in ["key", "public_key", "key_id", "private_key", "seed", "key_path", "key_file", "existing_key", "import_key",
                      "use_key", "select_key", "custody", "custody_reported", "signer_label", "approve", "approved",
                      "auto_approve", "consent", "confirm", "owner_approved", "signature", "proof", "token", "session_key", "owner_email"] {
            try equal(refusal(hint(["platform": "mcp", "action": "register", field: "x"])), .authority, field)
        }
        try equal(refusal(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent-1", "key_path": "x"]])), .authority)
        try equal(refusal(hint(["platform": "langchain", "action": "register",
            "agent_ref": ["kind": "signer-label", "value": "sl1_" + String(repeating: "A", count: 22)]])), .authority,
            "only the signer writes a signer label")
        try equal(refusal(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "/Users/fixture/.zipviz/key"]])), .ref, "a path never fits a ref")
    }

    static func testHintedRegistrationStillNeedsTheNativeReviewAndAuthentication() async throws {
        let started = try route(hint(["platform": "mcp", "action": "register", "wanted_name": "fixture"]))
        try await SignUpStartScenarios.deniedReviewNeverSignsOrSubmits(subject: started.owner.subject, report: started.report)
    }

    // MARK: acceptance 4: a hint arriving mid-flow for a different agent cannot switch the agent on screen

    static func testHintMidFlowForADifferentAgentCannotSwitchTheAgentOnScreen() throws {
        let labels = counterLabels()
        let first = try route(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent-1"]]), labels: labels)
        let other = try route(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent-2"]]), labels: labels)
        let otherAction = try route(hint(["platform": "band", "action": "link",
            "agent_ref": ["kind": "platform-id", "value": "agent-1"]]), labels: labels)
        var gate = SignUpStartGate()
        try equal(gate.offer(first, busy: false, formTouched: false), .open)
        try equal(gate.offer(other, busy: false, formTouched: false), .refuse)
        try equal(gate.offer(other, busy: true, formTouched: true), .refuse)
        try equal(gate.offer(otherAction, busy: false, formTouched: false), .refuse)
        try equal(gate.current, first, "the agent on screen did not change")

        // The same hint again (for mcp this mints a fresh label) only brings the window forward.
        let mcpData = hint(["platform": "mcp", "action": "register"])
        let mcp = try route(mcpData, labels: labels), again = try route(mcpData, labels: labels)
        try notEqual(mcp.agentRef, again.agentRef)
        var mcpGate = SignUpStartGate()
        try equal(mcpGate.offer(mcp, busy: false, formTouched: false), .open)
        try equal(mcpGate.offer(again, busy: false, formTouched: false), .focus)
        try equal(mcpGate.current, mcp, "the first label stays")

        // An empty window that is busy, or that the owner has typed into, is not taken over.
        var busy = SignUpStartGate()
        try equal(busy.offer(first, busy: true, formTouched: false), .refuse)
        try isNil(busy.current)
        var typed = SignUpStartGate()
        try equal(typed.offer(first, busy: false, formTouched: true), .refuse)
        try isNil(typed.current)

        // A window opened for one agent from the command line keeps that agent.
        var fixed = SignUpStartGate(fixed: try OwnerAgentRoute(subject: AgentSubject(platformId: "buzz",
            platformOwnerRef: ownerKey, platformAgentRef: agentKey), action: "register"))
        try equal(fixed.offer(first, busy: false, formTouched: false), .refuse)
        let sameBuzz = try route(hint(["platform": "buzz", "action": "register",
            "agent_ref": ["kind": "platform-key", "value": agentKey], "owner_ref": ["kind": "platform-key", "value": ownerKey]]))
        try equal(fixed.offer(sameBuzz, busy: false, formTouched: false), .focus)
        try isNil(fixed.current)
    }

    // MARK: the hand-off: a URL from the website or an argument from a plugin

    static func testStartLinkCarriesOnlyTheHintBytes() throws {
        let data = hint(["platform": "mcp", "action": "register", "wanted_name": "fixture"])
        let encoded = data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        try equal(try SignUpStartLink.hintBytes(url: URL(string: "zipviz-signer://start?hint=" + encoded)!), data)
        try equal(try SignUpStartLink.hintBytes(encoded: encoded), data)
        for bad in ["https://start?hint=" + encoded, "zipviz-signer://other?hint=" + encoded,
                    "zipviz-signer://start/path?hint=" + encoded, "zipviz-signer://start?hint=" + encoded + "&key=x",
                    "zipviz-signer://start?hint=" + encoded + "#frag", "zipviz-signer://user@start?hint=" + encoded,
                    "zipviz-signer://start:99?hint=" + encoded, "zipviz-signer://start?hint=" + encoded + "&hint=" + encoded,
                    "zipviz-signer://start?hint=" + encoded + "%3D", "zipviz-signer://start?hint=", "zipviz-signer://start",
                    "ZIPVIZ-SIGNER://start?hint=" + encoded + "!"] {
            try throwsError({ _ = try SignUpStartLink.hintBytes(url: URL(string: bad) ?? URL(string: "about:blank")!) }, bad)
        }
        try throwsError({ _ = try SignUpStartLink.hintBytes(encoded: String(repeating: "A", count: 2800)) })
        try throwsError({ _ = try SignUpStartLink.hintBytes(encoded: encoded + "=") })

        try equal(try OwnerCommand.parse([SignUpStartLink.argument, encoded]), .signUpStart(data))
        for args in [[SignUpStartLink.argument], [SignUpStartLink.argument, encoded, "extra"], [SignUpStartLink.argument, ""],
                     [SignUpStartLink.argument, encoded + "\n"], ["--stdio", SignUpStartLink.argument, encoded]] {
            try throwsError({ _ = try OwnerCommand.parse(args) })
        }
    }

    // MARK: report mac-app in the sign-up (ticket 02)

    static func testHintedRegistrationReportsMacAppInsideTheSignedBoundDigest() async throws {
        let started = try route(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent-1"], "wanted_name": "fixture"]))
        try await SignUpStartScenarios.reportedAskFieldsAreSignedAndSent(subject: started.owner.subject, report: started.report)
    }

    static func testOnlyAValidMacAppReportIsSent() async throws {
        let ref = SignUpPlatformRef(kind: "platform-id", value: "agent-1")
        for bad in [SignUpReport(platform: "band", platformRef: ref, custody: "server-signer"),
                    SignUpReport(platform: "band", platformRef: ref, custody: "mac-app-ish"),
                    SignUpReport(platform: "telegram", platformRef: ref, custody: "mac-app"),
                    SignUpReport(platform: "band", platformRef: SignUpPlatformRef(kind: "platform-key", value: "short"), custody: "mac-app"),
                    SignUpReport(platform: "band", platformRef: SignUpPlatformRef(kind: "email", value: "agent-1"), custody: "mac-app")] {
            try await SignUpStartScenarios.invalidReportIsRefusedBeforeSigning(report: bad)
        }
    }

    // MARK: the ticket 01 vectors through the Mac route

    static func testSharedHintVectorsGiveTheSameAnswerThroughTheMacRoute() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let file = try JSONSerialization.jsonObject(with: Data(contentsOf: root.appendingPathComponent("test-vectors/one-sign-up-v1.json"))) as! [String: Any]
        var seen = 0
        for vector in file["vectors"] as! [[String: Any]] where vector["kind"] as? String == "hint" {
            let input = Data((vector["input"] as! String).utf8)
            let expected = vector["expected"] as! [String: Any]
            if expected["ok"] as? Bool == true {
                try noThrow({ _ = try route(input) }, vector["id"] as! String)
            } else {
                try equal(refusal(input)?.rawValue, expected["code"] as? String, vector["id"] as! String)
            }
            seen += 1
        }
        try truth(seen > 20, "vector count")
    }

    public static let all: [(String, () async throws -> Void)] = [
        ("switched off by default", { try testSignUpStartIsSwitchedOffUnlessTheBundleSaysExactlyTrue() }),
        ("register hint opens a frozen review", { try testRegisterHintForMcpBandOrLangchainOpensTheReviewWithThatAgentFrozen() }),
        ("mcp label is random", { try testMcpLabelIsRandomPerHintAndNeverDerivedFromTheMachine() }),
        ("extra or unknown field refused", { try testHintWithExtraOrUnknownFieldIsRefused() }),
        ("hint cannot pick a key or approve", { try testHintCannotPickAKeySetCustodyOrApprove() }),
        ("hint still needs review and Touch ID", { try await testHintedRegistrationStillNeedsTheNativeReviewAndAuthentication() }),
        ("mid-flow hint cannot switch agent", { try testHintMidFlowForADifferentAgentCannotSwitchTheAgentOnScreen() }),
        ("start link carries only the hint", { try testStartLinkCarriesOnlyTheHintBytes() }),
        ("mac-app reported in bound digest", { try await testHintedRegistrationReportsMacAppInsideTheSignedBoundDigest() }),
        ("only a valid mac-app report is sent", { try await testOnlyAValidMacAppReportIsSent() }),
        ("shared hint vectors", { try testSharedHintVectorsGiveTheSameAnswerThroughTheMacRoute() }),
    ]
}
