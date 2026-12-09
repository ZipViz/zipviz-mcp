import XCTest
import Foundation
import SignerContracts
import SignerHostCore
@testable import SignerHostMac
import SignerHostOwnerTestSupport

// ELU-1247: the Mac signer accepts a start hint for any platform in the ELU-1244
// contract. Fakes and synthetic public fixtures only: no app, Keychain, registry
// or network. A hint is public routing data and never authority.
final class SignUpStartTests: XCTestCase {
    private let agentKey = String(repeating: "a", count: 64)
    private let ownerKey = String(repeating: "b", count: 64)

    private func hint(_ fields: [String: Any]) -> Data {
        var value: [String: Any] = ["v": 1, "type": "zipviz.signup.hint"]
        for (key, entry) in fields { value[key] = entry }
        return try! JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
    }
    private func counterLabels() -> () -> String {
        var count = 0
        return {
            count += 1
            return "sl1_" + String(repeating: "A", count: 21) + String("ABCDEFGHIJ".map { $0 }[count % 10])
        }
    }
    private func route(_ data: Data, labels: (() -> String)? = nil) throws -> SignUpStartRoute {
        try SignUpStartRoute(hint: data, makeLabel: labels ?? counterLabels())
    }
    private func refusal(_ data: Data) -> HintRefusal? {
        do { _ = try route(data); return nil } catch { return error as? HintRefusal ?? .invalid }
    }

    // MARK: switched off by default

    func testSignUpStartIsSwitchedOffUnlessTheBundleSaysExactlyTrue() {
        XCTAssertFalse(SignUpStartSwitch.enabled(nil))
        XCTAssertFalse(SignUpStartSwitch.enabled([:]))
        XCTAssertFalse(SignUpStartSwitch.enabled([SignUpStartSwitch.infoKey: "true"]))
        XCTAssertFalse(SignUpStartSwitch.enabled([SignUpStartSwitch.infoKey: NSNumber(value: 1)]))
        XCTAssertFalse(SignUpStartSwitch.enabled([SignUpStartSwitch.infoKey: false]))
        XCTAssertTrue(SignUpStartSwitch.enabled([SignUpStartSwitch.infoKey: true]))
        // The test process is not a bundle that turns it on.
        XCTAssertFalse(SignUpStartSwitch.enabled(Bundle.main.infoDictionary))
    }

    // MARK: acceptance 1: a Register hint for mcp, band or langchain opens the review with the agent frozen

    func testRegisterHintForMcpBandOrLangchainOpensTheReviewWithThatAgentFrozen() throws {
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
            XCTAssertEqual(started.platform, platform)
            XCTAssertEqual(started.owner.action, "register")
            XCTAssertEqual(started.owner.subject.platformId, platform)
            XCTAssertTrue(isValidAgentSubject(started.owner.subject))
            if let agentID {
                XCTAssertEqual(started.agentRef, SignUpPlatformRef(kind: "platform-id", value: agentID))
                XCTAssertFalse(started.agentRefAssigned)
            } else {
                XCTAssertEqual(started.agentRef.kind, "signer-label", "the signer assigns a label when the platform gives none")
                XCTAssertTrue(isSignerLabel(started.agentRef.value))
                XCTAssertTrue(started.agentRefAssigned)
            }
            XCTAssertEqual(started.owner.subject.platformAgentRef, started.agentRef.value)
            if platform == "band" { XCTAssertEqual(started.owner.subject.platformOwnerRef, "band-owner.example") }
            else { XCTAssertEqual(started.owner.subject.platformOwnerRef, SignUpStartRoute.noOwnerRef) }
            XCTAssertEqual(started.report, SignUpReport(platform: platform, platformRef: started.agentRef, custody: "mac-app"))

            // The review window freezes the agent: a typed form cannot replace it.
            let routing = OwnerManagerRouting(route: started.owner)
            let typed = AgentSubject(platformId: "buzz", platformOwnerRef: ownerKey, platformAgentRef: agentKey)
            XCTAssertEqual(try routing.subject(form: typed), started.owner.subject)
            XCTAssertFalse(routing.includes(typed))

            let screen = SignUpStartPresentation(started)
            XCTAssertTrue(screen.agentFrozen)
            XCTAssertNil(screen.preselectedCredential, "a hint never picks a key")
            XCTAssertEqual(screen.registrationName, extra["wanted_name"] as? String ?? "")
            XCTAssertTrue(screen.requiresNativeReview)

            var gate = SignUpStartGate()
            XCTAssertEqual(gate.offer(started, busy: false, formTouched: false), .open)
            XCTAssertEqual(gate.current, started)
        }
    }

    func testMcpLabelIsRandomPerHintAndNeverDerivedFromTheMachine() throws {
        let data = hint(["platform": "mcp", "action": "register"])
        let first = try SignUpStartRoute(hint: data, makeLabel: SignerLabel.make)
        let second = try SignUpStartRoute(hint: data, makeLabel: SignerLabel.make)
        XCTAssertTrue(isSignerLabel(first.agentRef.value))
        XCTAssertNotEqual(first.agentRef.value, second.agentRef.value)
        for leak in [ProcessInfo.processInfo.hostName, NSUserName(), ProcessInfo.processInfo.processName] where leak.count >= 3 {
            XCTAssertFalse(first.agentRef.value.contains(leak))
        }
        // A maker that returns something other than a signer label is refused.
        XCTAssertThrowsError(try SignUpStartRoute(hint: data, makeLabel: { "host-name" }))
    }

    // MARK: acceptance 2: an extra or unknown field is refused

    func testHintWithExtraOrUnknownFieldIsRefused() {
        XCTAssertEqual(refusal(hint(["platform": "mcp", "action": "register", "extra": "x"])), .unknownField)
        XCTAssertEqual(refusal(hint(["platform": "mcp", "action": "register", "skip_review": true])), .unknownField)
        XCTAssertEqual(refusal(hint(["platform": "mcp", "action": "register", "touch_id": false])), .unknownField)
        XCTAssertEqual(refusal(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent-1", "note": "x"]])), .unknownField)
        XCTAssertEqual(refusal(hint(["platform": "telegram", "action": "register"])), .platform)
        XCTAssertEqual(refusal(hint(["platform": "ans", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent.example"]])), .invalid, "ANS is link only")
        XCTAssertEqual(refusal(Data("{\"v\":1,\"v\":1}".utf8)), .invalid)
        XCTAssertEqual(refusal(Data(repeating: 0x20, count: 2049)), .invalid)
    }

    // MARK: acceptance 3: a hint cannot pick a key, skip the review or skip Touch ID

    func testHintCannotPickAKeySetCustodyOrApprove() {
        for field in ["key", "public_key", "key_id", "private_key", "seed", "key_path", "key_file", "existing_key", "import_key",
                      "use_key", "select_key", "custody", "custody_reported", "signer_label", "approve", "approved",
                      "auto_approve", "consent", "confirm", "owner_approved", "signature", "proof", "token", "session_key", "owner_email"] {
            XCTAssertEqual(refusal(hint(["platform": "mcp", "action": "register", field: "x"])), .authority, field)
        }
        XCTAssertEqual(refusal(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent-1", "key_path": "x"]])), .authority)
        XCTAssertEqual(refusal(hint(["platform": "langchain", "action": "register",
            "agent_ref": ["kind": "signer-label", "value": "sl1_" + String(repeating: "A", count: 22)]])), .authority,
            "only the signer writes a signer label")
        XCTAssertEqual(refusal(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "/Users/fixture/.zipviz/key"]])), .ref, "a path never fits a ref")
    }

    func testHintedRegistrationStillNeedsTheNativeReviewAndAuthentication() async throws {
        let started = try route(hint(["platform": "mcp", "action": "register", "wanted_name": "fixture"]))
        try await SignUpStartScenarios.deniedReviewNeverSignsOrSubmits(subject: started.owner.subject, report: started.report)
    }

    // MARK: acceptance 4: a hint arriving mid-flow for a different agent cannot switch the agent on screen

    func testHintMidFlowForADifferentAgentCannotSwitchTheAgentOnScreen() throws {
        let labels = counterLabels()
        let first = try route(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent-1"]]), labels: labels)
        let other = try route(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent-2"]]), labels: labels)
        let otherAction = try route(hint(["platform": "band", "action": "link",
            "agent_ref": ["kind": "platform-id", "value": "agent-1"]]), labels: labels)
        var gate = SignUpStartGate()
        XCTAssertEqual(gate.offer(first, busy: false, formTouched: false), .open)
        XCTAssertEqual(gate.offer(other, busy: false, formTouched: false), .refuse)
        XCTAssertEqual(gate.offer(other, busy: true, formTouched: true), .refuse)
        XCTAssertEqual(gate.offer(otherAction, busy: false, formTouched: false), .refuse)
        XCTAssertEqual(gate.current, first, "the agent on screen did not change")

        // The same hint again (for mcp this mints a fresh label) only brings the window forward.
        let mcpData = hint(["platform": "mcp", "action": "register"])
        let mcp = try route(mcpData, labels: labels), again = try route(mcpData, labels: labels)
        XCTAssertNotEqual(mcp.agentRef, again.agentRef)
        var mcpGate = SignUpStartGate()
        XCTAssertEqual(mcpGate.offer(mcp, busy: false, formTouched: false), .open)
        XCTAssertEqual(mcpGate.offer(again, busy: false, formTouched: false), .focus)
        XCTAssertEqual(mcpGate.current, mcp, "the first label stays")

        // An empty window that is busy, or that the owner has typed into, is not taken over.
        var busy = SignUpStartGate()
        XCTAssertEqual(busy.offer(first, busy: true, formTouched: false), .refuse)
        XCTAssertNil(busy.current)
        var typed = SignUpStartGate()
        XCTAssertEqual(typed.offer(first, busy: false, formTouched: true), .refuse)
        XCTAssertNil(typed.current)

        // A window opened for one agent from the command line keeps that agent.
        var fixed = SignUpStartGate(fixed: try OwnerAgentRoute(subject: AgentSubject(platformId: "buzz",
            platformOwnerRef: ownerKey, platformAgentRef: agentKey), action: "register"))
        XCTAssertEqual(fixed.offer(first, busy: false, formTouched: false), .refuse)
        let sameBuzz = try route(hint(["platform": "buzz", "action": "register",
            "agent_ref": ["kind": "platform-key", "value": agentKey], "owner_ref": ["kind": "platform-key", "value": ownerKey]]))
        XCTAssertEqual(fixed.offer(sameBuzz, busy: false, formTouched: false), .focus)
        XCTAssertNil(fixed.current)
    }

    // MARK: the hand-off: a URL from the website or an argument from a plugin

    func testStartLinkCarriesOnlyTheHintBytes() throws {
        let data = hint(["platform": "mcp", "action": "register", "wanted_name": "fixture"])
        let encoded = data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        XCTAssertEqual(try SignUpStartLink.hintBytes(url: URL(string: "zipviz-signer://start?hint=" + encoded)!), data)
        XCTAssertEqual(try SignUpStartLink.hintBytes(encoded: encoded), data)
        for bad in ["https://start?hint=" + encoded, "zipviz-signer://other?hint=" + encoded,
                    "zipviz-signer://start/path?hint=" + encoded, "zipviz-signer://start?hint=" + encoded + "&key=x",
                    "zipviz-signer://start?hint=" + encoded + "#frag", "zipviz-signer://user@start?hint=" + encoded,
                    "zipviz-signer://start:99?hint=" + encoded, "zipviz-signer://start?hint=" + encoded + "&hint=" + encoded,
                    "zipviz-signer://start?hint=" + encoded + "%3D", "zipviz-signer://start?hint=", "zipviz-signer://start",
                    "ZIPVIZ-SIGNER://start?hint=" + encoded + "!"] {
            XCTAssertThrowsError(try SignUpStartLink.hintBytes(url: URL(string: bad) ?? URL(string: "about:blank")!), bad)
        }
        XCTAssertThrowsError(try SignUpStartLink.hintBytes(encoded: String(repeating: "A", count: 2800)))
        XCTAssertThrowsError(try SignUpStartLink.hintBytes(encoded: encoded + "="))

        XCTAssertEqual(try OwnerCommand.parse([SignUpStartLink.argument, encoded]), .signUpStart(data))
        for args in [[SignUpStartLink.argument], [SignUpStartLink.argument, encoded, "extra"], [SignUpStartLink.argument, ""],
                     [SignUpStartLink.argument, encoded + "\n"], ["--stdio", SignUpStartLink.argument, encoded]] {
            XCTAssertThrowsError(try OwnerCommand.parse(args))
        }
    }

    // MARK: report mac-app in the sign-up (ticket 02)

    func testHintedRegistrationReportsMacAppInsideTheSignedBoundDigest() async throws {
        let started = try route(hint(["platform": "band", "action": "register",
            "agent_ref": ["kind": "platform-id", "value": "agent-1"], "wanted_name": "fixture"]))
        try await SignUpStartScenarios.reportedAskFieldsAreSignedAndSent(subject: started.owner.subject, report: started.report)
    }

    func testOnlyAValidMacAppReportIsSent() async throws {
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

    func testSharedHintVectorsGiveTheSameAnswerThroughTheMacRoute() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let file = try JSONSerialization.jsonObject(with: Data(contentsOf: root.appendingPathComponent("test-vectors/one-sign-up-v1.json"))) as! [String: Any]
        var seen = 0
        for vector in file["vectors"] as! [[String: Any]] where vector["kind"] as? String == "hint" {
            let input = Data((vector["input"] as! String).utf8)
            let expected = vector["expected"] as! [String: Any]
            if expected["ok"] as? Bool == true {
                XCTAssertNoThrow(try route(input), vector["id"] as! String)
            } else {
                XCTAssertEqual(refusal(input)?.rawValue, expected["code"] as? String, vector["id"] as! String)
            }
            seen += 1
        }
        XCTAssertGreaterThan(seen, 20)
    }
}
