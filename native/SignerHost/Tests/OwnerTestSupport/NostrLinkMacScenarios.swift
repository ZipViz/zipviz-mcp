import Foundation
import SignerContracts
import SignerHostCore
import SignerHostMac

// ELU-1252. Mac-side pieces of the Buzz link through the signer, with in-memory
// fakes: no Keychain, network or app. Synthetic .example.viz data only.
public enum NostrLinkMacScenarios {
    private static func check(_ condition: Bool, _ message: String) throws {
        guard condition else { throw OwnerScenarioFailure.assertion(message) }
    }
    private static func refused<T>(_ body: () throws -> T, _ message: String) throws {
        do { _ = try body() } catch { return }
        throw OwnerScenarioFailure.assertion(message)
    }
    static let agent = String(repeating: "ab", count: 32)
    static func encoded(_ object: [String: Any]) throws -> String {
        try JSONSerialization.data(withJSONObject: object).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    static var revokeRequest: [String: Any] {
        ["v": 1, "purpose": "revoke", "domain": "first.example.viz", "nostr_event": NSNull(),
         "subject": ["platformId": "buzz", "platformOwnerRef": String(repeating: "a", count: 64), "platformAgentRef": agent]]
    }

    public static let all: [(String, () async throws -> Void)] = [
        ("switched off unless the bundle says exactly true", switchedOff),
        ("--nostr-link parses only the strict public hand-off", commandParsing),
        ("the transport admits exactly the Nostr link routes", routes),
        ("the registry adapter uses the documented paths", adapterPaths),
    ]

    static func switchedOff() throws {
        try check(!NostrLinkSwitch.enabled(nil), "nil info")
        try check(!NostrLinkSwitch.enabled([:]), "missing key")
        try check(!NostrLinkSwitch.enabled([NostrLinkSwitch.infoKey: "true"]), "string true")
        try check(!NostrLinkSwitch.enabled([NostrLinkSwitch.infoKey: NSNumber(value: 1)]), "number 1")
        try check(!NostrLinkSwitch.enabled([NostrLinkSwitch.infoKey: false]), "false")
        try check(NostrLinkSwitch.enabled([NostrLinkSwitch.infoKey: true]), "exact true")
        try check(!NostrLinkSwitch.enabled(Bundle.main.infoDictionary), "the test process does not turn it on")
        try check(NostrLinkSwitch.infoKey == "ZipVizNostrLink", "documented key")
    }

    static func commandParsing() throws {
        let command = try OwnerCommand.parse(["--nostr-link", try encoded(revokeRequest)])
        guard case .nostrLink(let request) = command else { throw OwnerScenarioFailure.assertion("not a nostr link command") }
        try check(request.purpose == "revoke" && request.domain == "first.example.viz" && request.nostrEvent == nil, "parsed request")
        try check(command.agentRoute == nil, "no owner-manager route")
        try refused({ try OwnerCommand.parse(["--nostr-link"]) }, "missing value")
        try refused({ try OwnerCommand.parse(["--nostr-link", try encoded(revokeRequest), "extra"]) }, "extra argument")
        var mcp = revokeRequest; mcp["subject"] = ["platformId": "mcp", "platformOwnerRef": "(none)", "platformAgentRef": agent]
        try refused({ try OwnerCommand.parse(["--nostr-link", try encoded(mcp)]) }, "only Buzz agents")
        var link = revokeRequest; link["purpose"] = "link"
        let oneSided = try OwnerCommand.parse(["--nostr-link", try encoded(link)])
        // A link without the agent's half parses, then the checks refuse it before any review (core scenarios).
        guard case .nostrLink(let parsed) = oneSided, parsed.nostrEvent == nil else { throw OwnerScenarioFailure.assertion("one-sided parse") }
        try check(OwnerCommand.helpText.contains("--nostr-link"), "help names the command and that it is off")
    }

    static func routes() throws {
        let base = "/v1/agent/first.example.viz/links/nostr"
        for purpose in ["link", "revoke"] {
            let request = try RegistryHTTPPolicy.request(path: base + "/" + agent + "/challenge?purpose=" + purpose, method: .get, body: nil)
            try check(request.url?.query == "purpose=" + purpose, "challenge query " + purpose)
        }
        _ = try RegistryHTTPPolicy.request(path: base, method: .post, body: Data(repeating: 0x20, count: NostrLinkContract.maxConsentBytes))
        _ = try RegistryHTTPPolicy.request(path: base + "/" + agent + "/revoke", method: .post, body: Data("{}".utf8))
        let refusedRoutes: [(String, RegistryHTTPMethod, Data?)] = [
            (base + "/" + agent + "/challenge", .post, Data("{}".utf8)),
            (base + "/" + agent + "/challenge?purpose=rebind", .get, nil),
            (base + "/" + agent + "/challenge?purpose=link&x=1", .get, nil),
            (base + "/" + agent + "/challenge?purpose=link#f", .get, nil),
            (base + "/" + String(repeating: "AB", count: 32) + "/challenge?purpose=link", .get, nil),
            (base + "?purpose=link", .post, Data("{}".utf8)),
            (base, .get, nil),
            ("/v1/agent/first.example.viz?purpose=link", .get, nil),
            ("/v1/agent/first.example.viz/proofs", .post, Data("{}".utf8)),
            (base, .post, Data(repeating: 0x20, count: NostrLinkContract.maxConsentBytes + 1)),
            ("/v1/check/challenge", .post, Data(repeating: 0x20, count: 4097)),
        ]
        for (path, method, body) in refusedRoutes {
            try refused({ try RegistryHTTPPolicy.request(path: path, method: method, body: body) }, "refused " + method.rawValue + " " + path)
        }
    }

    static func adapterPaths() async throws {
        let http = FakeRegistryHTTP([RegistryHTTPResponse(status: 200, body: Data("{}".utf8)), RegistryHTTPResponse(status: 201, body: Data("{}".utf8)),
                                     RegistryHTTPResponse(status: 200, body: Data("{}".utf8))])
        let adapter = NativeNostrLinkRegistry(http: http)
        _ = try await adapter.challenge(domain: "first.example.viz", nostrPubkey: agent, purpose: "link")
        _ = try await adapter.submit(domain: "first.example.viz", nostrPubkey: agent, purpose: "link", consent: Data("{}".utf8))
        _ = try await adapter.submit(domain: "first.example.viz", nostrPubkey: agent, purpose: "revoke", consent: Data("{}".utf8))
        try check(http.requests.map(\.path) == [
            "/v1/agent/first.example.viz/links/nostr/" + agent + "/challenge?purpose=link",
            "/v1/agent/first.example.viz/links/nostr",
            "/v1/agent/first.example.viz/links/nostr/" + agent + "/revoke",
        ], "documented paths")
        try check(http.requests.map(\.method) == [.get, .post, .post], "methods")
        do { _ = try await adapter.challenge(domain: "first.example.viz", nostrPubkey: "../x", purpose: "link"); throw OwnerScenarioFailure.assertion("bad key accepted") }
        catch HostFailure.protocolViolation {}
        do { _ = try await adapter.challenge(domain: "first.example.viz", nostrPubkey: agent, purpose: "rebind"); throw OwnerScenarioFailure.assertion("bad purpose accepted") }
        catch HostFailure.protocolViolation {}
        try check(http.requests.count == 3, "refused before any request")
    }
}
