import Foundation
import XCTest
import SignerContracts
import SignerHostCore
@testable import SignerHostMac

final class OwnerInterfaceTests: XCTestCase {
    func testCommandLineIsClosedAndHelpNeedsNoRuntime() throws {
        XCTAssertEqual(try OwnerCommand.parse([]), .manager)
        XCTAssertEqual(try OwnerCommand.parse(["--stdio"]), .stdio)
        XCTAssertEqual(try OwnerCommand.parse(["--help"]), .help)
        for args in [["--stdio", "--stdio"], ["--help", "--stdio"], ["--key"], ["--domain", "owner.example.viz"], ["--eval", "1"], ["--import-key"]] {
            XCTAssertThrowsError(try OwnerCommand.parse(args))
        }
    }

    func testReviewShowsEntireMessageAndStableBindingWithVisibleControls() throws {
        let message = "BEGIN" + String(repeating: "long exact message 🦊 ", count: 10000) + "\u{0000}\u{061C}\u{0085}\u{2028}\u{2029}\u{202E}END"
        let subject = AgentSubject(platformId: "buzz", platformOwnerRef: "owner-public", platformAgentRef: "agent-public")
        let review = NativeOwnerReview(operationID: "operation", operation: .signMessage, subject: subject, domain: "owner.example.viz",
            publicKey: String(repeating: "a", count: 64), credentialRef: "opaque", bindingRevision: 7,
            message: message, canonical: Data("canonical public payload".utf8), expiresAt: 2000, sessionID: "session")
        let text = OwnerReviewRenderer.text(review)
        XCTAssertTrue(text.contains("BEGIN"))
        XCTAssertTrue(text.contains("END"))
        XCTAssertTrue(text.contains("owner.example.viz"))
        XCTAssertTrue(text.contains("owner-public"))
        XCTAssertTrue(text.contains("agent-public"))
        XCTAssertTrue(text.contains(String(message.utf8.count)))
        for code in ["0000", "061C", "0085", "2028", "2029", "202E"] {
            XCTAssertTrue(text.contains("U+" + code), code)
        }
        XCTAssertFalse(text.contains("\u{202E}"))
        XCTAssertTrue(text.contains("canonical public payload"))
    }

    func testRegistryPolicyAcceptsOnlyFixedClosedProductionRoutes() throws {
        let request = try RegistryHTTPPolicy.request(path: "/v1/check/challenge", method: .post, body: Data("{}".utf8))
        XCTAssertEqual(request.url?.absoluteString, "https://api.zipviz.ai/v1/check/challenge")
        XCTAssertEqual(request.httpMethod, "POST")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Content-Type"), "application/json")
        for path in ["https://evil.example/v1/check/challenge", "//evil.example/v1/check/challenge", "/v1/check/challenge?origin=evil",
                     "/v1/check/challenge#", "/v1/check/../verify", "/v1/agent/owner.example.viz/../../secret", "/v1/sign", "/v1/signup/not-a-uuid"] {
            XCTAssertThrowsError(try RegistryHTTPPolicy.request(path: path, method: .post, body: Data("{}".utf8)), path)
        }
        XCTAssertThrowsError(try RegistryHTTPPolicy.request(path: "/v1/check/challenge", method: .get, body: nil))
        XCTAssertThrowsError(try RegistryHTTPPolicy.request(path: "/v1/signup/start", method: .post, body: Data(repeating: 0, count: 4097)))
    }

    func testLiveIdentityLookupRejectsWrongNameKeyStatusAndDuplicateMembers() async throws {
        let domain = "owner.example.viz"
        let key = String(repeating: "a", count: 64)
        let good: [String: Any] = ["domain": domain, "public_key": key, "incarnation": String(repeating: "b", count: 32),
                                  "revision": 1, "status": "registered", "identity_status": "active"]
        let http = FakeRegistryHTTP([try response(good)])
        let registry = NativeRegistryOwner(http: http, signer: FakeOwnerSeedSigner(), clock: { 1000 })
        XCTAssertEqual(try await registry.checkIdentity(domain: domain), RegistryIdentity(domain: domain, publicKey: key))
        XCTAssertEqual(http.requests.map(\.path), ["/v1/agent/owner.example.viz"])
        for changed in [["domain": "different.example.viz"], ["public_key": "not-key"], ["status": "unregistered"], ["identity_status": "revoked"]] {
            let reply = good.merging(changed) { _, new in new }
            do {
                _ = try await NativeRegistryOwner(http: FakeRegistryHTTP([try response(reply)]), signer: FakeOwnerSeedSigner(), clock: { 1000 }).checkIdentity(domain: domain)
                XCTFail("untrusted identity was accepted")
            } catch {}
        }
        let duplicate = Data("{\"domain\":\"owner.example.viz\",\"domain\":\"owner.example.viz\",\"public_key\":\"\(key)\"}".utf8)
        do {
            _ = try await NativeRegistryOwner(http: FakeRegistryHTTP([RegistryHTTPResponse(status: 200, body: duplicate)]), signer: FakeOwnerSeedSigner(), clock: { 1000 }).checkIdentity(domain: domain)
            XCTFail("duplicate fields were accepted")
        } catch {}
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
    func validate(_ review: NativeOwnerReview) throws {}
    func invalidate() {}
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
