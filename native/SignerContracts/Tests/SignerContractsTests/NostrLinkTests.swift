import Foundation
import XCTest
@testable import SignerContracts
#if canImport(CryptoKit)
import CryptoKit
#endif

/// ELU-1252: the shared synthetic vectors (test-vectors/nostr-link-v1.json,
/// copied byte for byte by the generator) through the checks the signer runs
/// before any review or Touch ID. src/core/nostr-link.ts gives the same answers
/// (tests/nostr_link_contract.test.ts).
final class NostrLinkTests: XCTestCase {
    private func document() throws -> [String: Any] {
        let url = Bundle.module.url(forResource: "nostr-link-v1", withExtension: "json", subdirectory: "Fixtures")!
        let document = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        XCTAssertEqual(document["test_only"] as? Bool, true)
        return document
    }
    private func expectation(_ value: Any?) -> (NostrLinkExpectation, Int64) {
        let e = value as! [String: Any]
        return (NostrLinkExpectation(purpose: e["purpose"] as! String, domain: e["domain"] as! String,
                                     ed25519Key: e["ed25519_key"] as! String, nostrPubkey: e["nostr_pubkey"] as! String),
                (e["now_ms"] as! NSNumber).int64Value)
    }
    /// Test-only SHA-256 for the event id (the signer passes its own hasher).
    private func sha256(_ data: Data) -> String {
        #if canImport(CryptoKit)
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        #else
        return TestSHA256.hex(data)
        #endif
    }
    private func run(_ item: [String: Any], hashed: Bool) -> String {
        let (expected, now) = expectation(item["expected"])
        do {
            let challenge = try NostrLinkChecks.challenge(item["challenge"]!, expected: expected, nowMs: now)
            _ = try NostrLinkChecks.event(item["event"] is NSNull ? nil : item["event"], challenge: challenge, nowMs: now,
                                          sha256: hashed ? sha256 : nil)
            return "ok"
        } catch let refusal as NostrLinkRefusal { return refusal.rawValue }
        catch { return "unexpected \(error)" }
    }

    func testSharedVectorsGiveTheSameAnswers() throws {
        let cases = try document()["cases"] as! [[String: Any]]
        XCTAssertEqual(cases.count, 22)
        for item in cases {
            let name = item["name"] as! String, result = item["result"] as! String
            XCTAssertEqual(run(item, hashed: false), result, name)
            XCTAssertEqual(run(item, hashed: true), result, name)
        }
    }

    func testSignerChecksTheEventIdWithItsHasher() throws {
        for item in try document()["hash_cases"] as! [[String: Any]] {
            XCTAssertEqual(run(item, hashed: false), item["without_hash"] as? String)
            XCTAssertEqual(run(item, hashed: true), item["with_hash"] as? String)
        }
    }

    func testFreshReadIsBoundToTheStatementTheAgentSigned() throws {
        for item in try document()["bind_cases"] as! [[String: Any]] {
            let name = item["name"] as! String
            let (expected, now) = expectation(item["expected"])
            let signed = item["signed_statement"] as! String
            var result = "ok"
            do {
                let fresh = try NostrLinkChecks.challenge(item["fresh"]!, expected: expected, nowMs: now)
                let bound = try NostrLinkChecks.bind(fresh: fresh, statement: signed, nowMs: now)
                XCTAssertEqual(bound.statement, signed, name)
                XCTAssertEqual(bound.template.content, signed, name)
            } catch let refusal as NostrLinkRefusal { result = refusal.rawValue }
            XCTAssertEqual(result, item["result"] as? String, name)
        }
    }

    func testRebuildsTheExactStatementAndEventId() throws {
        let cases = try document()["cases"] as! [[String: Any]]
        let ok = cases.first { $0["name"] as? String == "link-both-halves" }!
        let (expected, now) = expectation(ok["expected"])
        let challenge = try NostrLinkChecks.challenge(ok["challenge"]!, expected: expected, nowMs: now)
        XCTAssertEqual(challenge.statement, (ok["challenge"] as! [String: Any])["statement"] as? String)
        XCTAssertEqual(challenge.statement.split(separator: ":", omittingEmptySubsequences: false).count, 13)
        let event = try NostrLinkChecks.event(ok["event"], challenge: challenge, nowMs: now, sha256: sha256)!
        XCTAssertEqual(sha256(NostrLinkChecks.serialization(event)), event.id)
    }

    func testConsentDocumentHasTheRegistryShapeAndKeyOrder() throws {
        let cases = try document()["cases"] as! [[String: Any]]
        let ok = cases.first { $0["name"] as? String == "link-both-halves" }!
        let (expected, now) = expectation(ok["expected"])
        let challenge = try NostrLinkChecks.challenge(ok["challenge"]!, expected: expected, nowMs: now)
        let event = try NostrLinkChecks.event(ok["event"], challenge: challenge, nowMs: now, sha256: sha256)
        let signature = String(repeating: "5a", count: 64)
        let both = try NostrLinkChecks.consent(statement: challenge.statement, ed25519SignatureHex: signature, event: event)
        let text = String(decoding: both, as: UTF8.self)
        XCTAssertTrue(text.hasPrefix(#"{"v":"zipviz:identity-link:v2","statement":""#), text)
        XCTAssertTrue(text.contains(#""ed25519_sig":""# + signature + #"","nostr_event":{"id":""#), text)
        XCTAssertLessThanOrEqual(both.count, NostrLinkContract.maxConsentBytes)
        let parsed = try JSONSerialization.jsonObject(with: both) as! [String: Any]
        XCTAssertEqual(Set(parsed.keys), Set(NostrLinkContract.consentKeys))
        XCTAssertEqual((parsed["nostr_event"] as! [String: Any])["content"] as? String, challenge.statement)
        let signerOnly = try NostrLinkChecks.consent(statement: challenge.statement, ed25519SignatureHex: signature, event: nil)
        XCTAssertEqual(Set((try JSONSerialization.jsonObject(with: signerOnly) as! [String: Any]).keys), ["v", "statement", "ed25519_sig"])
        XCTAssertThrowsError(try NostrLinkChecks.consent(statement: challenge.statement, ed25519SignatureHex: "zz", event: event))
    }

    func testRequestFromThePluginIsStrictPublicData() throws {
        let cases = try document()["cases"] as! [[String: Any]]
        let ok = cases.first { $0["name"] as? String == "link-both-halves" }!
        let subject: [String: Any] = ["platformId": "buzz", "platformOwnerRef": String(repeating: "a", count: 64),
                                      "platformAgentRef": (ok["expected"] as! [String: Any])["nostr_pubkey"]!]
        func encode(_ object: [String: Any]) throws -> String {
            try JSONSerialization.data(withJSONObject: object).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        let good: [String: Any] = ["v": 1, "purpose": "link", "subject": subject, "domain": "first.example.viz", "nostr_event": ok["event"]!]
        let request = try NostrLinkRequest(encoded: try encode(good))
        XCTAssertEqual(request.purpose, "link")
        XCTAssertEqual(request.subject.platformAgentRef, subject["platformAgentRef"] as? String)
        XCTAssertNotNil(request.nostrEvent)
        var extra = good; extra["ed25519_sig"] = String(repeating: "5a", count: 64)
        var revokeOnly = good; revokeOnly["purpose"] = "revoke"; revokeOnly["nostr_event"] = NSNull()
        XCTAssertNoThrow(try NostrLinkRequest(encoded: try encode(revokeOnly)))
        var other = subject; other["platformId"] = "mcp"
        var wrongPlatform = good; wrongPlatform["subject"] = other
        var badVersion = good; badVersion["v"] = 2
        var badPurpose = good; badPurpose["purpose"] = "rebind"
        for bad in [extra, wrongPlatform, badVersion, badPurpose] {
            XCTAssertThrowsError(try NostrLinkRequest(encoded: try encode(bad)))
        }
        XCTAssertThrowsError(try NostrLinkRequest(encoded: "not base64url!"))
        XCTAssertThrowsError(try NostrLinkRequest(encoded: String(repeating: "A", count: 9000)))
    }

    func testResultIsBoundedPublicDataInTheContractShape() throws {
        let data = try NostrLinkChecks.result(purpose: "link", domain: "first.example.viz",
                                              nostrPubkey: String(repeating: "ab", count: 32), generation: 1, status: "active")
        let parsed = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        XCTAssertEqual(Set(parsed.keys), Set(NostrLinkContract.resultKeys))
        XCTAssertLessThanOrEqual(data.count, NostrLinkContract.maxResultBytes)
        XCTAssertThrowsError(try NostrLinkChecks.result(purpose: "link", domain: "first.example.viz",
                                                         nostrPubkey: String(repeating: "ab", count: 32), generation: 1, status: "revoked"))
    }
    func testSubmittedAnswerIsTheExactRegistryShape() throws {
        let domain = "first.example.viz", nostr = String(repeating: "ab", count: 32), proof = "00000000-0000-4000-8000-000000000001"
        func body(_ json: String) throws -> [String: Any] { try StrictJSON.object(Data(json.utf8), maxBytes: 4096) }
        func ok(_ json: String, _ purpose: String) throws -> Bool {
            NostrLinkChecks.submitted(try body(json), purpose: purpose, domain: domain, nostrPubkey: nostr, generation: 2)
        }
        let link = #"{"proof_id":"\#(proof)","domain":"\#(domain)","subject":"\#(nostr)","generation":2,"status":"active","verified_at":1791700000123}"#
        let revoke = #"{"proof_id":"\#(proof)","domain":"\#(domain)","subject":"\#(nostr)","status":"revoked","revoked_at":1791700300000}"#
        XCTAssertTrue(try ok(link, "link"))
        XCTAssertTrue(try ok(revoke, "revoke"))
        // Revoke (ELU-724) has exactly five keys and no generation.
        XCTAssertFalse(try ok(revoke.replacingOccurrences(of: #""status""#, with: #""generation":2,"status""#), "revoke"))
        XCTAssertFalse(try ok(revoke, "link"))
        XCTAssertFalse(try ok(link, "revoke"))
        // Strict non-boolean integers.
        XCTAssertFalse(try ok(link.replacingOccurrences(of: #""generation":2"#, with: #""generation":true"#), "link"))
        XCTAssertFalse(try ok(link.replacingOccurrences(of: #""generation":2"#, with: #""generation":2.5"#), "link"))
        XCTAssertFalse(try ok(link.replacingOccurrences(of: #""generation":2"#, with: #""generation":"2""#), "link"))
        XCTAssertFalse(try ok(link.replacingOccurrences(of: #""generation":2"#, with: #""generation":1"#), "link"))
        XCTAssertFalse(try ok(link.replacingOccurrences(of: "1791700000123", with: "true"), "link"))
        XCTAssertFalse(try ok(revoke.replacingOccurrences(of: "1791700300000", with: "false"), "revoke"))
        XCTAssertFalse(try ok(revoke.replacingOccurrences(of: "1791700300000", with: #""1791700300000""#), "revoke"))
        // proof_id is a UUID string; the name, subject and status must match.
        XCTAssertFalse(try ok(revoke.replacingOccurrences(of: #""\#(proof)""#, with: "1"), "revoke"))
        XCTAssertFalse(try ok(revoke.replacingOccurrences(of: proof, with: "not-a-uuid"), "revoke"))
        XCTAssertFalse(try ok(revoke.replacingOccurrences(of: domain, with: "other.example.viz"), "revoke"))
        XCTAssertFalse(try ok(revoke.replacingOccurrences(of: #""revoked","#, with: #""active","#), "revoke"))
    }
}
