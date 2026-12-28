import Foundation
import XCTest
@testable import SignerContracts
#if canImport(CryptoKit)
import CryptoKit
#endif

final class ContractTests: XCTestCase {
    let subject = AgentSubject(platformId: "buzz", platformOwnerRef: "owner-a", platformAgentRef: "agent-a")
    func request(_ changes: [String: Any] = [:]) throws -> Data {
        var value: [String: Any] = [
            "protocol": 1, "id": "request_1", "op": "prepare-message",
            "subject": ["platformId": "buzz", "platformOwnerRef": "owner-a", "platformAgentRef": "agent-a"],
            "message": "hello", "timestamp": "2026-12-05T07:00:00.000Z"
        ]
        value.merge(changes) { _, new in new }
        return try JSONSerialization.data(withJSONObject: value)
    }
    func testClosedRequestRejectsSecretAuthorityAndUnknownFields() throws {
        let decoded = try SignerRequest.decode(request())
        XCTAssertEqual(decoded.subject, subject)
        for key in ["approved", "privateKey", "key_path", "origin", "registry", "challenge", "purpose"] {
            XCTAssertThrowsError(try SignerRequest.decode(request([key: true])), key)
        }
        for op in ["join-v1", "check-response-v1", "export", "sign-raw", "link", "register"] {
            XCTAssertThrowsError(try SignerRequest.decode(request(["op": op])), op)
        }
        XCTAssertThrowsError(try SignerRequest.decode(request(["protocol": true])))
        XCTAssertThrowsError(try SignerRequest.decode(request(["protocol": 2])))
    }
    func testNestedUnknownKeysAndInvalidBoundsFailClosed() throws {
        XCTAssertThrowsError(try SignerRequest.decode(request(["subject": [
            "platformId": "buzz", "platformOwnerRef": "owner-a", "platformAgentRef": "agent-a", "approved": true
        ]])))
        for value in ["", "Buzz", "../buzz"] {
            XCTAssertThrowsError(try SignerRequest.decode(request(["subject": [
                "platformId": value, "platformOwnerRef": "owner-a", "platformAgentRef": "agent-a"
            ]])))
        }
        XCTAssertThrowsError(try SignerRequest.decode(request(["message": String(repeating: "😀", count: 262145)])))
        XCTAssertThrowsError(try SignerRequest.decode(request(["timestamp": "not-a-timestamp"])))
        XCTAssertThrowsError(try SignerRequest.decode(request(["expectedDomain": "other.invalid"])))
    }
    func testWireSubjectsRejectControlAndBidiReferences() throws {
        let forbidden: [UInt32] = Array(0...0x1f) + Array(0x7f...0x9f) + [0x061c, 0x200e, 0x200f] + Array(0x2028...0x202e) + Array(0x2066...0x2069)
        for scalar in forbidden {
            for field in ["platformOwnerRef", "platformAgentRef"] {
                var subject = ["platformId": "buzz", "platformOwnerRef": "owner", "platformAgentRef": "agent"]
                subject[field] = "name" + String(UnicodeScalar(scalar)!) + "suffix"
                XCTAssertThrowsError(try SignerRequest.decode(request(["subject": subject])))
            }
        }
    }
    func testSubjectControlsAtBothEndsRemainInvalid() throws {
        for injected in ["\nname", "name\n", "\rname", "name\r", "\u{202E}name", "name\u{202E}"] {
            for field in ["platformOwnerRef", "platformAgentRef"] {
                var subject = ["platformId": "buzz", "platformOwnerRef": "owner", "platformAgentRef": "agent"]
                subject[field] = injected
                XCTAssertThrowsError(try SignerRequest.decode(request(["subject": subject])))
            }
        }
    }
    func testResponsesRejectProofLeaksAndNoncanonicalSignatures() throws {
        let receipt: [String: Any] = ["viz_domain": "fixture.smc.viz", "signature": String(repeating: "A", count: 86) + "==",
                                      "timestamp": "2026-12-05T07:00:00.000Z", "signing_version": 1]
        var reply: [String: Any] = ["protocol": 1, "id": "request_1", "result": receipt]
        XCTAssertNoThrow(try validateSignerResponse(JSONSerialization.data(withJSONObject: reply)))
        reply["privateKey"] = "never"
        XCTAssertThrowsError(try validateSignerResponse(JSONSerialization.data(withJSONObject: reply)))
        reply.removeValue(forKey: "privateKey")
        reply["result"] = ["joinSignature": "never"]
        XCTAssertThrowsError(try validateSignerResponse(JSONSerialization.data(withJSONObject: reply)))
        var bad = receipt
        bad["signature"] = String(repeating: "A", count: 85) + "B=="
        reply["result"] = bad
        XCTAssertThrowsError(try validateSignerResponse(JSONSerialization.data(withJSONObject: reply)))
    }
    func testMessageV1UsesSharedGoldenBytesAndSystemProvider() throws {
        let url = Bundle.module.url(forResource: "message-v1", withExtension: "json", subdirectory: "Fixtures")!
        let vectors = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [[String: String]]
        for vector in vectors {
            let bytes = try canonicalMessageV1(from: vector["domain"]!, message: vector["message"]!, timestamp: vector["timestamp"]!)
            XCTAssertEqual(bytes, Data(vector["canonical"]!.utf8), vector["id"]!)
            #if canImport(CryptoKit)
            let key = try Curve25519.Signing.PublicKey(rawRepresentation: Data(hex: vector["publicKey"]!))
            XCTAssertTrue(key.isValidSignature(Data(base64Encoded: vector["signature"]!)!, for: bytes))
            XCTAssertFalse(key.isValidSignature(Data(base64Encoded: vector["signature"]!)!, for: bytes + Data([0x20])))
            #endif
        }
    }
}

private extension Data {
    init(hex: String) {
        self.init(stride(from: 0, to: hex.count, by: 2).map { offset in
            let start = hex.index(hex.startIndex, offsetBy: offset)
            return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
        })
    }
}
