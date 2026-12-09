import Foundation
import XCTest
@testable import SignerContracts

/// Runs the shared public vectors (test-vectors/one-sign-up-v1.json, copied
/// byte for byte by the generator) through the library the Mac host links.
/// src/core/one-sign-up.ts must give the same answers (tests/one_sign_up_contract.test.ts).
final class OneSignUpTests: XCTestCase {
    func vectors() throws -> [[String: Any]] {
        let url = Bundle.module.url(forResource: "one-sign-up-v1", withExtension: "json", subdirectory: "Fixtures")!
        let document = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        XCTAssertEqual(document["test_only"] as? Bool, true)
        return document["vectors"] as! [[String: Any]]
    }

    func testSharedVectorsGiveTheSameAnswers() throws {
        let all = try vectors()
        XCTAssertGreaterThan(all.count, 40)
        for vector in all {
            let id = vector["id"] as! String
            let expected = vector["expected"] as! [String: Any]
            switch vector["kind"] as! String {
            case "hint":
                let input = Data((vector["input"] as! String).utf8)
                do {
                    _ = try parseStartHint(input)
                    XCTAssertEqual(expected["ok"] as? Bool, true, id)
                } catch let refusal as HintRefusal {
                    XCTAssertEqual(refusal.rawValue, expected["code"] as? String, id)
                }
            case "adopt":
                let outcome = adoptDecision(signer: vector["signer"]!, approval: vector["approval"]!)
                switch expected["decision"] as! String {
                case "adopt": XCTAssertEqual(outcome, .adopt(vizDomain: expected["viz_domain"] as! String), id)
                case "wait": XCTAssertEqual(outcome, .wait, id)
                default: XCTAssertEqual(outcome, .refuse(code: expected["code"] as! String), id)
                }
            case "signer-label":
                XCTAssertEqual(isSignerLabel(vector["input"]), expected["ok"] as? Bool, id)
            case "custody":
                XCTAssertEqual(isCustodyLabel(vector["input"]), expected["ok"] as? Bool, id)
            default:
                XCTFail("unknown vector kind in " + id)
            }
        }
    }

    func testEveryAuthorityFieldIsRefused() throws {
        let fields = OneSignUp.hint["authorityFields"] as! [String]
        for field in fields {
            let hint: [String: Any] = ["v": 1, "type": "zipviz.signup.hint", "platform": "mcp", "action": "register", field: true]
            XCTAssertThrowsError(try parseStartHint(JSONSerialization.data(withJSONObject: hint)), field) { error in
                XCTAssertEqual(error as? HintRefusal, .authority, field)
            }
        }
    }

    func testNoMessageTypeNamesPrivateMaterial() {
        let forbidden = try! NSRegularExpression(
            pattern: (OneSignUpSchema.metadata["privateMaterial"] as! [String: Any])["forbiddenFieldPattern"] as! String,
            options: [.caseInsensitive])
        for (name, definition) in OneSignUpSchema.definitions {
            for property in (definition["properties"] as? [String: Any] ?? [:]).keys {
                let range = NSRange(property.startIndex..<property.endIndex, in: property)
                XCTAssertNil(forbidden.firstMatch(in: property, range: range), name + "." + property)
            }
        }
    }
}
