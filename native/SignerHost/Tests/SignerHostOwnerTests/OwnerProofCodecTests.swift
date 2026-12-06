import XCTest
import Foundation
@testable import SignerHostMac

final class OwnerProofCodecTests: XCTestCase {
    func testExistingOwnerProofBytesAgreeWithSharedPublicVectors() throws {
        let root=URL(fileURLWithPath:#filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let vectors=try JSONSerialization.jsonObject(with:Data(contentsOf:root.appendingPathComponent("contracts/owner-proof-vectors.json"))) as! [[String:Any]]
        for vector in vectors {
            let fields=vector["fields"] as! [String:Any]
            let kind=vector["kind"] as! String
            let actual:Data
            if kind=="check" {
                actual=try OwnerProofCodec.check(domain:fields["domain"] as! String,challenge:fields["challenge"] as! String,signedAtMS:(fields["signed_at_ms"] as! NSNumber).int64Value)
            } else if kind=="cancel" {
                actual=try OwnerProofCodec.cancel(signupID:fields["signup_id"] as! String,nonce:fields["nonce"] as! String,issuedAtMS:(fields["issued_at_ms"] as! NSNumber).int64Value)
            } else {
                let inputs=vector["inputs"] as! [String:Any]
                let proof=try OwnerProofCodec.joinStart(name:inputs["name"] as! String,email:inputs["owner_email"] as! String,runtime:inputs["runtime"] as! String,introducedBy:inputs["introduced_by"] as? String,signupID:fields["signup_id"] as! String,publicKey:fields["public_key"] as! String,issuedAtMS:(fields["issued_at_ms"] as! NSNumber).int64Value)
                actual=proof.canonicalProof
                let request=try proof.request(signature:Data(repeating:0,count:64))
                XCTAssertEqual(request.map{String(format:"%02x",$0)}.joined(),vector["requestHex"] as? String)
            }
            XCTAssertEqual(actual.map{String(format:"%02x",$0)}.joined(),vector["canonicalHex"] as? String)
        }
    }
    func testRejectsInvalidPublicProofInputs() {
        XCTAssertThrowsError(try OwnerProofCodec.check(domain:"peer.example.viz",challenge:String(repeating:"A",count:43),signedAtMS:-1))
        XCTAssertThrowsError(try OwnerProofCodec.check(domain:"peer.example.viz.attacker.example",challenge:String(repeating:"A",count:43),signedAtMS:0))
        XCTAssertThrowsError(try OwnerProofCodec.keyID(publicKey:String(repeating:"a",count:64)+"\n"))
        XCTAssertThrowsError(try OwnerProofCodec.check(domain:"peer.example.viz\n",challenge:String(repeating:"A",count:43),signedAtMS:0))
        XCTAssertThrowsError(try OwnerProofCodec.check(domain:"peer.example.viz",challenge:String(repeating:"A",count:43)+"\n",signedAtMS:0))
        XCTAssertThrowsError(try OwnerProofCodec.envelope(publicKey:String(repeating:"07",count:32),signature:Data(count:63)))
    }
}
