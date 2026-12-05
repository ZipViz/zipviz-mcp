import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

// Disposable native contract check runner for Command Line Tools hosts without
// XCTest. It compiles the same library sources, never an app or real signer.
var assertions = 0
func check(_ condition: @autoclosure () -> Bool, _ name: String) {
    assertions += 1
    if !condition() { fatalError("FAILED: " + name) }
}
func rejects(_ name: String, _ body: () throws -> Void) {
    assertions += 1
    do { try body(); fatalError("FAILED expected rejection: " + name) } catch {}
}
final class FakeNativeOwner: OwnerAuthenticator {
    var allow = true
    var reviews: [OwnerReview] = []
    func reviewAndAuthenticate(_ review: OwnerReview) throws -> Bool {
        reviews.append(review); return allow
    }
}
let subject = AgentSubject(platformId: "buzz", platformOwnerRef: "owner", platformAgentRef: "alice")
let second = AgentSubject(platformId: "buzz", platformOwnerRef: "owner", platformAgentRef: "bob")
func wire(_ changes: [String: Any] = [:]) throws -> Data {
    var data: [String: Any] = ["protocol": 1, "id": "check_1", "op": "prepare-message",
                              "subject": ["platformId": "buzz", "platformOwnerRef": "owner", "platformAgentRef": "alice"],
                              "message": "hello", "timestamp": "2026-12-05T07:00:00.000Z"]
    data.merge(changes) { _, new in new }
    return try JSONSerialization.data(withJSONObject: data)
}
func binding(_ subject: AgentSubject, _ domain: String = "fixture.smc.viz") -> AgentLink {
    AgentLink(subject: subject, domain: domain, publicKey: String(repeating: "a", count: 64),
              credentialRef: "opaque", revision: 1)
}
func hex(_ value: String) -> Data {
    Data(stride(from: 0, to: value.count, by: 2).map { offset in
        let start = value.index(value.startIndex, offsetBy: offset)
        return UInt8(value[start..<value.index(start, offsetBy: 2)], radix: 16)!
    })
}
do {
    let decoded = try SignerRequest.decode(wire())
    check(decoded.subject == subject, "request routing")
    for field in ["approved", "key_path", "privateKey", "origin", "registry", "challenge", "purpose"] {
        rejects("unknown " + field) { _ = try SignerRequest.decode(wire([field: "attacker"])) }
    }
    for op in ["join-v1", "check-response-v1", "export", "link", "register"] {
        rejects("closed op " + op) { _ = try SignerRequest.decode(wire(["op": op])) }
    }
    rejects("bool protocol") { _ = try SignerRequest.decode(wire(["protocol": true])) }
    rejects("version") { _ = try SignerRequest.decode(wire(["protocol": 2])) }
    rejects("nested extra") { _ = try SignerRequest.decode(wire(["subject": ["platformId":"buzz","platformOwnerRef":"owner","platformAgentRef":"alice","approved":true]])) }
    rejects("invalid timestamp") { _ = try SignerRequest.decode(wire(["timestamp":"invalid"])) }
    rejects("oversized UTF8") { _ = try SignerRequest.decode(wire(["message":String(repeating:"😀",count:262145)])) }
    let receipt: [String: Any] = ["viz_domain":"fixture.smc.viz","signature":String(repeating:"A",count:86)+"==",
                                   "timestamp":"2026-12-05T07:00:00.000Z","signing_version":1]
    var response: [String: Any] = ["protocol":1,"id":"check_1","result":receipt]
    try validateSignerResponse(JSONSerialization.data(withJSONObject:response))
    check(true,"closed public receipt")
    response["privateKey"] = "blocked"
    rejects("response extra") { try validateSignerResponse(JSONSerialization.data(withJSONObject:response)) }
    response.removeValue(forKey:"privateKey")
    response["result"] = ["joinSignature":"blocked"]
    rejects("owner proof leak") { try validateSignerResponse(JSONSerialization.data(withJSONObject:response)) }
    var badReceipt = receipt
    badReceipt["signature"] = String(repeating:"A",count:85)+"B=="
    response["result"] = badReceipt
    rejects("noncanonical signature") { try validateSignerResponse(JSONSerialization.data(withJSONObject:response)) }
    let owner = FakeNativeOwner()
    let model = NativePolicyModel(owner: owner, initialLinks: [binding(subject),binding(second,"second.smc.viz")])
    check(model.publicLinks().count == 2, "public listing")
    check(model.publicStatus(subject)?.domain == "fixture.smc.viz", "public status")
    check(owner.reviews.isEmpty, "public reads no authentication")
    rejects("unlinked") { _ = try model.prepare(subject:AgentSubject(platformId:"buzz",platformOwnerRef:"owner",platformAgentRef:"unknown"),
                                               message:"hello",timestamp:"2026-12-05T07:00:00.000Z",expectedDomain:nil,requester:"principal-a",now:1000) }
    rejects("domain assertion") { _ = try model.prepare(subject:subject,message:"hello",timestamp:"2026-12-05T07:00:00.000Z",
                                                       expectedDomain:"other.smc.viz",requester:"principal-a",now:1000) }
    let ready = try model.prepare(subject:subject,message:"exact\u{202E}\nbytes",timestamp:"2026-12-05T07:00:00.000Z",
                                  expectedDomain:nil,requester:"principal-a",now:1000)
    check(model.authorizedCount == 0, "prepare creates no authorization/signature")
    check(owner.reviews.last?.visibleMessage.contains("<U+202E>") == true, "bidi visible")
    check(owner.reviews.last?.message == "exact\u{202E}\nbytes", "exact complete review")
    rejects("cross agent") { _ = try model.commit(pendingId:ready.pendingId,subject:second,requester:"principal-a",now:1001) }
    rejects("cross principal") { _ = try model.commit(pendingId:ready.pendingId,subject:subject,requester:"principal-b",now:1001) }
    let permitted = try model.commit(pendingId:ready.pendingId,subject:subject,requester:"principal-a",now:1001)
    check(permitted.domain == "fixture.smc.viz", "authorized identity")
    check(model.authorizedCount == 1, "commit one authorization")
    rejects("replay") { _ = try model.commit(pendingId:ready.pendingId,subject:subject,requester:"principal-a",now:1001) }
    let cancellable = try model.prepare(subject:subject,message:"cancel",timestamp:"2026-12-05T07:00:00.000Z",
                                        expectedDomain:nil,requester:"principal",now:1000)
    try model.cancel(pendingId:cancellable.pendingId,subject:subject,requester:"principal")
    rejects("cancel then commit") { _ = try model.commit(pendingId:cancellable.pendingId,subject:subject,requester:"principal",now:1001) }
    let expiring = try model.prepare(subject:subject,message:"expire",timestamp:"2026-12-05T07:00:00.000Z",
                                     expectedDomain:nil,requester:"principal",now:1000)
    rejects("expiry") { _ = try model.commit(pendingId:expiring.pendingId,subject:subject,requester:"principal",now:expiring.expiresAt) }
    let stale = try model.prepare(subject:subject,message:"stale",timestamp:"2026-12-05T07:00:00.000Z",
                                 expectedDomain:nil,requester:"principal",now:1000)
    rejects("revision CAS") { try model.mutate(.rebind,proposed:binding(subject,"next.smc.viz"),expectedRevision:0) }
    try model.mutate(.rebind,proposed:binding(subject,"next.smc.viz"),expectedRevision:1)
    rejects("stale binding") { _ = try model.commit(pendingId:stale.pendingId,subject:subject,requester:"principal",now:1001) }
    check(model.publicStatus(subject)?.revision == 2, "revision increments")
    check(model.publicStatus(subject)?.credentialRef == "opaque", "no credential replacement")
    let mutationsBefore = owner.reviews.count
    try model.mutate(.unlink,proposed:binding(second),expectedRevision:1)
    try model.mutate(.register,proposed:binding(second,"fresh.smc.viz"),expectedRevision:nil)
    check(owner.reviews.count == mutationsBefore + 2, "fresh auth each state mutation")
    owner.allow = false
    rejects("native auth denied") { try model.mutate(.unlink,proposed:binding(subject),expectedRevision:2) }
    check(model.publicStatus(subject) != nil, "denial preserves state")
    let custody = try KeychainCustodyPolicy(teamID:"ABCDEFGHIJ")
    check(custody.accessGroup == "ABCDEFGHIJ.ai.zipviz.signer", "private group")
    check(custody.dataProtectionKeychain && custody.accessibility == "WhenUnlockedThisDeviceOnly", "DP custody")
    check(custody.seedRequiresUserPresence && !custody.publicReadRequiresUserPresence, "seed/read split")
    check(custody.mutationRequiresReviewAndLAContext, "mutation LA review")
    let fixturePath = CommandLine.arguments[1]
    let vectors = try JSONSerialization.jsonObject(with:Data(contentsOf:URL(fileURLWithPath:fixturePath))) as! [[String:String]]
    for v in vectors {
        let canonical = try canonicalMessageV1(from:v["domain"]!,message:v["message"]!,timestamp:v["timestamp"]!)
        check(canonical == Data(v["canonical"]!.utf8), "canonical " + v["id"]!)
        #if canImport(CryptoKit)
        let key = try Curve25519.Signing.PublicKey(rawRepresentation:hex(v["publicKey"]!))
        check(key.isValidSignature(Data(base64Encoded:v["signature"]!)!,for:canonical), "CryptoKit public vector " + v["id"]!)
        check(!key.isValidSignature(Data(base64Encoded:v["signature"]!)!,for:canonical + Data([32])), "changed bytes " + v["id"]!)
        #endif
    }
    print("Passed \(assertions) native contract/policy assertions; CryptoKit public-vector conformance included where available.")
} catch {
    fatalError("Unexpected native contract check error: \(error)")
}
