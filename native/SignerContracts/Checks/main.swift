import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

// Disposable native contract check runner for Command Line Tools hosts without
// XCTest. It compiles the same library sources, never an app or real signer.
var assertions = 0
var failures: [String] = []
let now: Int64 = 1796454000000
func stamp(_ offset: Int64 = 0) -> String {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return formatter.string(from: Date(timeIntervalSince1970: Double(now + offset) / 1000))
}
func check(_ condition: @autoclosure () -> Bool, _ name: String) {
    assertions += 1
    if !condition() { failures.append(name) }
}
func rejects(_ name: String, _ body: () throws -> Void) {
    assertions += 1
    do { try body(); failures.append("expected rejection: " + name) } catch {}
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
                                               message:"hello",timestamp:"2026-12-05T07:00:00.000Z",expectedDomain:nil,requester:"principal-a",now:now) }
    rejects("domain assertion") { _ = try model.prepare(subject:subject,message:"hello",timestamp:"2026-12-05T07:00:00.000Z",
                                                       expectedDomain:"other.example.viz",requester:"principal-a",now:now) }
    let ready = try model.prepare(subject:subject,message:"exact\u{202E}\nbytes",timestamp:"2026-12-05T07:00:00.000Z",
                                  expectedDomain:nil,requester:"principal-a",now:now)
    check(model.authorizedCount == 0, "prepare creates no authorization/signature")
    check(owner.reviews.last?.visibleMessage.contains("<U+202E>") == true, "bidi visible")
    check(owner.reviews.last?.message == "exact\u{202E}\nbytes", "exact complete review")
    rejects("cross agent") { _ = try model.commit(pendingId:ready.pendingId,subject:second,requester:"principal-a",now:now + 1) }
    rejects("cross principal") { _ = try model.commit(pendingId:ready.pendingId,subject:subject,requester:"principal-b",now:now + 1) }
    let permitted = try model.commit(pendingId:ready.pendingId,subject:subject,requester:"principal-a",now:now + 1)
    check(permitted.domain == "fixture.smc.viz", "authorized identity")
    check(model.authorizedCount == 1, "commit one authorization")
    rejects("replay") { _ = try model.commit(pendingId:ready.pendingId,subject:subject,requester:"principal-a",now:now + 1) }
    let cancellable = try model.prepare(subject:subject,message:"cancel",timestamp:"2026-12-05T07:00:00.000Z",
                                        expectedDomain:nil,requester:"principal",now:now)
    try model.cancel(pendingId:cancellable.pendingId,subject:subject,requester:"principal")
    rejects("cancel then commit") { _ = try model.commit(pendingId:cancellable.pendingId,subject:subject,requester:"principal",now:now + 1) }
    let expiring = try model.prepare(subject:subject,message:"expire",timestamp:"2026-12-05T07:00:00.000Z",
                                     expectedDomain:nil,requester:"principal",now:now)
    rejects("expiry") { _ = try model.commit(pendingId:expiring.pendingId,subject:subject,requester:"principal",now:expiring.expiresAt) }
    let stale = try model.prepare(subject:subject,message:"stale",timestamp:"2026-12-05T07:00:00.000Z",
                                 expectedDomain:nil,requester:"principal",now:now)
    rejects("revision CAS") { try model.mutate(.rebind,proposed:binding(subject,"next.smc.viz"),expectedRevision:0) }
    try model.mutate(.rebind,proposed:binding(subject,"next.smc.viz"),expectedRevision:1)
    rejects("stale binding") { _ = try model.commit(pendingId:stale.pendingId,subject:subject,requester:"principal",now:now + 1) }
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
    // Direct native boundary regressions: reject before owner review or state writes.
    for timestamp in [stamp(-300001), stamp(300001), "2026-12-05T07:00:00Z",
                      "2026-12-05T07:00:00.000+00:00", "2026-02-30T07:00:00.000Z", "bad"] {
        let guardedOwner = FakeNativeOwner()
        let guarded = NativePolicyModel(owner: guardedOwner, initialLinks: [binding(subject,"fixture.example.viz")])
        rejects("live timestamp " + timestamp) { _ = try guarded.prepare(subject:subject,message:"hello",timestamp:timestamp,expectedDomain:nil,requester:"principal",now:now) }
        check(guardedOwner.reviews.isEmpty && guarded.pendingCount == 0,"timestamp rejected without side effects")
    }
    for offset: Int64 in [-300000,300000] {
        let edge = NativePolicyModel(owner:FakeNativeOwner(),initialLinks:[binding(subject,"fixture.example.viz")])
        _ = try edge.prepare(subject:subject,message:"edge",timestamp:stamp(offset),expectedDomain:nil,requester:"principal",now:now)
        check(edge.pendingCount == 1,"inclusive live clock edge")
    }
    let guardedOwner = FakeNativeOwner()
    let guarded = NativePolicyModel(owner:guardedOwner,initialLinks:[binding(subject,"fixture.example.viz")])
    rejects("oversized direct UTF8") { _ = try guarded.prepare(subject:subject,message:String(repeating:"😀",count:262145),timestamp:stamp(),expectedDomain:nil,requester:"principal",now:now) }
    check(guardedOwner.reviews.isEmpty && guarded.pendingCount == 0,"oversize rejected before auth")
    _ = try guarded.prepare(subject:subject,message:String(repeating:"😀",count:262144),timestamp:stamp(),expectedDomain:nil,requester:"principal",now:now)
    check(guarded.pendingCount == 1,"exact 1MiB message allowed")
    let queueOwner = FakeNativeOwner()
    let queue = NativePolicyModel(owner:queueOwner,initialLinks:[binding(subject,"fixture.example.viz")])
    for _ in 0..<8 { _ = try queue.prepare(subject:subject,message:"bounded",timestamp:stamp(),expectedDomain:nil,requester:"principal",now:now) }
    rejects("ninth pending") { _ = try queue.prepare(subject:subject,message:"ninth",timestamp:stamp(),expectedDomain:nil,requester:"principal",now:now) }
    check(queue.pendingCount == 8 && queueOwner.reviews.count == 8,"queue limit before auth")
    rejects("invalid input before expired sweep") { _ = try queue.prepare(subject:subject,message:"bad",timestamp:"bad",expectedDomain:nil,requester:"principal",now:now + 60000) }
    check(queue.pendingCount == 8,"invalid request leaves expired queue unchanged")
    _ = try queue.prepare(subject:subject,message:"reclaimed",timestamp:stamp(60000),expectedDomain:nil,requester:"principal",now:now + 60000)
    check(queue.pendingCount == 1 && queueOwner.reviews.count == 9,"expiry reclaims queue")
    let aging = NativePolicyModel(owner:FakeNativeOwner(),initialLinks:[binding(subject,"fixture.example.viz")])
    let aged = try aging.prepare(subject:subject,message:"near edge",timestamp:stamp(-300000),expectedDomain:nil,requester:"principal",now:now)
    rejects("commit rechecks skew") { _ = try aging.commit(pendingId:aged.pendingId,subject:subject,requester:"principal",now:now + 1) }
    rejects("stale commit no retry") { _ = try aging.commit(pendingId:aged.pendingId,subject:subject,requester:"principal",now:now + 1) }
    check(aging.authorizedCount == 0,"no expired-live authorization")
    let badLinks = [
        AgentLink(subject:subject,domain:"bad",publicKey:String(repeating:"a",count:64),credentialRef:"opaque",revision:1),
        AgentLink(subject:subject,domain:"UPPER.example.viz",publicKey:String(repeating:"a",count:64),credentialRef:"opaque",revision:1),
        AgentLink(subject:subject,domain:"fixture.example.viz",publicKey:String(repeating:"A",count:64),credentialRef:"opaque",revision:1),
        AgentLink(subject:subject,domain:"fixture.example.viz",publicKey:"bad",credentialRef:"opaque",revision:1),
        AgentLink(subject:subject,domain:"fixture.example.viz",publicKey:String(repeating:"a",count:64),credentialRef:"",revision:1),
        AgentLink(subject:subject,domain:"fixture.example.viz",publicKey:String(repeating:"a",count:64),credentialRef:String(repeating:"a",count:513),revision:1)
    ]
    for proposed in badLinks {
        let guardedOwner = FakeNativeOwner()
        let guarded = NativePolicyModel(owner:guardedOwner)
        rejects("invalid proposed link") { try guarded.mutate(.link,proposed:proposed,expectedRevision:nil) }
        check(guardedOwner.reviews.isEmpty && guarded.publicLinks().isEmpty,"invalid mutation no auth or state")
    }
    let forbidden: [UInt32] = Array(0...0x1f) + Array(0x7f...0x9f) + [0x061c,0x200e,0x200f] + Array(0x2028...0x202e) + Array(0x2066...0x2069)
    for scalar in forbidden {
        let injected = "name" + String(UnicodeScalar(scalar)!) + "suffix"
        for field in ["platformOwnerRef","platformAgentRef"] {
            var wireSubject = ["platformId":"buzz","platformOwnerRef":"owner","platformAgentRef":"agent"]
            wireSubject[field] = injected
            rejects("wire subject control " + String(scalar)) { _ = try SignerRequest.decode(wire(["subject":wireSubject])) }
            let badSubject = AgentSubject(platformId:"buzz",platformOwnerRef:wireSubject["platformOwnerRef"]!,platformAgentRef:wireSubject["platformAgentRef"]!)
            let guardedOwner = FakeNativeOwner()
            let proposed = binding(badSubject,"fixture.example.viz")
            let guarded = NativePolicyModel(owner:guardedOwner,initialLinks:[proposed])
            rejects("direct subject control " + String(scalar)) { _ = try guarded.prepare(subject:badSubject,message:"hello",timestamp:stamp(),expectedDomain:nil,requester:"principal",now:now) }
            rejects("mutation subject control " + String(scalar)) { try guarded.mutate(.rebind,proposed:proposed,expectedRevision:1) }
            check(guardedOwner.reviews.isEmpty && guarded.pendingCount == 0,"control subject no auth")
        }
    }
    for injected in ["\nname","name\n","\rname","name\r","\u{202E}name","name\u{202E}"] {
        for field in ["platformOwnerRef","platformAgentRef"] {
            var raw = ["platformId":"buzz","platformOwnerRef":"owner","platformAgentRef":"agent"]
            raw[field] = injected
            rejects("wire terminal/leading control") { _ = try SignerRequest.decode(wire(["subject":raw])) }
            let bad = AgentSubject(platformId:"buzz",platformOwnerRef:raw["platformOwnerRef"]!,platformAgentRef:raw["platformAgentRef"]!)
            let guardedOwner = FakeNativeOwner()
            let proposed = binding(bad,"fixture.example.viz")
            let guarded = NativePolicyModel(owner:guardedOwner,initialLinks:[proposed])
            rejects("direct terminal/leading control") { _ = try guarded.prepare(subject:bad,message:"hello",timestamp:stamp(),expectedDomain:nil,requester:"principal",now:now) }
            rejects("mutation terminal/leading control") { try guarded.mutate(.rebind,proposed:proposed,expectedRevision:1) }
            check(guardedOwner.reviews.isEmpty,"leading/trailing control no auth")
        }
    }
    let displayOwner = FakeNativeOwner()
    let displayModel = NativePolicyModel(owner:displayOwner,initialLinks:[binding(subject,"fixture.example.viz")])
    let reviewMessage = "café😀" + String(UnicodeScalar(0x85)!) + String(UnicodeScalar(0x061c)!) + String(UnicodeScalar(0x2028)!) + String(UnicodeScalar(0x2029)!)
    _ = try displayModel.prepare(subject:subject,message:reviewMessage,timestamp:stamp(),expectedDomain:nil,requester:"principal",now:now)
    check(displayOwner.reviews.last?.message == reviewMessage && displayOwner.reviews.last?.messageBytes == reviewMessage.utf8.count,"exact UTF8 review bytes")
    check(displayOwner.reviews.last?.visibleMessage == "café😀<U+0085><U+061C><U+2028><U+2029>","visible extended controls")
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
    if !failures.isEmpty {
        print("Failed \(failures.count) of \(assertions) native assertions: " + failures.prefix(20).joined(separator: "; "))
        exit(1)
    }
    print("Passed \(assertions) native contract/policy assertions; CryptoKit public-vector conformance included where available.")
} catch {
    fatalError("Unexpected native contract check error: \(error)")
}
