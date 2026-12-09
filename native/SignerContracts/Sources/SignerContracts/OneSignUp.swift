import CoreFoundation
import Foundation

// One sign-up contract (ELU-1244), driven by OneSignUpSchema.generated.swift.
// Public routing data only: a valid hint approves nothing, picks no key and
// names no custody. The refusal order matches src/core/one-sign-up.ts exactly,
// so both signers give the same code for the same bytes.

public enum HintRefusal: String, Error, Equatable {
    case invalid = "E_HINT_INVALID"
    case unknownField = "E_HINT_UNKNOWN_FIELD"
    case authority = "E_HINT_AUTHORITY"
    case platform = "E_HINT_PLATFORM"
    case ref = "E_HINT_REF"
}

public enum AdoptOutcome: Equatable {
    case adopt(vizDomain: String)
    case wait
    case refuse(code: String)
}

enum OneSignUp {
    static func properties(_ definition: String) -> [String: [String: Any]] {
        OneSignUpSchema.definitions[definition]!["properties"] as! [String: [String: Any]]
    }
    static func pattern(_ definition: String, _ property: String) -> String {
        properties(definition)[property]!["pattern"] as! String
    }
    static func values(_ definition: String, _ property: String) -> [String] {
        properties(definition)[property]!["enum"] as! [String]
    }
    static func required(_ definition: String) -> [String] {
        OneSignUpSchema.definitions[definition]!["required"] as! [String]
    }
    static var hint: [String: Any] { OneSignUpSchema.metadata["hint"] as! [String: Any] }
    static var authority: Set<String> { Set(hint["authorityFields"] as! [String]) }
    static var platforms: [String: [String: Any]] { OneSignUpSchema.metadata["platforms"] as! [String: [String: Any]] }
    static var refKinds: [String: [String: Any]] { OneSignUpSchema.metadata["refKinds"] as! [String: [String: Any]] }
}

private func fullMatch(_ pattern: String, _ value: Any?) -> Bool {
    guard let string = value as? String, let regex = try? NSRegularExpression(pattern: pattern) else { return false }
    let range = NSRange(string.startIndex..<string.endIndex, in: string)
    return regex.firstMatch(in: string, range: range)?.range == range
}

private func isVersionOne(_ value: Any?) -> Bool {
    guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return false }
    return number.doubleValue == 1
}

private func checkKeys(_ object: [String: Any], allowed: [String]) throws {
    let authority = OneSignUp.authority
    if object.keys.contains(where: { authority.contains($0) }) { throw HintRefusal.authority }
    if object.keys.contains(where: { !allowed.contains($0) }) { throw HintRefusal.unknownField }
}

private func checkRef(_ value: Any, kinds: [String]) throws {
    guard let ref = value as? [String: Any] else { throw HintRefusal.invalid }
    try checkKeys(ref, allowed: Array(OneSignUp.properties("PlatformRef").keys))
    guard let kind = ref["kind"] as? String, OneSignUp.values("PlatformRef", "kind").contains(kind),
          ref["value"] is String else { throw HintRefusal.invalid }
    if kind == "signer-label" { throw HintRefusal.authority }
    guard kinds.contains(kind), let rule = OneSignUp.refKinds[kind],
          fullMatch(rule["pattern"] as! String, ref["value"]) else { throw HintRefusal.ref }
}

/// Step 1. Parses a start hint from its exact bytes. Throws one HintRefusal.
public func parseStartHint(_ data: Data) throws -> [String: Any] {
    let maxBytes = OneSignUp.hint["maxBytes"] as! Int
    guard data.count <= maxBytes, let value = try? StrictJSON.object(data, maxBytes: maxBytes) else {
        throw HintRefusal.invalid
    }
    let authority = OneSignUp.authority
    for key in ["agent_ref", "owner_ref"] {
        if let ref = value[key] as? [String: Any], ref.keys.contains(where: { authority.contains($0) }) {
            throw HintRefusal.authority
        }
    }
    let hintProperties = OneSignUp.properties("StartHint")
    try checkKeys(value, allowed: Array(hintProperties.keys))
    guard isVersionOne(value["v"]), let type = value["type"] as? String, type == hintProperties["type"]!["const"] as? String,
          OneSignUp.required("StartHint").allSatisfy({ value[$0] != nil }) else { throw HintRefusal.invalid }
    guard let platformId = value["platform"] as? String, OneSignUp.values("StartHint", "platform").contains(platformId),
          let platform = OneSignUp.platforms[platformId] else { throw HintRefusal.platform }
    guard let action = value["action"] as? String, OneSignUp.values("StartHint", "action").contains(action),
          (platform["actions"] as! [String]).contains(action) else { throw HintRefusal.invalid }
    for key in ["agent_ref", "owner_ref"] {
        if let ref = value[key] as? [String: Any], ref["kind"] as? String == "signer-label" { throw HintRefusal.authority }
    }
    let agentRule = platform["agentRef"] as! String
    if let agent = value["agent_ref"] {
        if agentRule == "none" { throw HintRefusal.ref }
        try checkRef(agent, kinds: platform["agentRefKinds"] as! [String])
    } else if agentRule == "required" {
        throw HintRefusal.ref
    }
    if let owner = value["owner_ref"] { try checkRef(owner, kinds: platform["ownerRefKinds"] as! [String]) }
    if let name = value["wanted_name"], !fullMatch(OneSignUp.pattern("StartHint", "wanted_name"), name) {
        throw HintRefusal.invalid
    }
    return value
}

/// A signer-label is opaque, random and written only by the signer.
public func isSignerLabel(_ value: Any?) -> Bool {
    fullMatch(OneSignUp.refKinds["signer-label"]!["pattern"] as! String, value)
}

public func isCustodyLabel(_ value: Any?) -> Bool {
    guard let label = value as? String else { return false }
    return OneSignUp.values("KeyMade", "custody").contains(label)
}

/// Step 5. Adopt only our own sign-up, approved, showing our own key.
public func adoptDecision(signer: Any, approval: Any) -> AdoptOutcome {
    let properties = OneSignUp.properties("ApprovalState")
    let idPattern = OneSignUp.pattern("ApprovalState", "signup_id")
    let keyPattern = OneSignUp.pattern("ApprovalState", "public_key")
    guard let own = signer as? [String: Any], own.count == 2,
          fullMatch(idPattern, own["signup_id"]), fullMatch(keyPattern, own["public_key"]),
          let shown = approval as? [String: Any], shown.keys.allSatisfy({ properties[$0] != nil }),
          OneSignUp.required("ApprovalState").allSatisfy({ shown[$0] != nil }),
          fullMatch(idPattern, shown["signup_id"]), fullMatch(keyPattern, shown["public_key"]),
          let state = shown["state"] as? String, OneSignUp.values("ApprovalState", "state").contains(state),
          shown["viz_domain"] == nil || fullMatch(OneSignUp.pattern("ApprovalState", "viz_domain"), shown["viz_domain"])
    else { return .refuse(code: "E_ADOPT_INVALID") }
    if shown["signup_id"] as? String != own["signup_id"] as? String { return .refuse(code: "E_ADOPT_SIGNUP_MISMATCH") }
    if state == "pending" { return .wait }
    if state != "approved" { return .refuse(code: "E_ADOPT_NOT_APPROVED") }
    if shown["public_key"] as? String != own["public_key"] as? String { return .refuse(code: "E_ADOPT_KEY_MISMATCH") }
    guard let domain = shown["viz_domain"] as? String else { return .refuse(code: "E_ADOPT_INVALID") }
    return .adopt(vizDomain: domain)
}

/// Step 3. The three public AskFields a signer adds to its signed sign-up
/// request (ELU-1245): exact keys, a listed platform, a ref whose value fits its
/// kind's pattern, and a listed custody label. Reported, never proven.
public func isValidAskFields(_ value: Any?) -> Bool {
    guard let object = value as? [String: Any],
          Set(object.keys) == Set(OneSignUp.required("AskFields")),
          Set(object.keys) == Set(OneSignUp.properties("AskFields").keys),
          let platform = object["platform"] as? String, OneSignUp.values("AskFields", "platform").contains(platform),
          let custody = object["custody_reported"] as? String, OneSignUp.values("AskFields", "custody_reported").contains(custody),
          let ref = object["platform_ref"] as? [String: Any], Set(ref.keys) == Set(["kind", "value"]),
          let kind = ref["kind"] as? String, let rule = OneSignUp.refKinds[kind] else { return false }
    return fullMatch(rule["pattern"] as! String, ref["value"])
}
