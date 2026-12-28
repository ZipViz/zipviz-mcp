import CoreFoundation
import Foundation
import Security
import SignerContracts
import SignerHostCore

// ELU-1247: start a sign-up for any ELU-1244 platform from the website or a plugin.
//
// The hand-off is a URL, zipviz-signer://start?hint=<base64url hint>, or the same
// bytes as one argument, --start-hint <base64url hint>. The hint is untrusted public
// data: it only opens the owner manager with that agent fixed on screen. It never
// makes or picks a key, never approves, and never skips the native review and
// Touch ID or password check that every change already needs.
//
// Switched off: the app honors a hint only when its own Info.plist says
// ZipVizSignUpStart = true. Packaging writes neither that key nor a URL scheme
// today, so every bundle refuses hints until a later ticket turns it on.

public enum SignUpStartSwitch {
    public static let infoKey = "ZipVizSignUpStart"
    public static func enabled(_ info: [String: Any]?) -> Bool {
        guard let value = info?[infoKey] as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID() else { return false }
        return value.boolValue
    }
}

public enum SignUpStartLink {
    public static let scheme = "zipviz-signer"
    public static let host = "start"
    public static let argument = "--start-hint"
    /// Base64url without padding for the 2048-byte contract limit.
    static let maxEncodedLength = 2731

    /// Accepts exactly zipviz-signer://start?hint=<base64url>. Nothing else.
    public static func hintBytes(url: URL) throws -> Data {
        guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              parts.scheme?.lowercased() == scheme, parts.host == host, parts.user == nil, parts.password == nil,
              parts.port == nil, parts.path.isEmpty, parts.fragment == nil,
              let encodedQuery = parts.percentEncodedQuery, encodedQuery.hasPrefix("hint="),
              !encodedQuery.contains("&"), !encodedQuery.contains("%") else { throw HintRefusal.invalid }
        return try hintBytes(encoded: String(encodedQuery.dropFirst(5)))
    }

    public static func hintBytes(encoded: String) throws -> Data {
        guard !encoded.isEmpty, encoded.utf8.count <= maxEncodedLength,
              encoded.utf8.allSatisfy({ ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || ($0 >= 48 && $0 <= 57) || $0 == 45 || $0 == 95 }),
              encoded.utf8.count % 4 != 1 else { throw HintRefusal.invalid }
        var standard = encoded.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.utf8.count % 4) % 4)
        guard let data = Data(base64Encoded: standard), !data.isEmpty else { throw HintRefusal.invalid }
        return data
    }
}

/// A signer-label: sl1_ plus 128 random bits, base64url. Never derived from the
/// machine, the user or a path.
public enum SignerLabel {
    public static func make() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return "" }
        return "sl1_" + Data(bytes).base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}

/// A parsed start hint turned into the fixed owner-manager route for one agent.
public struct SignUpStartRoute: Equatable {
    public static let custody = "mac-app"
    /// The subject's owner reference when the platform gives none. Parentheses fit
    /// no ref pattern, so it can never collide with a real reference.
    public static let noOwnerRef = "(none)"

    public let platform: String
    public let action: String
    public let agentRef: SignUpPlatformRef
    /// True when the platform gave no agent reference and the signer made a label.
    public let agentRefAssigned: Bool
    public let ownerRef: SignUpPlatformRef?
    public let wantedName: String?
    public let owner: OwnerAgentRoute
    public let report: SignUpReport
    /// The hint's own public fields, without any label the signer made, so the
    /// same hint sent twice is recognized as the same request.
    let hintKey: String

    public init(hint data: Data, makeLabel: () -> String) throws {
        let hint = try parseStartHint(data)
        func ref(_ key: String) -> SignUpPlatformRef? {
            guard let value = hint[key] as? [String: Any] else { return nil }
            return SignUpPlatformRef(kind: value["kind"] as! String, value: value["value"] as! String)
        }
        platform = hint["platform"] as! String
        action = hint["action"] as! String
        wantedName = hint["wanted_name"] as? String
        ownerRef = ref("owner_ref")
        if let given = ref("agent_ref") {
            agentRef = given; agentRefAssigned = false
        } else {
            let label = makeLabel()
            guard isSignerLabel(label) else { throw HostFailure.unavailable }
            agentRef = SignUpPlatformRef(kind: "signer-label", value: label); agentRefAssigned = true
        }
        let subject = AgentSubject(platformId: platform, platformOwnerRef: ownerRef?.value ?? Self.noOwnerRef,
                                   platformAgentRef: agentRef.value)
        owner = try OwnerAgentRoute(subject: subject, action: action)
        report = SignUpReport(platform: platform, platformRef: agentRef, custody: Self.custody)
        guard isValidAskFields(report.askFields) else { throw HostFailure.protocolViolation }
        let key: [String: Any] = ["platform": platform, "action": action,
            "agent": agentRefAssigned ? "" : agentRef.kind + ":" + agentRef.value,
            "owner": ownerRef.map { $0.kind + ":" + $0.value } ?? "", "name": wantedName ?? ""]
        hintKey = String(decoding: try JSONSerialization.data(withJSONObject: key, options: [.sortedKeys]), as: UTF8.self)
    }
}

/// What the owner manager shows for a hinted start. Nothing is preselected.
public struct SignUpStartPresentation: Equatable {
    public let agentFrozen = true
    public let preselectedCredential: CredentialDescriptor? = nil
    public let requiresNativeReview = true
    public let registrationName: String
    public init(_ route: SignUpStartRoute) { registrationName = route.wantedName ?? "" }
}

public enum SignUpStartDecision: Equatable { case open, focus, refuse }

/// Once an agent is on screen, no hint can replace it. The same hint only brings
/// the window forward; an empty window is taken only when idle and untouched.
public struct SignUpStartGate {
    public private(set) var current: SignUpStartRoute?
    private let fixed: OwnerAgentRoute?
    public init(fixed: OwnerAgentRoute? = nil) { self.fixed = fixed }

    public mutating func offer(_ route: SignUpStartRoute, busy: Bool, formTouched: Bool) -> SignUpStartDecision {
        if let fixed { return fixed == route.owner ? .focus : .refuse }
        if let current { return current.hintKey == route.hintKey ? .focus : .refuse }
        guard !busy, !formTouched else { return .refuse }
        current = route
        return .open
    }
}
