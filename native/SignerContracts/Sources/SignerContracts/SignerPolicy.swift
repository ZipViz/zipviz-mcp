import Foundation
/// Limits remain defined by the one generated public signer contract.
public enum SignerPolicy {
    public static var maxFrameBytes: Int { SignerWireSchema.metadata["maxFrameBytes"] as! Int }
    public static var pendingLifetimeMs: Int64 { Int64(SignerWireSchema.metadata["pendingLifetimeMs"] as! Int) }
    public static var maxPending: Int { SignerWireSchema.metadata["maxPending"] as! Int }
    public static var maxMessageBytes: Int {
        let definitions = SignerWireSchema.document["$defs"] as! [String: [String: Any]]
        let properties = definitions["Prepare"]!["properties"] as! [String: [String: Any]]
        return properties["message"]!["x-maxUtf8Bytes"] as! Int
    }
}

/// Shared syntax boundary for native signer identifiers and credentials.
public func matchesEntireSignerPattern(_ value: String, pattern: String) -> Bool {
    value.range(of: pattern, options: .regularExpression) == (value.startIndex..<value.endIndex)
}
