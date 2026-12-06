import Foundation
/// Limits remain defined by the one generated public signer contract.
public enum SignerPolicy {
    public static var maxFrameBytes: Int { SignerWireSchema.metadata["maxFrameBytes"] as! Int }
    public static var pendingLifetimeMs: Int64 { Int64(SignerWireSchema.metadata["pendingLifetimeMs"] as! Int) }
    public static var maxPending: Int { SignerWireSchema.metadata["maxPending"] as! Int }
    public static var maxMessageBytes: Int { 1024 * 1024 }
}
