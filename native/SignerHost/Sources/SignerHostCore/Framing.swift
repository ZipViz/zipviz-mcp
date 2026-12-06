import Foundation
import SignerContracts
public struct BoundedJSONLFramer {
    private var buffer = Data()
    private var failed = false
    private let maxBytes: Int
    public init(maxBytes: Int = SignerPolicy.maxFrameBytes) { self.maxBytes = max(1,min(maxBytes,SignerPolicy.maxFrameBytes)) }
    public mutating func append(_ chunk: Data) throws -> [Data] {
        guard !failed else { throw HostFailure.protocolViolation }
        var frames: [Data] = []
        for byte in chunk {
            if byte == 10 {
                guard !buffer.isEmpty else { failed=true; throw HostFailure.protocolViolation }
                frames.append(buffer); buffer.removeAll(keepingCapacity:true)
            } else {
                guard buffer.count < maxBytes else { failed=true;buffer.removeAll();throw HostFailure.protocolViolation }
                buffer.append(byte)
            }
        }
        return frames
    }
    public mutating func finish() throws { guard !failed,buffer.isEmpty else { failed=true;throw HostFailure.protocolViolation } }
}
