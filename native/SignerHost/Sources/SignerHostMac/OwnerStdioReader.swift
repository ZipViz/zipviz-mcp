import Foundation
import SignerContracts
import SignerHostCore

private final class StdioAdmission: @unchecked Sendable {
    private let lock = NSLock()
    private let limit: Int
    private let onClose: () -> Void
    private var active = 0
    private var closed = false
    init(limit: Int, onClose: @escaping () -> Void) { self.limit = limit; self.onClose = onClose }
    func admit() -> StdioPermit? {
        lock.lock(); defer { lock.unlock() }
        guard !closed, active < limit else { return nil }
        active += 1
        return StdioPermit { [self] in
            lock.lock(); active -= 1; lock.unlock()
        }
    }
    func close() {
        lock.lock()
        guard !closed else { lock.unlock(); return }
        closed = true; lock.unlock()
        onClose()
    }
}
private final class StdioPermit: @unchecked Sendable {
    private let lock = NSLock()
    private var completion: (() -> Void)?
    init(_ completion: @escaping () -> Void) { self.completion = completion }
    func finish() {
        lock.lock(); let callback = completion; completion = nil; lock.unlock()
        callback?()
    }
}

/// Bounded transport admission only. Reading never waits for an owner review:
/// overload closes the session, while EOF immediately invalidates pending work.
public enum OwnerStdioReader {
    public static func run(read: () throws -> Data?, dispatch: (Data, @escaping () -> Void) throws -> Void,
                           onClose: @escaping () -> Void, maxPending: Int = SignerPolicy.maxPending,
                           maxFrameBytes: Int = SignerPolicy.maxFrameBytes) throws {
        guard maxPending > 0, maxPending <= SignerPolicy.maxPending,
              maxFrameBytes > 0, maxFrameBytes <= SignerPolicy.maxFrameBytes else { throw HostFailure.protocolViolation }
        let admission = StdioAdmission(limit: maxPending, onClose: onClose)
        defer { admission.close() }
        var buffer = Data()
        while let chunk = try read(), !chunk.isEmpty {
            guard chunk.count <= 65536 else { throw HostFailure.protocolViolation }
            buffer.append(chunk)
            while let end = buffer.firstIndex(of: 10) {
                let frame = Data(buffer[..<end]); buffer.removeSubrange(...end)
                guard frame.count <= maxFrameBytes, let permit = admission.admit() else { throw HostFailure.protocolViolation }
                do { try dispatch(frame, { permit.finish() }) }
                catch { permit.finish(); throw error }
            }
            guard buffer.count <= maxFrameBytes else { throw HostFailure.protocolViolation }
        }
        guard buffer.isEmpty else { throw HostFailure.protocolViolation }
    }
}
