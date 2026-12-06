import Foundation
import LocalAuthentication
import Security
import SignerHostCore

enum MacAdapterError: Error { case invalidState, cryptoFailure }
protocol SecItemAccess {
    func copyMatching(_ query: [String: Any]) -> (OSStatus, Any?)
    func add(_ attributes: [String: Any]) -> OSStatus
    func addSeed(_ attributes: [String: Any], seed: UnsafeRawBufferPointer) -> OSStatus
    func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus
}
struct SystemSecItemAccess: SecItemAccess {
    func copyMatching(_ query: [String: Any]) -> (OSStatus, Any?) {
        var value: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &value)
        return (status, value)
    }
    func add(_ attributes: [String: Any]) -> OSStatus { SecItemAdd(attributes as CFDictionary, nil) }
    func addSeed(_ attributes: [String: Any], seed: UnsafeRawBufferPointer) -> OSStatus {
        guard let base = seed.baseAddress,
              let borrowed = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, base.assumingMemoryBound(to: UInt8.self),
                                                        seed.count, kCFAllocatorNull) else { return errSecParam }
        var item = attributes
        item[kSecValueData as String] = borrowed
        return SecItemAdd(item as CFDictionary, nil)
    }
    func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus {
        SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    }
}
protocol SeedAccessControlMaking {
    func make(accessibility: CFString, flags: SecAccessControlCreateFlags) throws -> Any
}
struct SystemSeedAccessControl: SeedAccessControlMaking {
    func make(accessibility: CFString, flags: SecAccessControlCreateFlags) throws -> Any {
        var error: Unmanaged<CFError>?
        guard let value = SecAccessControlCreateWithFlags(nil, accessibility, flags, &error) else {
            throw HostFailure.unavailable
        }
        return value
    }
}
protocol RandomByteFilling { func fill(_ buffer: UnsafeMutableRawBufferPointer) throws }
struct SystemRandomBytes: RandomByteFilling {
    func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress,
              SecRandomCopyBytes(kSecRandomDefault, buffer.count, base) == errSecSuccess else { throw MacAdapterError.cryptoFailure }
    }
}
protocol NonInteractiveContextChecking: AnyObject { var interactionNotAllowed: Bool { get set } }
extension LAContext: NonInteractiveContextChecking {}
protocol MacAuthenticationContext: NonInteractiveContextChecking {
    var secItemValue: AnyObject { get }
    func invalidate()
}
final class SystemAuthenticationContext: MacAuthenticationContext {
    let context: LAContext
    init(_ context: LAContext = LAContext()) { self.context = context }
    var interactionNotAllowed: Bool {
        get { context.interactionNotAllowed }
        set { context.interactionNotAllowed = newValue }
    }
    var secItemValue: AnyObject { context }
    func invalidate() { context.invalidate() }
}
func nonInteractiveContext() -> any MacAuthenticationContext {
    let value = SystemAuthenticationContext()
    value.interactionNotAllowed = true
    return value
}
func checkKeychainStatus(_ status: OSStatus) throws {
    switch status {
    case errSecSuccess: return
    case errSecInteractionNotAllowed, errSecNotAvailable: throw HostFailure.locked
    case errSecAuthFailed: throw HostFailure.ownerDenied
    case errSecUserCanceled: throw HostFailure.cancelled
    case errSecItemNotFound: throw HostFailure.unlinked
    case errSecDuplicateItem: throw HostFailure.bindingChanged
    default: throw HostFailure.unavailable
    }
}
