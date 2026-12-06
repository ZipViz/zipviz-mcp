import CryptoKit
import Darwin
import Foundation
import Security
import SignerHostCore

/// Owns the only application-controlled seed buffer. Security/CryptoKit may have
/// opaque internal copies; scoped lifetimes are not a claim of erasing those.
private final class OwnedSeedBuffer: ContiguousBytes {
    let pointer: UnsafeMutableRawPointer
    let count = 32
    private var wiped = false
    private let didWipe: ((UnsafeRawBufferPointer) -> Void)?
    init(didWipe: ((UnsafeRawBufferPointer) -> Void)?) {
        pointer = .allocate(byteCount: count, alignment: 16)
        pointer.initializeMemory(as: UInt8.self, repeating: 0, count: count)
        self.didWipe = didWipe
    }
    var mutable: UnsafeMutableRawBufferPointer { .init(start: pointer, count: count) }
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(.init(start: pointer, count: count))
    }
    func wipe() {
        guard !wiped else { return }
        _ = memset_s(pointer, count, 0, count)
        wiped = true
        didWipe?(.init(start: pointer, count: count))
    }
    deinit { wipe(); pointer.deallocate() }
}

final class MacSeedVault {
    private let runtime: any MacRuntimeChecking
    private let items: any SecItemAccess
    private let accessControl: any SeedAccessControlMaking
    private let random: any RandomByteFilling
    private let now: () -> Int64
    private let cancelled: () -> Bool
    private let didWipe: ((UnsafeRawBufferPointer) -> Void)?
    private let makeContext: () -> any MacAuthenticationContext
    private let service = "ai.zipviz.signer.seed.v1"
    init(runtime: any MacRuntimeChecking, items: any SecItemAccess, accessControl: any SeedAccessControlMaking,
         random: any RandomByteFilling, now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
         cancelled: @escaping () -> Bool = { Task.isCancelled },
         makeContext: @escaping () -> any MacAuthenticationContext = nonInteractiveContext,
         didWipe: ((UnsafeRawBufferPointer) -> Void)? = nil) {
        self.runtime = runtime; self.items = items; self.accessControl = accessControl; self.random = random
        self.now = now; self.cancelled = cancelled; self.makeContext = makeContext; self.didWipe = didWipe
    }
    private func identity(_ group: String, credentialRef: String? = nil) -> [String: Any] {
        var value: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                  kSecUseDataProtectionKeychain as String: true,
                                  kSecAttrAccessGroup as String: group,
                                  kSecAttrService as String: service,
                                  kSecAttrSynchronizable as String: false]
        if let credentialRef { value[kSecAttrAccount as String] = credentialRef }
        return value
    }
    private func checkReference(_ value: String) throws {
        guard !value.isEmpty, value.utf8.count <= 128,
              value.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) == (value.startIndex..<value.endIndex) else { throw HostFailure.protocolViolation }
    }
    private func checkCancelled() throws { if cancelled() { throw HostFailure.cancelled } }
    func sign(credentialRef: String, expectedPublicKey: String, canonical: Data, authorization: any OwnerAuthorizationTicket,
              ownerProof: Bool = false) throws -> Data {
        try autoreleasepool {
            try signInScope(credentialRef: credentialRef, expectedPublicKey: expectedPublicKey, canonical: canonical,
                            authorization: authorization, ownerProof: ownerProof)
        }
    }
    private func signInScope(credentialRef: String, expectedPublicKey: String, canonical: Data,
                             authorization: any OwnerAuthorizationTicket, ownerProof: Bool) throws -> Data {
        let verified = try runtime.validate()
        try checkReference(credentialRef)
        guard expectedPublicKey.utf8.count == 64,
              expectedPublicKey.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              let ticket = authorization as? MacOwnerAuthorizationTicket else { throw HostFailure.ownerDenied }
        try checkCancelled()
        let context = try ticket.claimSigning(credential: credentialRef, publicKey: expectedPublicKey, canonical: canonical,
                                              now: now(), ownerProof: ownerProof)
        defer { ticket.finishSecretAccess() }
        var query = identity(verified.accessGroup, credentialRef: credentialRef)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context
        let (status, result) = items.copyMatching(query)
        try checkKeychainStatus(status)
        // CFData belongs to Security. Copy directly into the owned wipeable
        // buffer without creating an additional Swift Data seed cache.
        guard let result, CFGetTypeID(result as CFTypeRef) == CFDataGetTypeID() else { throw HostFailure.protocolViolation }
        let seed = unsafeBitCast(result as AnyObject, to: CFData.self)
        guard CFDataGetLength(seed) == 32, let source = CFDataGetBytePtr(seed) else { throw HostFailure.protocolViolation }
        let owned = OwnedSeedBuffer(didWipe: didWipe)
        defer { owned.wipe() }
        owned.pointer.copyMemory(from: source, byteCount: 32)
        try checkCancelled()
        do {
            let key = try Curve25519.Signing.PrivateKey(rawRepresentation: owned)
            let actual = key.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined()
            guard actual == expectedPublicKey else { throw HostFailure.bindingChanged }
            let signature = try key.signature(for: canonical)
            try checkCancelled()
            return signature
        } catch let failure as HostFailure { throw failure }
        catch { throw HostFailure.unavailable }
    }
    func create(operationID: String, authorization: any OwnerAuthorizationTicket) throws -> CredentialDescriptor {
        try autoreleasepool { try createInScope(operationID: operationID, authorization: authorization) }
    }
    private func createInScope(operationID: String, authorization: any OwnerAuthorizationTicket) throws -> CredentialDescriptor {
        let verified = try runtime.validate()
        try checkReference(operationID)
        guard let ticket = authorization as? MacOwnerAuthorizationTicket else { throw HostFailure.ownerDenied }
        try checkCancelled()
        let context = try ticket.claimCreation(operationID: operationID, now: now())
        defer { ticket.finishSecretAccess() }
        let owned = OwnedSeedBuffer(didWipe: didWipe)
        defer { owned.wipe() }
        try random.fill(owned.mutable)
        try checkCancelled()
        do {
            let key = try Curve25519.Signing.PrivateKey(rawRepresentation: owned)
            let publicKey = key.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined()
            var item = identity(verified.accessGroup, credentialRef: operationID)
            item[kSecAttrLabel as String] = "zipviz-ed25519:" + publicKey
            item[kSecAttrAccessControl as String] = try accessControl.make(accessibility: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                                         flags: .userPresence)
            item[kSecUseAuthenticationContext as String] = context
            let status = owned.withUnsafeBytes { items.addSeed(item, seed: $0) }
            try checkKeychainStatus(status) // duplicates are never updated or replaced
            try checkCancelled()
            return CredentialDescriptor(credentialRef: operationID, publicKey: publicKey)
        } catch let failure as HostFailure { throw failure }
        catch { throw HostFailure.unavailable }
    }
    func publicInventory() throws -> [CredentialDescriptor] {
        let verified = try runtime.validate()
        let context = makeContext(); context.interactionNotAllowed = true
        defer { context.invalidate() }
        var query = identity(verified.accessGroup)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        query[kSecUseAuthenticationContext as String] = context.secItemValue
        let (status, result) = items.copyMatching(query)
        if status == errSecItemNotFound { return [] }
        try checkKeychainStatus(status)
        guard let records = result as? [[String: Any]], records.count <= 1024 else { throw HostFailure.protocolViolation }
        return try records.map { record in
            guard record[kSecValueData as String] == nil,
                  let ref = record[kSecAttrAccount as String] as? String,
                  let label = record[kSecAttrLabel as String] as? String, label.hasPrefix("zipviz-ed25519:") else {
                throw HostFailure.protocolViolation
            }
            try checkReference(ref)
            let publicKey = String(label.dropFirst("zipviz-ed25519:".count))
            guard publicKey.utf8.count == 64, publicKey.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
                throw HostFailure.protocolViolation
            }
            return CredentialDescriptor(credentialRef: ref, publicKey: publicKey)
        }
    }
}
