import Foundation
import Security
import SignerHostCore

struct KeychainStateRecord {
    let ledgerID: String
    let revision: UInt64
    let data: Data
}

/// One unique DP Keychain item contains the complete authoritative state.
/// Generic is a searchable version predicate, never secret material.
final class MacKeychainStorage {
    private let runtime: any MacRuntimeChecking
    private let items: any SecItemAccess
    private let makeContext: () -> any MacAuthenticationContext
    private let service = "ai.zipviz.signer.state.v1"
    private let account = "authoritative-state"
    private let maximumBytes = 2 * 1024 * 1024
    init(runtime: any MacRuntimeChecking, items: any SecItemAccess,
         makeContext: @escaping () -> any MacAuthenticationContext = nonInteractiveContext) {
        self.runtime = runtime; self.items = items; self.makeContext = makeContext
    }
    private func identity(_ accessGroup: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecUseDataProtectionKeychain as String: true,
         kSecAttrAccessGroup as String: accessGroup,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false]
    }
    static func revisionToken(ledgerID: String, revision: UInt64) throws -> Data {
        guard UUID(uuidString: ledgerID) != nil, ledgerID.utf8.count == 36, revision > 0 else { throw HostFailure.protocolViolation }
        var value = Data(ledgerID.utf8)
        value.append(0)
        var integer = revision.bigEndian
        withUnsafeBytes(of: &integer) { value.append(contentsOf: $0) }
        return value
    }
    private static func decodeToken(_ token: Data) throws -> (String, UInt64) {
        guard token.count == 45, token[36] == 0, let id = String(data: token.prefix(36), encoding: .utf8),
              UUID(uuidString: id) != nil else { throw HostFailure.protocolViolation }
        let revision = token.suffix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        guard revision > 0 else { throw HostFailure.protocolViolation }
        return (id, revision)
    }
    func load() throws -> KeychainStateRecord? {
        let verified = try runtime.validate()
        let context = makeContext(); context.interactionNotAllowed = true
        defer { context.invalidate() }
        var query = identity(verified.accessGroup)
        query[kSecUseAuthenticationContext as String] = context.secItemValue
        query[kSecReturnAttributes as String] = true
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        let (status, result) = items.copyMatching(query)
        if status == errSecItemNotFound { return nil }
        try checkKeychainStatus(status)
        guard let record = result as? [String: Any],
              let token = record[kSecAttrGeneric as String] as? Data,
              let data = record[kSecValueData as String] as? Data,
              data.count <= maximumBytes else { throw HostFailure.protocolViolation }
        let (ledgerID, revision) = try Self.decodeToken(token)
        return KeychainStateRecord(ledgerID: ledgerID, revision: revision, data: data)
    }
    func compareAndSwap(expectedRevision: UInt64?, next: KeychainStateRecord) throws -> Bool {
        let verified = try runtime.validate()
        guard next.data.count <= maximumBytes else { throw HostFailure.protocolViolation }
        let nextToken = try Self.revisionToken(ledgerID: next.ledgerID, revision: next.revision)
        let context = makeContext(); context.interactionNotAllowed = true
        defer { context.invalidate() }
        var query = identity(verified.accessGroup)
        query[kSecUseAuthenticationContext as String] = context.secItemValue
        if let expectedRevision {
            let (expectedNext, overflow) = expectedRevision.addingReportingOverflow(1)
            guard !overflow, next.revision == expectedNext else { throw HostFailure.protocolViolation }
            query[kSecAttrGeneric as String] = try Self.revisionToken(ledgerID: next.ledgerID, revision: expectedRevision)
            // No read-return flags or match-limit keys are accepted in this query.
            // securityd matches generic and updates both fields in one transaction.
            let status = items.update(query, attributes: [
                kSecAttrGeneric as String: nextToken, kSecValueData as String: next.data,
            ])
            if status == errSecItemNotFound { return false }
            try checkKeychainStatus(status)
            return true
        }
        guard next.revision == 1 else { throw HostFailure.protocolViolation }
        query[kSecAttrGeneric as String] = nextToken
        query[kSecValueData as String] = next.data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = items.add(query)
        if status == errSecDuplicateItem { return false }
        try checkKeychainStatus(status)
        return true
    }
}
