import CoreFoundation
import Foundation
import SignerContracts
import SignerHostCore

// ELU-1252: the Mac side of the Buzz link through the signer.
//
// Switched off: the app honors --nostr-link only when its own Info.plist says
// ZipVizNostrLink = true. Packaging writes no such key, so every bundle refuses
// it before AppKit or any Keychain work. Turning it on is a packaging change for
// a signed release (ELU-1257), Stu's go, and the registry's NOSTR_LINKS_ENABLED.
public enum NostrLinkSwitch {
    public static let infoKey = NostrLinkContract.infoKey
    public static func enabled(_ info: [String: Any]?) -> Bool {
        guard let value = info?[infoKey] as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID() else { return false }
        return value.boolValue
    }
}

/// The registry's Nostr link routes over the fixed-origin native transport.
public final class NativeNostrLinkRegistry: NostrLinkRegistry {
    private let http: any RegistryHTTP
    public init(http: any RegistryHTTP = NativeRegistryTransport()) { self.http = http }
    private static func check(_ domain: String, _ nostrPubkey: String, _ purpose: String) throws {
        guard NostrLinkContract.purposes.contains(purpose), RegistryHTTPPolicy.nostrLinkDomain(domain),
              nostrPubkey.utf8.count == 64, nostrPubkey.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) })
        else { throw HostFailure.protocolViolation }
    }
    public func challenge(domain: String, nostrPubkey: String, purpose: String) async throws -> NostrLinkHTTPResponse {
        try Self.check(domain, nostrPubkey, purpose)
        let response = try await http.request(path: "/v1/agent/\(domain)/links/nostr/\(nostrPubkey)/challenge?purpose=\(purpose)", method: .get, body: nil)
        return NostrLinkHTTPResponse(status: response.status, body: response.body)
    }
    public func submit(domain: String, nostrPubkey: String, purpose: String, consent: Data) async throws -> NostrLinkHTTPResponse {
        try Self.check(domain, nostrPubkey, purpose)
        let path = purpose == "link" ? "/v1/agent/\(domain)/links/nostr" : "/v1/agent/\(domain)/links/nostr/\(nostrPubkey)/revoke"
        let response = try await http.request(path: path, method: .post, body: consent)
        return NostrLinkHTTPResponse(status: response.status, body: response.body)
    }
}
