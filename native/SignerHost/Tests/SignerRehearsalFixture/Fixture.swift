// Test executable only. No SignerHostMac, Keychain, native UI or network ports.
import Foundation
import CryptoKit
import SignerContracts
import SignerHostCore

private func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }
private func now() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

private final class MemoryStore: ProtectedStateStore {
    var document: ProtectedStateDocument
    init(_ document: ProtectedStateDocument) { self.document = document }
    func load() throws -> ProtectedStateDocument? { document }
    func compareAndSwap(expectedRevision: UInt64?, newState: ProtectedStateDocument) throws -> Bool {
        guard document.revision == expectedRevision, document.ledgerID == newState.ledgerID else { return false }
        document = newState
        return true
    }
}
private final class FixtureTicket: OwnerAuthorizationTicket {
    let review: NativeOwnerReview
    var invalid = false
    init(_ review: NativeOwnerReview) { self.review = review }
    func validate(_ review: NativeOwnerReview) throws {
        guard !invalid, self.review == review, now() < review.expiresAt else { throw HostFailure.ownerDenied }
    }
    func invalidate() { invalid = true }
}
private final class SimulatedOwner: OwnerConsent {
    let link: AgentLink
    init(_ link: AgentLink) { self.link = link }
    func reviewAndAuthenticate(_ review: NativeOwnerReview) async throws -> any OwnerAuthorizationTicket {
        guard review.operation == .signMessage, review.subject == link.subject, review.domain == link.domain,
              review.publicKey == link.publicKey, review.credentialRef == link.credentialRef,
              (review.message?.utf8.count ?? 4097) <= 4096 else { throw HostFailure.ownerDenied }
        return FixtureTicket(review)
    }
}
private final class MemoryRegistry: RegistryOwner {
    let link: AgentLink
    init(_ link: AgentLink) { self.link = link }
    func checkIdentity(domain: String) async throws -> RegistryIdentity {
        guard domain == link.domain else { throw HostFailure.ineligible }
        return RegistryIdentity(domain: domain, publicKey: link.publicKey)
    }
}
private final class MemorySigner: SeedSigner {
    let key: Curve25519.Signing.PrivateKey
    init(_ key: Curve25519.Signing.PrivateKey) { self.key = key }
    func sign(credentialRef: String, expectedPublicKey: String, canonical: Data, authorization: any OwnerAuthorizationTicket) throws -> Data {
        guard let ticket = authorization as? FixtureTicket, ticket.review.credentialRef == credentialRef,
              ticket.review.canonical == canonical, ticket.review.publicKey == expectedPublicKey,
              expectedPublicKey == hex(key.publicKey.rawRepresentation) else { throw HostFailure.ownerDenied }
        try ticket.validate(ticket.review)
        return try key.signature(for: canonical)
    }
}
private final class FixtureHasher: CanonicalHasher {
    func sha256(_ canonical: Data) throws -> String { SHA256.hash(data: canonical).map { String(format: "%02x", $0) }.joined() }
}

@main struct RehearsalFixture {
    static func main() async {
        do {
            let args = Array(CommandLine.arguments.dropFirst())
            guard args.count == 2, args[0] == "--machine", ["a", "b"].contains(args[1]) else { throw HostFailure.ineligible }
            let machine = args[1], domain = "machine-\(machine).example.viz"
            let subject = AgentSubject(platformId: "buzz", platformOwnerRef: String(repeating: "f", count: 64), platformAgentRef: String(repeating: machine, count: 64))
            let key = Curve25519.Signing.PrivateKey(), publicKey = hex(key.publicKey.rawRepresentation)
            let link = AgentLink(subject: subject, domain: domain, publicKey: publicKey, credentialRef: "fixture-memory-only", revision: 1)
            let state = ProtectedStateDocument(revision: 1, links: [link], bindingRevisions: [BindingRevision(subject: subject, revision: 1)],
                credentials: [CredentialDescriptor(credentialRef: link.credentialRef, publicKey: publicKey)])
            let host = NativeSignerHost(store: MemoryStore(state), owner: SimulatedOwner(link), registry: MemoryRegistry(link),
                signer: MemorySigner(key), hasher: FixtureHasher(), clock: now)
            // Dedicated public descriptor pipe. Private material never serializes.
            let descriptor = FileHandle(fileDescriptor: 3, closeOnDealloc: true)
            descriptor.write(try JSONSerialization.data(withJSONObject: ["domain": domain, "publicKey": publicKey]))
            descriptor.write(Data([10])); try descriptor.close()
            // Bounded byte framing avoids readLine's allocation before a size check.
            var frame = Data()
            while let chunk = try FileHandle.standardInput.read(upToCount: 1), !chunk.isEmpty {
                if chunk[0] == 10 {
                    guard !frame.isEmpty else { throw HostFailure.protocolViolation }
                    let response = await host.handle(frame)
                    FileHandle.standardOutput.write(response); FileHandle.standardOutput.write(Data([10]))
                    frame.removeAll(keepingCapacity: true)
                } else {
                    frame.append(chunk)
                    guard frame.count <= 32768 else { throw HostFailure.protocolViolation }
                }
            }
            try await host.closeSession()
        } catch { fputs("Fixture signer failed.\n", stderr); exit(1) }
    }
}
