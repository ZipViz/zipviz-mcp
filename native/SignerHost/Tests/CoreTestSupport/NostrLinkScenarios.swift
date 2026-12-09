import Foundation
import SignerContracts
import SignerHostCore

/// Acceptance for the signer side, with fake ports only: a fake
/// registry that follows the registry's link rules, fake owner review and a fake
/// seed signer. Synthetic .example.viz data; patterned made-up keys.
public enum NostrLinkScenarios {
    final class LinkRegistry: NostrLinkRegistry {
        var now: () -> Int64
        var incarnation = String(repeating: "0f", count: 16)
        var consumed = 0
        var live: (generation: Int, active: Bool)?
        var evidence: [Data] = []
        var tamper: (([String: Any]) -> [String: Any])?
        /// Rewrites a successful submit answer, to test drift from the registry's shape.
        var answer: (([String: Any]) -> [String: Any])?
        var reads = 0
        init(now: @escaping () -> Int64) { self.now = now }
        func statement(_ f: [String: Any]) -> String {
            NostrLinkChecks.statement(purpose: f["purpose"] as! String, domain: f["domain"] as! String, ed25519Key: f["ed25519_key"] as! String,
                nostrPubkey: f["nostr_pubkey"] as! String, incarnation: f["incarnation"] as! String, revision: Int64(f["revision"] as! Int),
                generation: Int64(f["generation"] as! Int), issuedAt: f["issued_at"] as! Int64, expiresAt: f["expires_at"] as! Int64)
        }
        func challenge(domain: String, nostrPubkey: String, purpose: String, edKey: String) -> [String: Any]? {
            if purpose == "revoke" && live?.active != true { return nil }
            let generation = purpose == "link" ? consumed + 1 : live!.generation
            let issued = now()
            var f: [String: Any] = ["v": NostrLinkContract.version, "purpose": purpose, "domain": domain, "ed25519_key": edKey,
                                    "nostr_pubkey": nostrPubkey, "incarnation": incarnation, "revision": 0, "generation": generation,
                                    "issued_at": issued, "expires_at": issued + 600000]
            if let tamper { f = tamper(f) }
            let text = f["statement"] as? String ?? statement(f)
            f["statement"] = text
            f["nostr_event_template"] = ["kind": 30388, "tags": [["d", f["domain"]!], ["p", f["nostr_pubkey"]!], ["v", NostrLinkContract.version]], "content": text]
            return f
        }
        var edKey = ""
        func challenge(domain: String, nostrPubkey: String, purpose: String) async throws -> NostrLinkHTTPResponse {
            reads += 1
            guard let body = challenge(domain: domain, nostrPubkey: nostrPubkey, purpose: purpose, edKey: edKey) else {
                return NostrLinkHTTPResponse(status: 404, body: Data(#"{"error":"not found","code":"E_LINK_NOT_FOUND"}"#.utf8))
            }
            return NostrLinkHTTPResponse(status: 200, body: try JSONSerialization.data(withJSONObject: body))
        }
        func submit(domain: String, nostrPubkey: String, purpose: String, consent: Data) async throws -> NostrLinkHTTPResponse {
            func reply(_ status: Int, _ body: [String: Any]) throws -> NostrLinkHTTPResponse {
                NostrLinkHTTPResponse(status: status, body: try JSONSerialization.data(withJSONObject: body))
            }
            if evidence.contains(consent) { return try reply(409, ["code": "E_REPLAY"]) }
            let doc = try JSONSerialization.jsonObject(with: consent) as! [String: Any]
            let parts = (doc["statement"] as! String).split(separator: ":", omittingEmptySubsequences: false)
            let generation = Int(parts[10])!
            let both = doc["ed25519_sig"] != nil && doc["nostr_event"] != nil
            if purpose == "link" {
                guard both else { return try reply(403, ["code": "E_CONSENT_SIGNERS"]) }
                guard generation == consumed + 1 else { return try reply(409, ["code": "E_GENERATION_ORDER"]) }
                consumed = generation; live = (generation, true)
            } else {
                guard live?.active == true, live?.generation == generation else { return try reply(404, ["code": "E_LINK_NOT_FOUND"]) }
                live = (generation, false)
            }
            evidence.append(consent)
            // The registry's exact answers: a revoke answer carries no generation.
            var body: [String: Any] = ["proof_id": "00000000-0000-4000-8000-000000000001", "domain": domain, "subject": nostrPubkey,
                                       "status": purpose == "link" ? "active" : "revoked"]
            if purpose == "link" { body["generation"] = generation }
            body[purpose == "link" ? "verified_at" : "revoked_at"] = now()
            return try reply(purpose == "link" ? 201 : 200, answer?(body) ?? body)
        }
    }

    public static func run() async throws -> Int {
        var count = 0
        func check(_ condition: Bool, _ label: String) throws {
            guard condition else { throw NSError(domain: "Nostr link assertion: " + label, code: 1) }; count += 1
        }
        let agent = String(repeating: "ab", count: 32), other = String(repeating: "bc", count: 32)
        let vizKey = String(repeating: "ed", count: 32)
        let subject = AgentSubject(platformId: "buzz", platformOwnerRef: String(repeating: "a", count: 64), platformAgentRef: agent)
        let link = AgentLink(subject: subject, domain: "first.example.viz", publicKey: vizKey, credentialRef: "first-credential", revision: 1)

        func setup() -> (NostrLinkCoordinator, LinkRegistry, FakeOwner, FakeSigner, FakeClock, FakeRegistry) {
            let clock = FakeClock(), owner = FakeOwner(), signer = FakeSigner(), identity = FakeRegistry()
            identity.identities[link.domain] = RegistryIdentity(domain: link.domain, publicKey: link.publicKey)
            let registry = LinkRegistry(now: { clock.now }); registry.edKey = vizKey
            let store = FakeStore(ProtectedStateDocument(revision: 1, links: [link], bindingRevisions: [BindingRevision(subject: subject, revision: 1)],
                                                         credentials: [CredentialDescriptor(credentialRef: link.credentialRef, publicKey: link.publicKey)]))
            let coordinator = NostrLinkCoordinator(store: store, owner: owner, identity: identity, registry: registry, signer: signer,
                                                   hasher: FakeHasher(), clock: { clock.now })
            return (coordinator, registry, owner, signer, clock, identity)
        }
        /// The agent's half as Buzz would sign it (synthetic sig, real id).
        func agentEvent(_ registry: LinkRegistry, clock: FakeClock, purpose: String = "link", pubkey: String? = nil, content: String? = nil) throws -> [String: Any] {
            let fresh = registry.challenge(domain: link.domain, nostrPubkey: agent, purpose: purpose, edKey: vizKey)!
            let statement = content ?? (fresh["statement"] as! String)
            let event = NostrEvent(id: String(repeating: "0", count: 64), pubkey: pubkey ?? agent, createdAt: clock.now / 1000, kind: 30388,
                                   tags: [["d", link.domain], ["p", agent], ["v", NostrLinkContract.version]], content: statement,
                                   sig: String(repeating: "5a", count: 64))
            let id = try FakeHasher().sha256(NostrLinkChecks.serialization(event))
            return ["id": id, "pubkey": event.pubkey, "created_at": event.createdAt, "kind": 30388, "tags": event.tags, "content": statement, "sig": event.sig]
        }
        func request(_ purpose: String, event: [String: Any]?, domain: String = "first.example.viz") throws -> NostrLinkRequest {
            let object: [String: Any] = ["v": 1, "purpose": purpose, "domain": domain, "nostr_event": event ?? NSNull(),
                "subject": ["platformId": "buzz", "platformOwnerRef": subject.platformOwnerRef, "platformAgentRef": agent]]
            let encoded = try JSONSerialization.data(withJSONObject: object).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            return try NostrLinkRequest(encoded: encoded)
        }
        func refusal(_ body: () async throws -> Data) async -> String {
            do { _ = try await body(); return "ok" }
            catch let refusal as NostrLinkRefusal { return refusal.rawValue }
            catch let failure as HostFailure { return failure.rawValue }
            catch { return "unexpected" }
        }

        // A link produces both halves over the exact fixed statement.
        do {
            let (coordinator, registry, owner, signer, clock, _) = setup()
            let event = try agentEvent(registry, clock: clock)
            clock.now += 20000 // The registry mints a new issued_at on the signer's reread.
            let result = try await coordinator.run(try request("link", event: event))
            let parsed = try JSONSerialization.jsonObject(with: result) as! [String: Any]
            try check(parsed["status"] as? String == "active" && parsed["generation"] as? Int == 1, "link result")
            try check(Set(parsed.keys) == Set(NostrLinkContract.resultKeys), "result shape")
            try check(owner.reviews.count == 1 && owner.reviews[0].operation == .nostrLink, "one review, nostr-link operation")
            let statement = event["content"] as! String
            try check(owner.reviews[0].canonical == Data(statement.utf8), "review shows the exact statement")
            try check(owner.reviews[0].credentialRef == link.credentialRef && owner.reviews[0].publicKey == vizKey, "linked credential")
            try check(signer.calls.count == 1 && signer.calls[0].2 == Data(statement.utf8), "the .viz half signs the agent's statement")
            let doc = try JSONSerialization.jsonObject(with: registry.evidence[0]) as! [String: Any]
            try check(doc["statement"] as? String == statement, "submitted statement")
            try check((doc["nostr_event"] as! [String: Any])["content"] as? String == statement, "both halves, same statement")
            try check((doc["nostr_event"] as! [String: Any])["id"] as? String == event["id"] as? String, "agent half unchanged")
            try check(owner.tickets.allSatisfy { $0.invalidated }, "authorization ended")
        }

        // One-sided, swapped, expired or wrong-agent requests are refused before any signature is asked for.
        let challengeFaults: [(String, ([String: Any]) -> [String: Any], String)] = [
            ("swapped", { var f = $0; f["ed25519_key"] = agent; f["nostr_pubkey"] = vizKey; return f }, "E_LINK_SWAPPED"),
            ("expired", { var f = $0; f["expires_at"] = (f["issued_at"] as! Int64) - 1; return f }, "E_LINK_EXPIRED"),
            ("wrong agent", { var f = $0; f["nostr_pubkey"] = other; return f }, "E_LINK_WRONG_AGENT"),
            ("wrong identity", { var f = $0; f["domain"] = "second.example.viz"; return f }, "E_LINK_WRONG_IDENTITY"),
        ]
        for (name, tamper, code) in challengeFaults {
            let (coordinator, registry, owner, signer, clock, _) = setup()
            let event = try agentEvent(registry, clock: clock)
            registry.tamper = tamper
            try check(await refusal { try await coordinator.run(try request("link", event: event)) } == code, "registry read " + name)
            try check(owner.reviews.isEmpty && signer.calls.isEmpty && registry.evidence.isEmpty, "no signature: " + name)
        }
        let eventFaults: [(String, (LinkRegistry, FakeClock) throws -> [String: Any]?, String)] = [
            ("one-sided", { _, _ in nil }, "E_LINK_ONE_SIDED"),
            ("swapped", { r, c in try agentEvent(r, clock: c, pubkey: vizKey) }, "E_LINK_SWAPPED"),
            ("wrong agent", { r, c in try agentEvent(r, clock: c, pubkey: other) }, "E_LINK_WRONG_AGENT"),
            ("tampered id", { r, c in var e = try agentEvent(r, clock: c); e["id"] = String(repeating: "1d", count: 32); return e }, "E_LINK_EVENT"),
        ]
        for (name, make, code) in eventFaults {
            let (coordinator, registry, owner, signer, clock, _) = setup()
            let event = try make(registry, clock)
            try check(await refusal { try await coordinator.run(try request("link", event: event)) } == code, "agent half " + name)
            try check(owner.reviews.isEmpty && signer.calls.isEmpty && registry.evidence.isEmpty, "no signature: agent half " + name)
        }
        do { // The agent's statement expired before the signer saw it.
            let (coordinator, registry, owner, signer, clock, _) = setup()
            let event = try agentEvent(registry, clock: clock)
            clock.now += 600000
            try check(await refusal { try await coordinator.run(try request("link", event: event)) } == "E_LINK_EXPIRED", "stale agent half")
            try check(owner.reviews.isEmpty && signer.calls.isEmpty, "no signature: stale agent half")
        }
        do { // A name the signer does not hold for this agent.
            let (coordinator, registry, owner, signer, clock, _) = setup()
            let event = try agentEvent(registry, clock: clock)
            try check(await refusal { try await coordinator.run(try request("link", event: event, domain: "second.example.viz")) } == "E_LINK_WRONG_IDENTITY", "other name")
            try check(owner.reviews.isEmpty && signer.calls.isEmpty && registry.reads == 0, "refused before reading the registry")
        }
        do { // The registry key moved on since the link was made.
            let (coordinator, registry, owner, signer, clock, identity) = setup()
            let event = try agentEvent(registry, clock: clock)
            identity.identities[link.domain] = RegistryIdentity(domain: link.domain, publicKey: String(repeating: "c", count: 64))
            try check(await refusal { try await coordinator.run(try request("link", event: event)) } == HostFailure.bindingChanged.rawValue, "rotated key")
            try check(owner.reviews.isEmpty && signer.calls.isEmpty, "no signature: rotated key")
        }
        do { // The owner declines.
            let (coordinator, registry, owner, signer, clock, _) = setup()
            owner.deny = true
            try check(await refusal { try await coordinator.run(try request("link", event: try agentEvent(registry, clock: clock))) } == HostFailure.ownerDenied.rawValue, "owner declines")
            try check(signer.calls.isEmpty && registry.evidence.isEmpty, "nothing signed or sent when declined")
        }

        // Revoke works the same way, and after a revoke the link cannot come back.
        do {
            let (coordinator, registry, owner, signer, clock, _) = setup()
            let oldEvent = try agentEvent(registry, clock: clock)
            _ = try await coordinator.run(try request("link", event: oldEvent))
            clock.now += 1000
            let revoked = try JSONSerialization.jsonObject(with: try await coordinator.run(try request("revoke", event: try agentEvent(registry, clock: clock, purpose: "revoke")))) as! [String: Any]
            try check(revoked["status"] as? String == "revoked" && revoked["generation"] as? Int == 1, "revoke result")
            try check(owner.reviews.last?.operation == .nostrRevoke, "nostr-revoke operation")
            clock.now += 1000
            let signerOnly = try await refusal { try await coordinator.run(try request("revoke", event: nil)) }
            try check(signerOnly == HostFailure.unavailable.rawValue, "nothing left to revoke")
            let before = signer.calls.count
            // The old agent half (generation 1) against the fresh statement (generation 2).
            try check(await refusal { try await coordinator.run(try request("link", event: oldEvent)) } == "E_LINK_STATEMENT", "old link cannot come back")
            try check(signer.calls.count == before, "no signature for the old link")
            try check(registry.live?.active == false, "still revoked")
        }
        do { // The revoke answer must be the registry's exact shape: no generation, strict integers.
            let drifts: [(String, ([String: Any]) -> [String: Any])] = [
                ("revoke answer with a generation", { var b = $0; b["generation"] = 1; return b }),
                ("revoke answer with a boolean time", { var b = $0; b["revoked_at"] = true; return b }),
                ("revoke answer without a time", { var b = $0; b["revoked_at"] = nil; return b }),
                ("revoke answer with a numeric proof id", { var b = $0; b["proof_id"] = 1; return b }),
            ]
            for (label, drift) in drifts {
                let (coordinator, registry, _, _, clock, _) = setup()
                _ = try await coordinator.run(try request("link", event: try agentEvent(registry, clock: clock)))
                registry.answer = drift
                try check(await refusal { try await coordinator.run(try request("revoke", event: nil)) } == HostFailure.protocolViolation.rawValue, label)
            }
            let (coordinator, registry, _, _, clock, _) = setup()
            registry.answer = { var b = $0; b["generation"] = true; return b }
            try check(await refusal { try await coordinator.run(try request("link", event: try agentEvent(registry, clock: clock))) }
                      == HostFailure.protocolViolation.rawValue, "link answer with a boolean generation")
        }
        do { // The owner can revoke alone (the registry needs either half).
            let (coordinator, registry, _, signer, clock, _) = setup()
            _ = try await coordinator.run(try request("link", event: try agentEvent(registry, clock: clock)))
            let result = try JSONSerialization.jsonObject(with: try await coordinator.run(try request("revoke", event: nil))) as! [String: Any]
            try check(result["status"] as? String == "revoked", "signer-only revoke")
            let doc = try JSONSerialization.jsonObject(with: registry.evidence.last!) as! [String: Any]
            try check(Set(doc.keys) == ["v", "statement", "ed25519_sig"] && signer.calls.count == 2, "signer half only")
        }
        return count
    }
}
