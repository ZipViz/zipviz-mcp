import Foundation

// ELU-1252: Buzz Link publishes the co-signed proof through the signer.
//
// Pure checks the signer runs before any review or Touch ID. They mirror
// src/core/nostr-link.ts and answer the same shared vectors. The statement and
// consent format are the registry's (ELU-684/ELU-724); nothing here changes them.
// No key passes through this file: the Buzz key stays in Buzz, the .viz key
// stays in the signer's vault.

public enum NostrLinkRefusal: String, Error, Equatable {
    case oneSided = "E_LINK_ONE_SIDED", swapped = "E_LINK_SWAPPED", expired = "E_LINK_EXPIRED"
    case wrongAgent = "E_LINK_WRONG_AGENT", wrongIdentity = "E_LINK_WRONG_IDENTITY"
    case statement = "E_LINK_STATEMENT", event = "E_LINK_EVENT", shape = "E_LINK_SHAPE"
}

public struct NostrLinkExpectation: Equatable {
    public let purpose: String
    public let domain: String
    public let ed25519Key: String
    public let nostrPubkey: String
    public init(purpose: String, domain: String, ed25519Key: String, nostrPubkey: String) {
        self.purpose = purpose; self.domain = domain; self.ed25519Key = ed25519Key; self.nostrPubkey = nostrPubkey
    }
}

public struct NostrEventTemplate: Equatable {
    public let kind: Int
    public let tags: [[String]]
    public let content: String
}

public struct NostrLinkChallenge: Equatable {
    public let purpose: String
    public let statement: String
    public let domain: String
    public let ed25519Key: String
    public let nostrPubkey: String
    public let incarnation: String
    public let revision: Int64
    public let generation: Int64
    public let issuedAt: Int64
    public let expiresAt: Int64
    public var template: NostrEventTemplate {
        NostrEventTemplate(kind: NostrLinkContract.kind, tags: [["d", domain], ["p", nostrPubkey], ["v", NostrLinkContract.version]],
                           content: statement)
    }
}

public struct NostrEvent: Equatable {
    public let id: String
    public let pubkey: String
    public let createdAt: Int64
    public let kind: Int
    public let tags: [[String]]
    public let content: String
    public let sig: String
    public init(id: String, pubkey: String, createdAt: Int64, kind: Int, tags: [[String]], content: String, sig: String) {
        self.id = id; self.pubkey = pubkey; self.createdAt = createdAt; self.kind = kind; self.tags = tags; self.content = content; self.sig = sig
    }
}

/// The plugin's hand-off: public routing data and the agent's public event. It grants nothing.
public struct NostrLinkRequest: Equatable {
    public let purpose: String
    public let subject: AgentSubject
    public let domain: String
    public let nostrEvent: NostrEvent?
    /// The event exactly as the plugin sent it, for the checks the signer runs.
    public let rawEvent: [String: Any]?

    public init(encoded: String) throws {
        let maxEncoded = (NostrLinkContract.maxRequestBytes * 4 + 2) / 3
        guard !encoded.isEmpty, encoded.utf8.count <= maxEncoded, encoded.utf8.count % 4 != 1,
              encoded.utf8.allSatisfy({ ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || ($0 >= 48 && $0 <= 57) || $0 == 45 || $0 == 95 })
        else { throw NostrLinkRefusal.shape }
        var standard = encoded.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.utf8.count % 4) % 4)
        guard let data = Data(base64Encoded: standard) else { throw NostrLinkRefusal.shape }
        let object: [String: Any]
        do { object = try StrictJSON.object(data, maxBytes: NostrLinkContract.maxRequestBytes) } catch { throw NostrLinkRefusal.shape }
        guard Set(object.keys) == Set(NostrLinkContract.requestKeys), NostrLinkValue.integer(object["v"]) == Int64(NostrLinkContract.requestVersion),
              let purpose = object["purpose"] as? String, NostrLinkContract.purposes.contains(purpose),
              let domain = object["domain"] as? String, NostrLinkValue.domain(domain),
              let rawSubject = object["subject"] as? [String: Any],
              Set(rawSubject.keys) == ["platformId", "platformOwnerRef", "platformAgentRef"],
              let platform = rawSubject["platformId"] as? String, platform == "buzz",
              let owner = rawSubject["platformOwnerRef"] as? String, let agent = rawSubject["platformAgentRef"] as? String
        else { throw NostrLinkRefusal.shape }
        let subject = AgentSubject(platformId: platform, platformOwnerRef: owner, platformAgentRef: agent)
        guard isValidAgentSubject(subject), NostrLinkValue.hex(agent, 64) else { throw NostrLinkRefusal.shape }
        let event = object["nostr_event"]
        if event is NSNull { rawEvent = nil; nostrEvent = nil }
        else {
            guard let event = event as? [String: Any] else { throw NostrLinkRefusal.shape }
            rawEvent = event; nostrEvent = try NostrLinkChecks.eventShape(event)
        }
        self.purpose = purpose; self.subject = subject; self.domain = domain
    }
    public static func == (a: NostrLinkRequest, b: NostrLinkRequest) -> Bool {
        a.purpose == b.purpose && a.subject == b.subject && a.domain == b.domain && a.nostrEvent == b.nostrEvent
    }
}

enum NostrLinkValue {
    static func integer(_ value: Any?) -> Int64? {
        guard let number = value as? NSNumber else { return nil }
        let code = String(cString: number.objCType)
        guard code != "c", code != "B", !String(describing: type(of: value!)).contains("Boolean"),
              number.doubleValue.isFinite, number.doubleValue.rounded() == number.doubleValue,
              abs(number.doubleValue) <= 9007199254740991 else { return nil }
        return number.int64Value
    }
    static func matches(_ value: String, _ pattern: String) -> Bool {
        guard let range = value.range(of: pattern, options: .regularExpression) else { return false }
        return range == (value.startIndex..<value.endIndex)
    }
    static func hex(_ value: Any?, _ length: Int) -> Bool {
        guard let value = value as? String, value.utf8.count == length else { return false }
        return value.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }
    }
    /// The registry's own name pattern (zipviz-api src/nostr/link-authority.js).
    static func domain(_ value: String) -> Bool {
        matches(value, "^[a-z0-9][a-z0-9-]{0,19}\\.(?:[a-z0-9][a-z0-9-]{0,19}\\.)?viz$")
    }
    static func incarnation(_ value: Any?) -> Bool {
        guard let value = value as? String, !value.isEmpty, value.utf8.count <= 128 else { return false }
        return value.utf8.allSatisfy { $0 >= 0x21 && $0 <= 0x7e && $0 != 0x3a }
    }
    /// Printable ASCII without quote or backslash: the NIP-01 serialization needs no escaping.
    static func plain(_ value: String) -> Bool { value.utf8.allSatisfy { $0 >= 0x20 && $0 <= 0x7e && $0 != 0x22 && $0 != 0x5c } }
    static func tags(_ value: Any?) -> [[String]]? {
        guard let rows = value as? [Any], rows.count <= 16 else { return nil }
        var tags: [[String]] = []
        for row in rows {
            guard let items = row as? [Any], items.count <= 8 else { return nil }
            var tag: [String] = []
            for item in items { guard let text = item as? String, text.utf8.count <= 256 else { return nil }; tag.append(text) }
            tags.append(tag)
        }
        return tags
    }
}

public enum NostrLinkChecks {
    public static func statement(purpose: String, domain: String, ed25519Key: String, nostrPubkey: String, incarnation: String,
                                 revision: Int64, generation: Int64, issuedAt: Int64, expiresAt: Int64) -> String {
        [NostrLinkContract.version, purpose, NostrLinkContract.audience, domain, ed25519Key, nostrPubkey, incarnation,
         String(revision), String(generation), String(issuedAt), String(expiresAt)].joined(separator: ":")
    }

    /// Registry statement checks. The order fixes which code a mixed fault reports.
    public static func challenge(_ value: Any, expected: NostrLinkExpectation, nowMs: Int64) throws -> NostrLinkChallenge {
        guard let object = value as? [String: Any], Set(object.keys) == Set(NostrLinkContract.challengeKeys),
              object["v"] as? String == NostrLinkContract.version,
              let purpose = object["purpose"] as? String, NostrLinkContract.purposes.contains(purpose),
              let statement = object["statement"] as? String, statement.utf8.count <= 1024,
              let domain = object["domain"] as? String, NostrLinkValue.domain(domain),
              NostrLinkValue.hex(object["ed25519_key"], 64), NostrLinkValue.hex(object["nostr_pubkey"], 64),
              NostrLinkValue.incarnation(object["incarnation"]),
              let revision = NostrLinkValue.integer(object["revision"]), revision >= 0,
              let generation = NostrLinkValue.integer(object["generation"]), generation >= 1,
              let issuedAt = NostrLinkValue.integer(object["issued_at"]), issuedAt > 0,
              let expiresAt = NostrLinkValue.integer(object["expires_at"]), expiresAt > 0,
              let template = object["nostr_event_template"] as? [String: Any], Set(template.keys) == ["kind", "tags", "content"],
              let kind = NostrLinkValue.integer(template["kind"]), let tags = NostrLinkValue.tags(template["tags"]),
              let content = template["content"] as? String
        else { throw NostrLinkRefusal.shape }
        let challenge = NostrLinkChallenge(purpose: purpose, statement: statement, domain: domain,
            ed25519Key: object["ed25519_key"] as! String, nostrPubkey: object["nostr_pubkey"] as! String,
            incarnation: object["incarnation"] as! String, revision: revision, generation: generation, issuedAt: issuedAt, expiresAt: expiresAt)
        if challenge.ed25519Key == expected.nostrPubkey || challenge.nostrPubkey == expected.ed25519Key ||
            challenge.ed25519Key == challenge.nostrPubkey { throw NostrLinkRefusal.swapped }
        guard challenge.nostrPubkey == expected.nostrPubkey else { throw NostrLinkRefusal.wrongAgent }
        guard challenge.domain == expected.domain, challenge.ed25519Key == expected.ed25519Key else { throw NostrLinkRefusal.wrongIdentity }
        guard challenge.purpose == expected.purpose,
              statement == Self.statement(purpose: purpose, domain: domain, ed25519Key: challenge.ed25519Key, nostrPubkey: challenge.nostrPubkey,
                                          incarnation: challenge.incarnation, revision: revision, generation: generation,
                                          issuedAt: issuedAt, expiresAt: expiresAt),
              kind == Int64(challenge.template.kind), tags == challenge.template.tags, content == statement
        else { throw NostrLinkRefusal.statement }
        try window(issuedAt: issuedAt, expiresAt: expiresAt, nowMs: nowMs)
        return challenge
    }

    /// The registry mints a new issued_at on every read and never stores a
    /// challenge. The signer rereads the current values (fresh, already checked)
    /// and binds them to the exact statement the agent signed.
    public static func bind(fresh: NostrLinkChallenge, statement: String, nowMs: Int64) throws -> NostrLinkChallenge {
        let parts = statement.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard statement.utf8.count <= 1024, parts.count == 13 else { throw NostrLinkRefusal.statement }
        func decimal(_ text: String) -> Int64? {
            guard NostrLinkValue.matches(text, "^(?:0|[1-9][0-9]{0,15})$"), let value = Int64(text), value <= 9007199254740991 else { return nil }
            return value
        }
        guard let issuedAt = decimal(parts[11]), let expiresAt = decimal(parts[12]), issuedAt >= 1, expiresAt >= 1,
              statement == Self.statement(purpose: fresh.purpose, domain: fresh.domain, ed25519Key: fresh.ed25519Key,
                                          nostrPubkey: fresh.nostrPubkey, incarnation: fresh.incarnation, revision: fresh.revision,
                                          generation: fresh.generation, issuedAt: issuedAt, expiresAt: expiresAt)
        else { throw NostrLinkRefusal.statement }
        try window(issuedAt: issuedAt, expiresAt: expiresAt, nowMs: nowMs)
        return NostrLinkChallenge(purpose: fresh.purpose, statement: statement, domain: fresh.domain, ed25519Key: fresh.ed25519Key,
                                  nostrPubkey: fresh.nostrPubkey, incarnation: fresh.incarnation, revision: fresh.revision,
                                  generation: fresh.generation, issuedAt: issuedAt, expiresAt: expiresAt)
    }

    private static func window(issuedAt: Int64, expiresAt: Int64, nowMs: Int64) throws {
        guard expiresAt > issuedAt, expiresAt - issuedAt <= NostrLinkContract.maxWindowMs,
              issuedAt <= nowMs + NostrLinkContract.maxEventSkewSeconds * 1000, expiresAt > nowMs else { throw NostrLinkRefusal.expired }
    }

    static func eventShape(_ object: [String: Any]) throws -> NostrEvent {
        guard Set(object.keys) == Set(NostrLinkContract.eventKeys),
              NostrLinkValue.hex(object["id"], 64), NostrLinkValue.hex(object["pubkey"], 64), NostrLinkValue.hex(object["sig"], 128),
              let createdAt = NostrLinkValue.integer(object["created_at"]), createdAt >= 0,
              let kind = NostrLinkValue.integer(object["kind"]), let tags = NostrLinkValue.tags(object["tags"]),
              let content = object["content"] as? String, NostrLinkValue.plain(content),
              tags.allSatisfy({ $0.allSatisfy(NostrLinkValue.plain) }), let kindInt = Int(exactly: kind)
        else { throw NostrLinkRefusal.event }
        return NostrEvent(id: object["id"] as! String, pubkey: object["pubkey"] as! String, createdAt: createdAt, kind: kindInt,
                          tags: tags, content: content, sig: object["sig"] as! String)
    }

    /// The agent's half. Nil is allowed only for a revoke. With a hasher, the id is checked too.
    public static func event(_ value: Any?, challenge: NostrLinkChallenge, nowMs: Int64,
                             sha256: ((Data) throws -> String)?) throws -> NostrEvent? {
        guard let value, !(value is NSNull) else {
            if challenge.purpose == "revoke" { return nil }
            throw NostrLinkRefusal.oneSided
        }
        guard let object = value as? [String: Any] else { throw NostrLinkRefusal.event }
        let event = try eventShape(object)
        guard event.pubkey != challenge.ed25519Key else { throw NostrLinkRefusal.swapped }
        guard event.pubkey == challenge.nostrPubkey else { throw NostrLinkRefusal.wrongAgent }
        let want = challenge.template
        guard event.kind == want.kind, event.tags == want.tags, event.content == challenge.statement else { throw NostrLinkRefusal.statement }
        let skew = NostrLinkContract.maxEventSkewSeconds
        let earliest = Int64((Double(challenge.issuedAt) / 1000).rounded(.down)) - skew
        let latest = Int64((Double(challenge.expiresAt) / 1000).rounded(.up))
        guard event.createdAt >= earliest, event.createdAt <= latest, event.createdAt <= nowMs / 1000 + skew else { throw NostrLinkRefusal.expired }
        if let sha256 {
            guard (try? sha256(serialization(event))) == event.id else { throw NostrLinkRefusal.event }
        }
        return event
    }

    /// NIP-01 id input. Every string is plain ASCII (checked), so no escaping is needed.
    public static func serialization(_ event: NostrEvent) -> Data {
        let parts: [String] = ["[0,", quoted(event.pubkey), ",", String(event.createdAt), ",", String(event.kind), ",",
                               tagsJSON(event.tags), ",", quoted(event.content), "]"]
        return Data(parts.joined().utf8)
    }
    private static func quoted(_ text: String) -> String { "\"" + text + "\"" }
    private static func tagsJSON(_ tags: [[String]]) -> String {
        let rows: [String] = tags.map { tag in "[" + tag.map(quoted).joined(separator: ",") + "]" }
        return "[" + rows.joined(separator: ",") + "]"
    }
    private static func eventJSON(_ event: NostrEvent) -> String {
        let parts: [String] = ["{\"id\":", quoted(event.id), ",\"pubkey\":", quoted(event.pubkey), ",\"created_at\":",
                               String(event.createdAt), ",\"kind\":", String(event.kind), ",\"tags\":", tagsJSON(event.tags),
                               ",\"content\":", quoted(event.content), ",\"sig\":", quoted(event.sig), "}"]
        return parts.joined()
    }

    /// The registry's consent document, keys in the documented order. The
    /// registry stores these exact bytes as the evidence.
    public static func consent(statement: String, ed25519SignatureHex: String, event: NostrEvent?) throws -> Data {
        guard NostrLinkValue.hex(ed25519SignatureHex, 128), NostrLinkValue.plain(statement), event.map({ $0.content == statement }) ?? true
        else { throw NostrLinkRefusal.shape }
        var parts: [String] = ["{\"v\":", quoted(NostrLinkContract.version), ",\"statement\":", quoted(statement),
                               ",\"ed25519_sig\":", quoted(ed25519SignatureHex)]
        if let event { parts += [",\"nostr_event\":", eventJSON(event)] }
        parts.append("}")
        let data = Data(parts.joined().utf8)
        guard data.count <= NostrLinkContract.maxConsentBytes else { throw NostrLinkRefusal.shape }
        return data
    }

    /// The registry's answer to a submitted link or revoke (zipviz-api docs/nostr-link-flow.md, ELU-724).
    /// link (201):   exactly proof_id, domain, subject, generation, status "active", verified_at.
    /// revoke (200): exactly proof_id, domain, subject, status "revoked", revoked_at. No generation.
    /// Numbers must be strict non-boolean integers; proof_id must be a UUID string.
    public static func submitted(_ body: [String: Any], purpose: String, domain: String, nostrPubkey: String, generation: Int64) -> Bool {
        guard NostrLinkContract.purposes.contains(purpose) else { return false }
        let link = purpose == "link"
        let timeKey = link ? "verified_at" : "revoked_at"
        let keys: Set<String> = link ? ["proof_id", "domain", "subject", "generation", "status", timeKey]
                                     : ["proof_id", "domain", "subject", "status", timeKey]
        guard Set(body.keys) == keys,
              let proofID = body["proof_id"] as? String, UUID(uuidString: proofID) != nil,
              body["domain"] as? String == domain, body["subject"] as? String == nostrPubkey,
              body["status"] as? String == (link ? "active" : "revoked"),
              let at = NostrLinkValue.integer(body[timeKey]), at > 0 else { return false }
        if link { guard NostrLinkValue.integer(body["generation"]) == generation else { return false } }
        return true
    }

    /// The one line the signer prints for the plugin: public display data only.
    public static func result(purpose: String, domain: String, nostrPubkey: String, generation: Int64, status: String) throws -> Data {
        guard NostrLinkContract.purposes.contains(purpose), NostrLinkValue.domain(domain), NostrLinkValue.hex(nostrPubkey, 64), generation >= 1,
              status == (purpose == "link" ? "active" : "revoked") else { throw NostrLinkRefusal.shape }
        let parts: [String] = ["{\"v\":1,\"purpose\":", quoted(purpose), ",\"domain\":", quoted(domain), ",\"nostr_pubkey\":",
                               quoted(nostrPubkey), ",\"generation\":", String(generation), ",\"status\":", quoted(status), "}"]
        let data = Data(parts.joined().utf8)
        guard data.count <= NostrLinkContract.maxResultBytes else { throw NostrLinkRefusal.shape }
        return data
    }
}
