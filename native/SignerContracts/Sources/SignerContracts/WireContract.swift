import CoreFoundation
import Foundation

public enum SignerContractError: Error, Equatable {
    case invalidRequest, invalidResponse
    case ownerDenied, unlinked, bindingChanged, cancelled, timeout, unauthorized
}

/// Public routing subject; this alone is not proof of a kernel/client principal.
public struct AgentSubject: Codable, Equatable, Hashable {
    public let platformId: String
    public let platformOwnerRef: String
    public let platformAgentRef: String
    public init(platformId: String, platformOwnerRef: String, platformAgentRef: String) {
        self.platformId = platformId; self.platformOwnerRef = platformOwnerRef; self.platformAgentRef = platformAgentRef
    }
}

public struct SignerRequest: Decodable {
    public let id: String
    public let op: String
    public let subject: AgentSubject
    public let message: String?
    public let timestamp: String?
    public let expectedDomain: String?
    public let pendingId: String?

    public static func decode(_ data: Data) throws -> SignerRequest {
        guard data.count <= SignerWireSchema.metadata["maxFrameBytes"] as! Int,
              let object = try? StrictJSON.object(data, maxBytes: SignerWireSchema.metadata["maxFrameBytes"] as! Int),
              let op = object["op"] as? String else { throw SignerContractError.invalidRequest }
        let definition: String
        switch op {
        case "prepare-message": definition = "Prepare"
        case "commit-message": definition = "Commit"
        case "cancel-message": definition = "Cancel"
        default: throw SignerContractError.invalidRequest
        }
        guard schemaMatches(object, definition: definition) else { throw SignerContractError.invalidRequest }
        return try JSONDecoder().decode(SignerRequest.self, from: data)
    }
}

public func validateSignerResponse(_ data: Data) throws {
    guard data.count <= SignerWireSchema.metadata["maxFrameBytes"] as! Int,
          let value = try? JSONSerialization.jsonObject(with: data),
          ["ReadyResponse", "SignedResponse", "CancelledResponse", "ErrorResponse"]
            .filter({ schemaMatches(value, definition: $0) }).count == 1 else {
        throw SignerContractError.invalidResponse
    }
}

func schemaMatches(_ value: Any, definition: String) -> Bool {
    let definitions = SignerWireSchema.document["$defs"] as! [String: [String: Any]]
    return matches(value, schema: definitions[definition]!, definitions: definitions)
}

public func schemaPropertyMatches(_ value: Any, definition: String, property: String) -> Bool {
    let definitions = SignerWireSchema.document["$defs"] as! [String: [String: Any]]
    let properties = definitions[definition]!["properties"] as! [String: [String: Any]]
    return matches(value, schema: properties[property]!, definitions: definitions)
}

public func isValidAgentSubject(_ subject: AgentSubject) -> Bool {
    schemaMatches(["platformId": subject.platformId, "platformOwnerRef": subject.platformOwnerRef,
                   "platformAgentRef": subject.platformAgentRef], definition: "AgentSubject")
}

/// The wire schema owns syntax; Foundation round-trip validation rejects
/// normalized dates and alternate timezone/fraction spellings.
public func canonicalTimestampMilliseconds(_ timestamp: String) -> Int64? {
    guard schemaPropertyMatches(timestamp, definition: "Prepare", property: "timestamp") else { return nil }
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    guard let date = formatter.date(from: timestamp) else { return nil }
    return Int64((date.timeIntervalSince1970 * 1000).rounded())
}

private func matches(_ value: Any, schema: [String: Any], definitions: [String: [String: Any]]) -> Bool {
    if let ref = schema["$ref"] as? String {
        return matches(value, schema: definitions[String(ref.split(separator: "/").last!)]!, definitions: definitions)
    }
    if let constant = schema["const"] {
        if let number = constant as? NSNumber {
            guard let actual = value as? NSNumber, CFGetTypeID(actual) != CFBooleanGetTypeID(), actual == number else { return false }
        } else if (value as? String) != (constant as? String) { return false }
    }
    if let allowed = schema["enum"] as? [String], !(value is String && allowed.contains(value as! String)) { return false }
    switch schema["type"] as? String {
    case "object":
        guard let object = value as? [String: Any], let properties = schema["properties"] as? [String: [String: Any]],
              Set(object.keys).isSubset(of: Set(properties.keys)),
              (schema["required"] as? [String] ?? []).allSatisfy({ object[$0] != nil }) else { return false }
        return object.allSatisfy { matches($0.value, schema: properties[$0.key]!, definitions: definitions) }
    case "string":
        guard let string = value as? String else { return false }
        if let min = schema["minLength"] as? Int, string.unicodeScalars.count < min { return false }
        if let max = schema["maxLength"] as? Int, string.unicodeScalars.count > max { return false }
        if let max = schema["x-maxUtf8Bytes"] as? Int, string.utf8.count > max { return false }
        if let pattern = schema["pattern"] as? String {
            let range = NSRange(string.startIndex..<string.endIndex, in: string)
            guard let regex = try? NSRegularExpression(pattern: pattern),
                  regex.firstMatch(in: string, range: range)?.range == range else { return false }
        }
        if schema["format"] as? String == "date-time" {
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            guard let date = formatter.date(from: string), formatter.string(from: date) == string else { return false }
        }
        return true
    case "integer":
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              number.doubleValue.isFinite, number.doubleValue.rounded() == number.doubleValue else { return false }
        if let min = schema["minimum"] as? Double, number.doubleValue < min { return false }
        if let max = schema["maximum"] as? Double, number.doubleValue > max { return false }
        return true
    default: return schema["const"] != nil || schema["enum"] != nil
    }
}
