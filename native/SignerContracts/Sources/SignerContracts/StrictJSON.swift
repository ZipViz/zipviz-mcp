import Foundation

/// Foundation owns JSON decoding. The bounded structural pass rejects duplicate
/// member names (including escaped aliases) before a dictionary can discard them.
public enum StrictJSON {
    public static func object(_ data: Data, maxBytes: Int) throws -> [String: Any] {
        guard data.count <= maxBytes, String(data: data, encoding: .utf8) != nil else { throw SignerContractError.invalidRequest }
        var scanner = StructuralScanner(bytes: Array(data))
        try scanner.value(depth: 0); scanner.space()
        guard scanner.index == scanner.bytes.count,
              let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw SignerContractError.invalidRequest }
        return object
    }
}
private struct StructuralScanner {
    let bytes: [UInt8]
    var index = 0
    mutating func space() { while index < bytes.count && [9,10,13,32].contains(bytes[index]) { index += 1 } }
    mutating func take(_ byte: UInt8) -> Bool { space(); if index < bytes.count && bytes[index] == byte { index += 1; return true }; return false }
    mutating func string() throws -> String {
        space(); let start = index
        guard index < bytes.count, bytes[index] == 34 else { throw SignerContractError.invalidRequest }
        index += 1
        while index < bytes.count {
            let byte = bytes[index]; index += 1
            if byte == 92 { guard index < bytes.count else { throw SignerContractError.invalidRequest }; index += 1 }
            else if byte == 34 { return try JSONDecoder().decode(String.self, from: Data(bytes[start..<index])) }
        }
        throw SignerContractError.invalidRequest
    }
    mutating func value(depth: Int) throws {
        guard depth <= 32 else { throw SignerContractError.invalidRequest }; space()
        guard index < bytes.count else { throw SignerContractError.invalidRequest }
        switch bytes[index] {
        case 123:
            index += 1; var keys = Set<String>()
            if take(125) { return }
            repeat {
                let key = try string(); guard keys.insert(key).inserted, keys.count <= 4096, take(58) else { throw SignerContractError.invalidRequest }
                try value(depth: depth + 1)
                if take(125) { return }
                guard take(44) else { throw SignerContractError.invalidRequest }
            } while true
        case 91:
            index += 1; var count = 0
            if take(93) { return }
            repeat {
                count += 1; guard count <= 4096 else { throw SignerContractError.invalidRequest }; try value(depth: depth + 1)
                if take(93) { return }
                guard take(44) else { throw SignerContractError.invalidRequest }
            } while true
        case 34: _ = try string()
        default:
            let start = index
            while index < bytes.count && ![9,10,13,32,44,93,125].contains(bytes[index]) { index += 1 }
            guard index > start else { throw SignerContractError.invalidRequest }
        }
    }
}
