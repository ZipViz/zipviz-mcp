import Foundation
import SignerContracts
@testable import SignerHostCore

public enum ExactValidationFailure: Error { case assertion(String) }

/// Value-level boundary cases shared by XCTest and the Apple Swift source runner.
/// This touches no Keychain, runtime signature, authentication or filesystem port.
public func runValidationChecks() throws -> Int {
    var checks=0
    func require(_ value:Bool,_ label:String) throws {
        guard value else {throw ExactValidationFailure.assertion(label)};checks+=1
    }
    let referencePattern="[A-Za-z0-9._-]+"
    try require(matchesEntireSignerPattern("cred-1",pattern:referencePattern),"a complete pattern match is accepted")
    try require(!matchesEntireSignerPattern("cred-1\n",pattern:referencePattern),"a valid prefix must not authorize the complete input")
    try require(!matchesEntireSignerPattern("\ncred-1",pattern:referencePattern),"a valid suffix must not authorize the complete input")
    let validReferences=["a","cred-1","cred_1.v1",String(repeating:"a",count:128)]
    let validKeys=[String(repeating:"a",count:64),String(repeating:"0",count:64),String(repeating:"0123456789abcdef",count:4)]
    for value in validReferences {try require(safeReference(value),"valid complete credential reference")}
    for value in validKeys {
        try require(validPublicKey(value),"valid complete public key")
        try require(validDigest(value),"valid complete digest")
    }
    for value in ["",String(repeating:"a",count:129),"cred/1"," cred-1","cred-1 ","crédo"] {
        try require(!safeReference(value),"invalid credential reference")
    }
    for value in ["",String(repeating:"a",count:63),String(repeating:"a",count:65),String(repeating:"A",count:64)] {
        try require(!validPublicKey(value),"invalid public-key shape")
        try require(!validDigest(value),"invalid digest shape")
    }
    let separators=["\n","\r","\r\n","\u{0085}","\u{2028}","\u{2029}","\u{0000}","\u{000B}","\u{000C}","\t"," "]
    let key=String(repeating:"a",count:64)
    for separator in separators {
        for value in ["cred-1"+separator,separator+"cred-1","cred"+separator+"-1"] {
            try require(!safeReference(value),"credential references reject line/control padding anywhere")
        }
        for value in [key+separator,separator+key,String(repeating:"a",count:32)+separator+String(repeating:"a",count:32)] {
            try require(!validPublicKey(value),"public keys reject line/control padding anywhere")
            try require(!validDigest(value),"digests reject line/control padding anywhere")
        }
    }
    for team in ["ABCDEF1234","ABCDE12345"] {
        try require(try KeychainCustodyPolicy(teamID:team).accessGroup == team+".ai.zipviz.signer","valid complete custody team")
    }
    for separator in separators {
        for team in ["ABCDEF1234"+separator,separator+"ABCDEF1234","ABCDE"+separator+"F1234"] {
            do {
                _ = try KeychainCustodyPolicy(teamID:team)
                throw ExactValidationFailure.assertion("custody teams reject line/control padding anywhere")
            } catch let failure as SignerContractError {
                try require(failure == .unauthorized,"custody team refused")
            }
        }
    }
    // Independently establish that these are valid-prefix, invalid-whole inputs:
    // a search match is not evidence that the complete value is in the language.
    let raw=try NSRegularExpression(pattern:"[A-Za-z0-9._-]{1,128}")
    for separator in separators {
        let value="cred-1"+separator,whole=NSRange(value.startIndex..<value.endIndex,in:value)
        guard let match=raw.firstMatch(in:value,range:whole) else {throw ExactValidationFailure.assertion("missing known prefix")}
        try require(match.range.length < whole.length && !safeReference(value),"a valid prefix does not authorize an invalid complete reference")
    }
    return checks
}
