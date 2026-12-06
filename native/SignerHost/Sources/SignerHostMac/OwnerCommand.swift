import Foundation
import SignerHostCore

public enum OwnerCommand: Equatable {
    case manager, stdio, help
    public static func parse(_ arguments: [String]) throws -> OwnerCommand {
        switch arguments {
        case []: return .manager
        case ["--stdio"]: return .stdio
        case ["--help"]: return .help
        default: throw HostFailure.protocolViolation
        }
    }
    public static let helpText = "ZipVizSigner\nUsage: zipviz-signer [--stdio | --help]\nWith no arguments, opens the native owner manager.\n"
}
