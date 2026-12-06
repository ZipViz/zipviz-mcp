import Darwin
import Foundation
import SignerHostCore

enum MacInstallationPolicy {
    static let bundlePath = "/Library/Application Support/ZipViz/ZipVizSigner.app"
    static let executablePath = bundlePath + "/Contents/MacOS/zipviz-signer"
    static let maximumEntries = 512
    static let maximumDepth = 12
    static let maximumFileBytes: UInt64 = 128 * 1024 * 1024
    static let maximumTotalBytes: UInt64 = 256 * 1024 * 1024
}
enum InstallationObjectKind { case directory, regular, symbolicLink, other }
enum InstallationACLStep { case entry(UInt32), end, failure }
protocol InstallationACLReading {
    func validate() -> Bool
    func next(first: Bool) -> InstallationACLStep
}
enum InstallationACLStatus {
    case empty, denyOnly, allowOrInvalid
    static func absent(readError: Int32) -> Self { readError == ENOENT ? .empty : .allowOrInvalid }
    static func inspect(_ reader: any InstallationACLReading) -> Self {
        guard reader.validate() else { return .allowOrInvalid }
        var tags: [UInt32] = []
        // Bound even an inconsistent or changing ACL. Darwin's valid ACLs are
        // smaller; no unchecked end-of-sequence assumption authorizes access.
        for index in 0...256 {
            switch reader.next(first: index == 0) {
            case .entry(let tag):
                guard tags.count < 256 else { return .allowOrInvalid }
                tags.append(tag)
            case .end:
                if tags.isEmpty { return .empty }
                return tags.allSatisfy { $0 == UInt32(ACL_EXTENDED_DENY.rawValue) } ? .denyOnly : .allowOrInvalid
            case .failure: return .allowOrInvalid
            }
        }
        return .allowOrInvalid
    }
}

struct InstallationAttributes {
    var kind: InstallationObjectKind
    var owner: UInt32
    var group: UInt32
    var mode: UInt16
    var links: UInt64
    var size: UInt64
    var acl: InstallationACLStatus
}
protocol MacInstallationChecking { func validate(executableURL: URL) throws }
protocol MacInstallationFileSystem {
    func openRoot() throws -> Int32
    func openChild(parent: Int32, name: String) throws -> Int32
    func attributes(_ descriptor: Int32) throws -> InstallationAttributes
    func children(_ descriptor: Int32, maximum: Int) throws -> [String]
    func close(_ descriptor: Int32)
}

/// Verifies only the fixed installation. No caller path, argv or environment
/// value selects a different executable, bundle, owner or filesystem policy.
final class MacInstallationVerifier: MacInstallationChecking {
    private let fileSystem: any MacInstallationFileSystem
    init(fileSystem: any MacInstallationFileSystem = SystemInstallationFileSystem()) { self.fileSystem = fileSystem }
    func validate(executableURL: URL) throws {
        guard executableURL.isFileURL, executableURL.query == nil, executableURL.fragment == nil,
              executableURL.user == nil, executableURL.password == nil,
              executableURL.host == nil || executableURL.host == "",
              executableURL.path == MacInstallationPolicy.executablePath else { throw HostFailure.unavailable }
        var ancestors: [Int32] = []
        defer { for descriptor in ancestors.reversed() { fileSystem.close(descriptor) } }
        var current = try fileSystem.openRoot()
        ancestors.append(current)
        try requireDirectory(fileSystem.attributes(current), productOwned: false)
        for (index, component) in ["Library", "Application Support", "ZipViz", "ZipVizSigner.app"].enumerated() {
            current = try fileSystem.openChild(parent: current, name: component)
            ancestors.append(current)
            // Shared OS ancestors may be root:admin 0755. Only the product
            // subtree requires wheel; every object still forbids nonroot writes.
            try requireDirectory(fileSystem.attributes(current), productOwned: index >= 2)
        }
        var entries = 0, totalBytes: UInt64 = 0
        var found: [String: InstallationObjectKind] = [:]
        try inspectTree(current, relative: "", depth: 0, entries: &entries, totalBytes: &totalBytes, found: &found)
        guard found["Contents"] == .directory, found["Contents/MacOS"] == .directory,
              found["Contents/Resources"] == .directory, found["Contents/Info.plist"] == .regular,
              found["Contents/MacOS/zipviz-signer"] == .regular else { throw HostFailure.unavailable }
    }
    static func validateSharedAncestor(_ attributes: InstallationAttributes) throws {
        try requireProtected(attributes, productOwned: false)
        guard attributes.kind == .directory else { throw HostFailure.unavailable }
    }
    private static func requireProtected(_ attributes: InstallationAttributes, productOwned: Bool = true) throws {
        let acceptedACL = attributes.acl == .empty || (!productOwned && attributes.acl == .denyOnly)
        guard attributes.owner == 0, (!productOwned || attributes.group == 0), attributes.mode & 0o022 == 0,
              acceptedACL else { throw HostFailure.unavailable }
    }
    private func requireDirectory(_ attributes: InstallationAttributes, productOwned: Bool = true) throws {
        try Self.requireProtected(attributes, productOwned: productOwned)
        guard attributes.kind == .directory else { throw HostFailure.unavailable }
    }
    private func inspectTree(_ descriptor: Int32, relative: String, depth: Int, entries: inout Int,
                             totalBytes: inout UInt64, found: inout [String: InstallationObjectKind]) throws {
        let remaining = MacInstallationPolicy.maximumEntries - entries
        let names = try fileSystem.children(descriptor, maximum: remaining)
        guard names.count <= remaining, Set(names).count == names.count else { throw HostFailure.unavailable }
        for name in names {
            guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\0"),
                  name.utf8.count <= 255, depth < MacInstallationPolicy.maximumDepth else { throw HostFailure.unavailable }
            entries += 1
            guard entries <= MacInstallationPolicy.maximumEntries else { throw HostFailure.unavailable }
            let child = try fileSystem.openChild(parent: descriptor, name: name)
            defer { fileSystem.close(child) }
            let attributes = try fileSystem.attributes(child)
            try Self.requireProtected(attributes)
            let path = relative.isEmpty ? name : relative + "/" + name
            found[path] = attributes.kind
            switch attributes.kind {
            case .directory:
                try inspectTree(child, relative: path, depth: depth + 1, entries: &entries, totalBytes: &totalBytes, found: &found)
            case .regular:
                guard attributes.links == 1, attributes.size <= MacInstallationPolicy.maximumFileBytes else { throw HostFailure.unavailable }
                let (size, overflow) = totalBytes.addingReportingOverflow(attributes.size)
                guard !overflow, size <= MacInstallationPolicy.maximumTotalBytes else { throw HostFailure.unavailable }
                totalBytes = size
            case .symbolicLink, .other: throw HostFailure.unavailable
            }
        }
    }
}
