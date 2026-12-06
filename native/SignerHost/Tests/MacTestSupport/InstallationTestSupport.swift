import Darwin
import Foundation
import SignerHostCore
@testable import SignerHostMac

final class FakeInstallationChecker: MacInstallationChecking {
    var rejected = false
    var locations: [URL] = []
    func validate(executableURL: URL) throws {
        locations.append(executableURL)
        if rejected { throw HostFailure.unavailable }
    }
}
final class FakeInstallationFileSystem: MacInstallationFileSystem {
    var nodes: [String: InstallationAttributes] = [:]
    var descriptors: [Int32: String] = [:]
    var nextFD: Int32 = 1
    var opens = 0
    var checked: [String] = []
    var ignoreChildLimit = false
    init() {
        for path in ["/", "/Library", "/Library/Application Support", "/Library/Application Support/ZipViz",
                     MacInstallationPolicy.bundlePath, MacInstallationPolicy.bundlePath + "/Contents",
                     MacInstallationPolicy.bundlePath + "/Contents/MacOS", MacInstallationPolicy.bundlePath + "/Contents/Resources"] {
            nodes[path] = .init(kind:.directory, owner:0,group:0,mode:0o755,links:2,size:0,acl:.empty)
        }
        nodes["/Library/Application Support"]?.group = 80 // stock root:admin, nonwritable shared ancestor
        for path in [MacInstallationPolicy.executablePath, MacInstallationPolicy.bundlePath + "/Contents/Info.plist",
                     MacInstallationPolicy.bundlePath + "/Contents/Resources/policy.json"] {
            nodes[path] = .init(kind:.regular,owner:0,group:0,mode:path == MacInstallationPolicy.executablePath ? 0o755 : 0o644,links:1,size:64,acl:.empty)
        }
    }
    func openRoot() throws -> Int32 { try allocate("/") }
    func openChild(parent: Int32, name: String) throws -> Int32 {
        guard let path = descriptors[parent] else { throw HostFailure.unavailable }
        let next = path == "/" ? "/" + name : path + "/" + name
        guard let node = nodes[next], node.kind != .symbolicLink else { throw HostFailure.unavailable }
        return try allocate(next)
    }
    private func allocate(_ path: String) throws -> Int32 {
        guard nodes[path] != nil else { throw HostFailure.unavailable }
        let value = nextFD; nextFD += 1; descriptors[value] = path; opens += 1; return value
    }
    func attributes(_ descriptor: Int32) throws -> InstallationAttributes {
        guard let path = descriptors[descriptor], let node = nodes[path] else { throw HostFailure.unavailable }
        checked.append(path); return node
    }
    func children(_ descriptor: Int32, maximum: Int) throws -> [String] {
        guard let path = descriptors[descriptor] else { throw HostFailure.unavailable }
        let children = nodes.keys.filter { $0 != path && ($0 as NSString).deletingLastPathComponent == path }.map { ($0 as NSString).lastPathComponent }.sorted()
        if !ignoreChildLimit && children.count > maximum { throw HostFailure.unavailable }
        return children
    }
    func close(_ descriptor: Int32) { descriptors.removeValue(forKey: descriptor) }
}

enum InstallationCheckFailure: Error { case rejectedValidCase, acceptedInvalidCase, leakedDescriptor, reachedKeychain }
func runInstallationChecks() throws -> Int {
    var checks = 0
    func accept(_ condition: Bool) throws { checks += 1; if !condition { throw InstallationCheckFailure.rejectedValidCase } }
    func reject(_ operation: () throws -> Void) throws {
        checks += 1
        do { try operation() } catch { return }
        throw InstallationCheckFailure.acceptedInvalidCase
    }
    let url = URL(fileURLWithPath:MacInstallationPolicy.executablePath)
    let good = FakeInstallationFileSystem()
    try MacInstallationVerifier(fileSystem:good).validate(executableURL:url)
    try accept(good.checked.contains(MacInstallationPolicy.bundlePath + "/Contents/Resources/policy.json"))
    try accept(good.descriptors.isEmpty)
    for location in ["/Applications/ZipVizSigner.app/Contents/MacOS/zipviz-signer",
                     "/Users/owner/ZipVizSigner.app/Contents/MacOS/zipviz-signer",
                     MacInstallationPolicy.executablePath.lowercased()] {
        let fs = FakeInstallationFileSystem()
        try reject { try MacInstallationVerifier(fileSystem:fs).validate(executableURL:URL(fileURLWithPath:location)) }
        try accept(fs.opens == 0)
    }
    let ancestorPaths = ["/", "/Library", "/Library/Application Support", "/Library/Application Support/ZipViz",
                         MacInstallationPolicy.bundlePath, MacInstallationPolicy.bundlePath + "/Contents",
                         MacInstallationPolicy.bundlePath + "/Contents/MacOS"]
    for path in ancestorPaths {
        for failure in 0..<5 {
            if failure == 1 && ["/", "/Library", "/Library/Application Support"].contains(path) { continue }
            let fs = FakeInstallationFileSystem()
            if failure == 0 { fs.nodes[path]?.owner = 501 }
            if failure == 1 { fs.nodes[path]?.group = 80 }
            if failure == 2 { fs.nodes[path]?.mode = 0o775 }
            if failure == 3 { fs.nodes[path]?.acl = .entries }
            if failure == 4 { fs.nodes[path]?.kind = .symbolicLink }
            try reject { try MacInstallationVerifier(fileSystem:fs).validate(executableURL:url) }
            try accept(fs.descriptors.isEmpty)
        }
    }
    let stock = FakeInstallationFileSystem()
    stock.nodes["/Library/Application Support"]?.group = 80
    try MacInstallationVerifier(fileSystem:stock).validate(executableURL:url)
    try accept(stock.descriptors.isEmpty)
    let writableShared = FakeInstallationFileSystem()
    writableShared.nodes["/Library/Application Support"]?.group = 80
    writableShared.nodes["/Library/Application Support"]?.mode = 0o775
    try reject { try MacInstallationVerifier(fileSystem:writableShared).validate(executableURL:url) }
    try accept(writableShared.descriptors.isEmpty)
    for failure in 0..<7 {
        let fs = FakeInstallationFileSystem(), path = MacInstallationPolicy.bundlePath + "/Contents/Resources/policy.json"
        if failure == 0 { fs.nodes[path]?.owner = 501 }
        if failure == 1 { fs.nodes[path]?.mode = 0o666 }
        if failure == 2 { fs.nodes[path]?.acl = .entries }
        if failure == 3 { fs.nodes[path]?.acl = .invalid }
        if failure == 4 { fs.nodes[path]?.links = 2 }
        if failure == 5 { fs.nodes[path]?.kind = .symbolicLink }
        if failure == 6 { fs.nodes[path]?.kind = .other }
        try reject { try MacInstallationVerifier(fileSystem:fs).validate(executableURL:url) }
        try accept(fs.descriptors.isEmpty)
    }
    for path in ["/Library/Application Support/ZipViz", MacInstallationPolicy.executablePath] {
        let fs = FakeInstallationFileSystem(); fs.nodes.removeValue(forKey:path)
        try reject { try MacInstallationVerifier(fileSystem:fs).validate(executableURL:url) }
        try accept(fs.descriptors.isEmpty)
    }
    let crowded = FakeInstallationFileSystem(); crowded.ignoreChildLimit = true
    for index in 0...MacInstallationPolicy.maximumEntries {
        crowded.nodes[MacInstallationPolicy.bundlePath + "/Contents/Resources/item-" + String(index)] =
            .init(kind:.regular,owner:0,group:0,mode:0o644,links:1,size:1,acl:.empty)
    }
    try reject { try MacInstallationVerifier(fileSystem:crowded).validate(executableURL:url) }
    try accept(crowded.descriptors.isEmpty)
    let deep = FakeInstallationFileSystem()
    var nested = MacInstallationPolicy.bundlePath + "/Contents/Resources"
    for index in 0...MacInstallationPolicy.maximumDepth {
        nested += "/level-" + String(index)
        deep.nodes[nested] = .init(kind:.directory,owner:0,group:0,mode:0o755,links:2,size:0,acl:.empty)
    }
    try reject { try MacInstallationVerifier(fileSystem:deep).validate(executableURL:url) }
    try accept(deep.descriptors.isEmpty)
    let total = FakeInstallationFileSystem()
    for index in 0..<3 {
        total.nodes[MacInstallationPolicy.bundlePath + "/Contents/Resources/large-" + String(index)] =
            .init(kind:.regular,owner:0,group:0,mode:0o644,links:1,size:100 * 1024 * 1024,acl:.empty)
    }
    try reject { try MacInstallationVerifier(fileSystem:total).validate(executableURL:url) }
    try accept(total.descriptors.isEmpty)
    let oversized = FakeInstallationFileSystem()
    oversized.nodes[MacInstallationPolicy.executablePath]?.size = MacInstallationPolicy.maximumFileBytes + 1
    try reject { try MacInstallationVerifier(fileSystem:oversized).validate(executableURL:url) }
    let wrongReader = FakeRuntimeReader()
    wrongReader.facts.executableURL = URL(fileURLWithPath:"/Applications/ZipVizSigner.app/Contents/MacOS/zipviz-signer")
    let wrongFS = FakeInstallationFileSystem()
    let wrongItems = FakeSecItems()
    let wrongGuard = MacRuntimeGuard(reader:wrongReader,installation:MacInstallationVerifier(fileSystem:wrongFS))
    let wrongStore = MacKeychainStorage(runtime:wrongGuard,items:wrongItems,makeContext:{FakeAuthenticationContext()})
    try reject { _ = try wrongStore.load() }
    try accept(wrongItems.reads.isEmpty && wrongItems.adds.isEmpty && wrongItems.updates.isEmpty && wrongFS.opens == 0)
    let reader = FakeRuntimeReader()
    let bad = FakeInstallationFileSystem()
    bad.nodes[MacInstallationPolicy.bundlePath + "/Contents/Resources/policy.json"]?.acl = .entries
    let items = FakeSecItems()
    let runtime = MacRuntimeGuard(reader:reader,installation:MacInstallationVerifier(fileSystem:bad))
    let store = MacKeychainStorage(runtime:runtime,items:items,makeContext:{FakeAuthenticationContext()})
    try reject { _ = try store.load() }
    try accept(items.reads.isEmpty && items.adds.isEmpty && items.updates.isEmpty)
    try accept(InstallationACLStatus.classify(validResult:0,entryResult:0,entryError:0) == .entries)
    try accept(InstallationACLStatus.classify(validResult:0,entryResult:-1,entryError:EINVAL) == .empty)
    try accept(InstallationACLStatus.classify(validResult:-1,entryResult:-1,entryError:EINVAL) == .invalid)
    try accept(InstallationACLStatus.classify(validResult:0,entryResult:-1,entryError:EBADF) == .invalid)
    try accept(InstallationACLStatus.classifyRead(allocated:false,readError:ENOENT,validResult:-1,entryResult:-1,entryError:0) == .empty)
    for failure in [EACCES, EBADF, EIO, ENOMEM, EOPNOTSUPP, EINVAL, 0] {
        try accept(InstallationACLStatus.classifyRead(allocated:false,readError:failure,validResult:-1,entryResult:-1,entryError:0) == .invalid)
    }
    try accept(InstallationACLStatus.classifyRead(allocated:true,readError:0,validResult:-1,entryResult:-1,entryError:EINVAL) == .invalid)
    try accept(InstallationACLStatus.classifyRead(allocated:true,readError:0,validResult:0,entryResult:-1,entryError:EIO) == .invalid)
    try accept(InstallationACLStatus.classifyRead(allocated:true,readError:0,validResult:0,entryResult:0,entryError:0) == .entries)
    try accept(InstallationACLStatus.classifyRead(allocated:true,readError:0,validResult:0,entryResult:-1,entryError:EINVAL) == .empty)
    return checks
}
