import Darwin
import Foundation
import SignerHostCore

/// Descriptor-relative traversal pins each checked object. All opens refuse
/// symlinks and compare no-follow metadata to the resulting descriptor.
struct SystemInstallationFileSystem: MacInstallationFileSystem {
    func openRoot() throws -> Int32 {
        var before = stat()
        guard Darwin.lstat("/", &before) == 0 else { throw HostFailure.unavailable }
        let descriptor = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else { throw HostFailure.unavailable }
        var after = stat()
        guard Darwin.fstat(descriptor, &after) == 0, sameObject(before, after) else {
            Darwin.close(descriptor); throw HostFailure.unavailable
        }
        return descriptor
    }
    func openChild(parent: Int32, name: String) throws -> Int32 {
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\0") else {
            throw HostFailure.unavailable
        }
        var before = stat()
        guard name.withCString({ fstatat(parent, $0, &before, AT_SYMLINK_NOFOLLOW) }) == 0 else { throw HostFailure.unavailable }
        let kind = UInt32(before.st_mode) & UInt32(S_IFMT)
        guard kind == UInt32(S_IFDIR) || kind == UInt32(S_IFREG) else { throw HostFailure.unavailable }
        let flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (kind == UInt32(S_IFDIR) ? O_DIRECTORY : 0)
        let descriptor = name.withCString { openat(parent, $0, flags) }
        guard descriptor >= 0 else { throw HostFailure.unavailable }
        var after = stat()
        guard Darwin.fstat(descriptor, &after) == 0, sameObject(before, after) else {
            Darwin.close(descriptor); throw HostFailure.unavailable
        }
        return descriptor
    }
    private func sameObject(_ before: stat, _ after: stat) -> Bool {
        before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
            (UInt32(before.st_mode) & UInt32(S_IFMT)) == (UInt32(after.st_mode) & UInt32(S_IFMT))
    }
    func attributes(_ descriptor: Int32) throws -> InstallationAttributes {
        var value = stat()
        guard Darwin.fstat(descriptor, &value) == 0, value.st_size >= 0 else { throw HostFailure.unavailable }
        let type = UInt32(value.st_mode) & UInt32(S_IFMT)
        let kind: InstallationObjectKind = type == UInt32(S_IFDIR) ? .directory :
            type == UInt32(S_IFREG) ? .regular : type == UInt32(S_IFLNK) ? .symbolicLink : .other
        return InstallationAttributes(kind: kind, owner: value.st_uid, group: value.st_gid,
                                      mode: UInt16(value.st_mode & 0o7777), links: UInt64(value.st_nlink),
                                      size: UInt64(value.st_size), acl: try aclStatus(descriptor))
    }
    private func aclStatus(_ descriptor: Int32) throws -> InstallationACLStatus {
        errno = 0
        guard let acl = acl_get_fd_np(descriptor, ACL_TYPE_EXTENDED) else {
            return InstallationACLStatus.absent(readError: errno)
        }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        return InstallationACLStatus.inspect(SystemInstallationACLEntries(acl: acl))
    }
    func children(_ descriptor: Int32, maximum: Int) throws -> [String] {
        guard maximum >= 0 else { throw HostFailure.unavailable }
        let duplicate = Darwin.dup(descriptor)
        guard duplicate >= 0 else { throw HostFailure.unavailable }
        guard let directory = fdopendir(duplicate) else { Darwin.close(duplicate); throw HostFailure.unavailable }
        defer { closedir(directory) }
        var result: [String] = []
        while true {
            errno = 0
            guard let entry = readdir(directory) else {
                guard errno == 0 else { throw HostFailure.unavailable }
                return result
            }
            var bytes = entry.pointee.d_name
            let capacity = MemoryLayout.size(ofValue: bytes)
            guard let name = withUnsafePointer(to: &bytes, { pointer in
                pointer.withMemoryRebound(to: CChar.self, capacity: capacity) {
                    String(validatingUTF8: $0)
                }
            }), name.utf8.count == Int(entry.pointee.d_namlen) else { throw HostFailure.unavailable }
            if name == "." || name == ".." { continue }
            guard result.count < maximum else { throw HostFailure.unavailable }
            result.append(name)
        }
    }
    func close(_ descriptor: Int32) { Darwin.close(descriptor) }
}

private struct SystemInstallationACLEntries: InstallationACLReading {
    let acl: acl_t
    func validate() -> Bool { acl_valid(acl) == 0 }
    func next(first: Bool) -> InstallationACLStep {
        var entry: acl_entry_t?
        errno = 0
        let id = first ? ACL_FIRST_ENTRY : ACL_NEXT_ENTRY
        let status = acl_get_entry(acl, Int32(id.rawValue), &entry)
        if status == -1 { return errno == EINVAL ? .end : .failure }
        guard status == 0, let entry else { return .failure }
        var tag = acl_tag_t(rawValue: 0)
        guard acl_get_tag_type(entry, &tag) == 0 else { return .failure }
        return .entry(UInt32(tag.rawValue))
    }
}
