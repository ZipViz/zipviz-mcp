import CryptoKit
import Darwin
import Foundation
import Security
import SignerHostCore
@testable import SignerHostMac
@testable import SignerHostMacTestSupport

// Exercises native adapters only through fake runtime, SecItem and authentication
// ports. This executable never invokes a production Keychain or owner UI API.
var assertions = 0
func check(_ value: @autoclosure () -> Bool, _ label: String) {
    assertions += 1
    if !value() { print("FAILED: " + label); exit(1) }
}
func rejects(_ label: String, _ operation: () throws -> Void) {
    assertions += 1
    do { try operation(); print("FAILED expected rejection: " + label); exit(1) } catch {}
}
func auth(scope: MacAuthorizationScope, operation: String, ref: String?, key: String?, bytes: Data?) -> MacOwnerAuthorizationTicket {
    MacOwnerAuthorizationTicket(operationID: operation, scope: scope, credentialRef: ref, expectedPublicKey: key,
                                canonicalDigest: bytes.map { SHA256.hash(data:$0).map{String(format:"%02x",$0)}.joined() },
                                bindingRevision:1,expiresAtMilliseconds:2000,sessionID:"native-session",
                                authenticationContext:FakeAuthenticationContext())
}
do {
    let reader = FakeRuntimeReader()
    let runtime = MacRuntimeGuard(reader:reader,installation:FakeInstallationChecker())
    let identity = try runtime.validate()
    check(identity.accessGroup == syntheticTeam + ".ai.zipviz.signer","verified private group")
    for key in ["DYLD_INSERT_LIBRARIES","NODE_OPTIONS","LD_PRELOAD","ZIPVIZ_KEY_PATH","SSH_CONNECTION","CFNETWORK_DIAGNOSTICS","CFNetwork_HTTP_TRACE","NSURLSessionDebugLogLevel","HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY","http_proxy","https_proxy","all_proxy","no_proxy"] {
        let invalid = FakeRuntimeReader(); invalid.facts.environment[key] = "sensitive-value"
        rejects("injected runtime") { _ = try MacRuntimeGuard(reader:invalid,installation:FakeInstallationChecker()).validate() }
    }
    for flags: UInt32 in [0,0x10002] {
        let invalid = FakeRuntimeReader(); invalid.facts.flags = flags
        rejects("unsigned or adhoc") { _ = try MacRuntimeGuard(reader:invalid,installation:FakeInstallationChecker()).validate() }
    }
    let invalid = FakeRuntimeReader(); invalid.facts.consoleUID = 502
    let blockedItems = FakeSecItems()
    let blocked = MacKeychainStorage(runtime:MacRuntimeGuard(reader:invalid,installation:FakeInstallationChecker()),items:blockedItems,makeContext:{FakeAuthenticationContext()})
    rejects("runtime before read") { _ = try blocked.load() }
    check(blockedItems.reads.isEmpty,"no Keychain before runtime validation")
    let items = FakeSecItems()
    let storage = MacKeychainStorage(runtime:runtime,items:items,makeContext:{FakeAuthenticationContext()})
    let ledger = "00000000-0000-4000-8000-000000000001"
    items.readStatus = errSecSuccess
    items.readValue = [kSecAttrGeneric as String:try MacKeychainStorage.revisionToken(ledgerID:ledger,revision:7),
                       kSecValueData as String:Data("public-state".utf8)]
    let loaded = try storage.load()
    check(loaded?.revision == 7 && loaded?.ledgerID == ledger,"atomic revision and state read")
    check(items.reads.last?[kSecUseDataProtectionKeychain as String] as? Bool == true,"DP read")
    check(items.reads.last?[kSecAttrAccessGroup as String] as? String == identity.accessGroup,"exact group")
    check(items.reads.last?[kSecAttrSynchronizable as String] as? Bool == false,"no synchronization")
    check((items.reads.last?[kSecUseAuthenticationContext as String] as? FakeAuthenticationContext)?.interactionNotAllowed == true,"read cannot prompt")
    let next = KeychainStateRecord(ledgerID:ledger,revision:8,data:Data("next".utf8))
    let changed = try storage.compareAndSwap(expectedRevision:7,next:next)
    check(changed,"CAS success")
    let update = items.updates.last!
    let expectedToken = try MacKeychainStorage.revisionToken(ledgerID:ledger,revision:7)
    check(update.query[kSecAttrGeneric as String] as? Data == expectedToken,"CAS expected token")
    check(update.query[kSecReturnData as String] == nil && update.query[kSecMatchLimit as String] == nil,"no read flags on CAS")
    check(Set(update.attributes.keys) == Set([kSecAttrGeneric as String,kSecValueData as String]),"atomic combined update")
    items.updateStatus = errSecItemNotFound
    let conflict = try storage.compareAndSwap(expectedRevision:7,next:next)
    check(!conflict && items.adds.isEmpty,"conflict never upserts")
    rejects("monotonic version") { _ = try storage.compareAndSwap(expectedRevision:7,next:.init(ledgerID:ledger,revision:7,data:Data())) }
    rejects("overflow") { _ = try storage.compareAndSwap(expectedRevision:.max,next:.init(ledgerID:ledger,revision:1,data:Data())) }
    let otherToken = try MacKeychainStorage.revisionToken(ledgerID:"00000000-0000-4000-8000-000000000002",revision:7)
    check(expectedToken != otherToken,"incarnation prevents ABA")
    let fresh = FakeSecItems()
    let freshStore = MacKeychainStorage(runtime:runtime,items:fresh,makeContext:{FakeAuthenticationContext()})
    let initialized = try freshStore.compareAndSwap(expectedRevision:nil,next:.init(ledgerID:ledger,revision:1,data:Data()))
    check(initialized,"explicit initial creation")
    check(fresh.adds.last?[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,"device-local state")
    fresh.addStatus = errSecDuplicateItem
    let duplicateState = try freshStore.compareAndSwap(expectedRevision:nil,next:.init(ledgerID:ledger,revision:1,data:Data()))
    check(!duplicateState && fresh.updates.isEmpty,"duplicate initialization refuses")
    let ephemeral = Curve25519.Signing.PrivateKey()
    let publicKey = ephemeral.publicKey.rawRepresentation.map{String(format:"%02x",$0)}.joined()
    let canonical = Data("shared canonical bytes".utf8)
    let seedItems = FakeSecItems(); seedItems.readStatus = errSecSuccess; seedItems.readValue = ephemeral.rawRepresentation
    let acl = FakeAccessControl()
    var wipes = 0
    let vault = MacSeedVault(runtime:runtime,items:seedItems,accessControl:acl,random:FakeRandomBytes(ephemeral.rawRepresentation),
                             now:{1000},makeContext:{FakeAuthenticationContext()},didWipe:{ memory in
        check(memory.allSatisfy{$0 == 0},"owned buffer wiped"); wipes += 1
    })
    let ticket = auth(scope:.sign,operation:"sign-operation",ref:"credential",key:publicKey,bytes:canonical)
    let signature = try vault.sign(credentialRef:"credential",expectedPublicKey:publicKey,canonical:canonical,authorization:ticket)
    check(signature.count == 64 && ephemeral.publicKey.isValidSignature(signature,for:canonical),"standard provider public receipt")
    check(!ephemeral.publicKey.isValidSignature(signature,for:canonical + Data([0])),"changed bytes rejected")
    check(wipes == 1,"success wipe")
    rejects("one-use authorization") { _ = try vault.sign(credentialRef:"credential",expectedPublicKey:publicKey,canonical:canonical,authorization:ticket) }
    check(seedItems.reads.count == 1,"replay never loads seed")
    let wrong = auth(scope:.sign,operation:"sign-operation",ref:"credential",key:publicKey,bytes:Data("changed".utf8))
    rejects("wrong review digest") { _ = try vault.sign(credentialRef:"credential",expectedPublicKey:publicKey,canonical:canonical,authorization:wrong) }
    check(seedItems.reads.count == 1,"wrong review before seed access")
    let mismatch = auth(scope:.sign,operation:"sign-operation",ref:"credential",key:String(repeating:"a",count:64),bytes:canonical)
    rejects("key binding mismatch") { _ = try vault.sign(credentialRef:"credential",expectedPublicKey:String(repeating:"a",count:64),canonical:canonical,authorization:mismatch) }
    check(wipes == 2,"mismatch wipes after materialization")
    let descriptor = try vault.create(operationID:"create-operation",authorization:auth(scope:.createCredential,operation:"create-operation",ref:nil,key:nil,bytes:nil))
    check(descriptor.credentialRef == "create-operation" && descriptor.publicKey == publicKey,"public creation descriptor")
    check(acl.requests.last?.0 == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,"device-local ACL")
    check(acl.requests.last?.1 == UInt(SecAccessControlCreateFlags.userPresence.rawValue),"userPresence on every seed")
    check(seedItems.adds.last?[kSecValueData as String] == nil,"fake retains no secret data")
    check(seedItems.adds.last?[kSecAttrGeneric as String] == nil,"seed never stored in metadata")
    check(wipes == 3,"creation wipe")
    seedItems.addStatus = errSecDuplicateItem
    rejects("no seed replacement") { _ = try vault.create(operationID:"create-operation",authorization:auth(scope:.createCredential,operation:"create-operation",ref:nil,key:nil,bytes:nil)) }
    check(wipes == 4 && seedItems.updates.isEmpty,"duplicate wipe with no update")
    var cancellationChecks = 0
    let cancelVault = MacSeedVault(runtime:runtime,items:seedItems,accessControl:acl,random:FakeRandomBytes(ephemeral.rawRepresentation),
                                   now:{1000},cancelled:{cancellationChecks += 1;return cancellationChecks > 1},
                                   makeContext:{FakeAuthenticationContext()},didWipe:{ memory in check(memory.allSatisfy{$0 == 0},"cancel wipe");wipes += 1 })
    rejects("cancellation after materialization") { _ = try cancelVault.sign(credentialRef:"credential",expectedPublicKey:publicKey,canonical:canonical,
                                                                          authorization:auth(scope:.sign,operation:"sign-operation",ref:"credential",key:publicKey,bytes:canonical)) }
    check(wipes == 5,"cancel wipes once")
    let inventoryItems = FakeSecItems(); inventoryItems.readStatus = errSecSuccess
    inventoryItems.readValue = [[kSecAttrAccount as String:"credential",kSecAttrLabel as String:"zipviz-ed25519:"+publicKey]]
    let inventory = MacSeedVault(runtime:runtime,items:inventoryItems,accessControl:acl,random:FakeRandomBytes(ephemeral.rawRepresentation),makeContext:{FakeAuthenticationContext()})
    let publicOnly = try inventory.publicInventory()
    check(publicOnly.first?.publicKey == publicKey,"public inventory")
    check(inventoryItems.reads.last?[kSecReturnData as String] == nil,"inventory never requests secret")
    check((inventoryItems.reads.last?[kSecUseAuthenticationContext as String] as? FakeAuthenticationContext)?.interactionNotAllowed == true,"inventory no prompt")
    check(InstallationACLStatus.absent(readError:ENOENT) == .empty, "absent extended ACL property is empty")
    check(InstallationACLStatus.inspect(FakeInstallationACLEntries(steps:[.entry(UInt32(ACL_EXTENDED_DENY.rawValue)),.end])) == .denyOnly,
          "stock shared ACL is classified deny-only")
    assertions += try runInstallationChecks()
    print("Passed \(assertions) native Mac adapter assertions with fake Security/authentication/runtime ports.")
} catch {
    print("FAILED: unexpected fixed adapter failure")
    exit(1)
}
