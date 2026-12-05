# Native signer contract tests

This library is the contract and policy test target for the future compiled
ZipVizSigner host. It is not an app, an IPC server, a Keychain implementation, a
signer or an installer. No executable is produced and no Keychain, UI, network,
agent account or production identity is accessed.

Run the XCTest suite on macOS with a full Xcode installation:

```sh
node scripts/generate-signer-contracts.mjs --check
swift test --package-path native/SignerContracts
```

`contracts/signer-v1.json` is the public source for the closed agent protocol,
limits, purpose, existing message-v1 field order and custody policy. Run
`node scripts/generate-signer-contracts.mjs` after an intentional source change;
CI checks the generated Swift schema, TS fixture and public test vectors.
The Swift validator derives its allowed fields/types directly from the generated
schema. The generated codec preserves the existing JS message-v1 field order.
The CryptoKit tests verify public signatures and reject changed bytes; they do
not introduce a cryptographic implementation or persist a private key.

Some Command Line Tools installations do not include XCTest. The standalone
assertion runner compiles the same sources and exercises the public-vector and
policy checks without XCTest:

```sh
swiftc -module-name SignerContracts native/SignerContracts/Sources/SignerContracts/*.swift native/SignerContracts/Checks/main.swift -o /tmp/zipviz-contract-checks
/tmp/zipviz-contract-checks contracts/message-v1-vectors.json
rm /tmp/zipviz-contract-checks
```

These are test binaries only, with no application packaging or entitlement.
Use a disposable scratch/module-cache directory on a shared host.

The agent protocol has only prepare-message, commit-message and cancel-message.
Prepare freezes a protected pending operation, performs full native owner
review/authentication, and returns public ready metadata. The shared client
revalidates its platform caller after the owner wait and before commit.
Prepare independently validates the canonical millisecond UTC timestamp within
five minutes of its live clock, the 1 MiB UTF-8 message bound and the subject.
Malformed input reaches neither owner authentication nor queue mutation. A valid
request reclaims expired entries before enforcing the eight-pending-operation
limit, also before authentication. Proposed links require a valid subject and
domain, a 64-character lowercase hexadecimal public key, and a nonempty
credential reference of at most 512 UTF-8 bytes. Subject references reject
controls, line separators and bidi controls; full message review renders those
characters visibly while preserving the original message and byte count.

Commit independently checks requester, exact agent link/revision, live clock skew, expiry and
one-use state before authorizing message-v1 signing. Cancellation returns no
signature. No agent-supplied approval, challenge, registry body, origin, key path
or arbitrary purpose is accepted. Join/check proofs stay in the future native
owner-management plane.

`NativePolicyModel` uses in-memory fake protected state and a fake owner
authentication port solely for unit tests. It does not claim OS isolation,
durability, crash recovery, real consent or real signing. Register in this model
tests authentication/CAS only; it performs no enrollment. Production storage,
trusted kernel/D-Bus principals, direct fixed-origin native HTTPS, native UI,
LocalAuthentication, seed access/wiping and serialized durable commit remain
separate implementation and integration gates.

The macOS custody policy requires the private team access group, Data Protection
Keychain, WhenUnlockedThisDeviceOnly and userPresence on every seed item. Public
status/link listing does not authenticate; every Link/Register/Unlink/Rebind
mutation requires fresh native review and LAContext authentication. Those
requirements are policy assertions here, not an implemented Keychain guarantee.
Opaque framework copies and crash behavior require separate security verification.

The future user-context app path is
`/Library/Application Support/ZipViz/ZipVizSigner.app/Contents/MacOS/zipviz-signer`.
A reviewed installer must verify all ancestors, root ownership, mode 0755,
nonwritable ACLs and no symlinks, then validate the complete signed/notarized
bundle. No app packaging/signing, real keys, UID rollout or agent bindings are
part of this test target.
