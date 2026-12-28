# Shared core and platform adapters

ZipViz integrations use one portable TypeScript core. A platform adapter supplies host
ports and registers the core's tool definitions; it does not implement verification,
canonical signing formats, cryptography or key storage.

```text
Buzz adapter                    Another platform adapter
  tool registration               tool registration
  host HTTP/process wiring        host HTTP/process wiring
  caller/lifecycle context        caller/lifecycle context
               \                 /
                portable TypeScript core
                 |             |
          read-only HTTPS      closed native signer client
                 |             |
           api.zipviz.ai       OS SignerHost
                               protected links and pending operations
                               native owner review and authentication
                               existing signing implementation/provider
```

The public core entry point is `zipviz-mcp/core`. It contains lookup, verification,
status, the deprecated explanation notice, public tool schemas, canonical message
format definitions, signature-format validation and bounded transport framing.
The MCP server reuses the same canonical format and signature validator.

## Current build boundary

This source build provides the portable core, a Buzz adapter, a second-adapter
canary, native contract tests, and the Swift/AppKit SignerHost source.
The production manifest contains no placeholder helper paths or hashes. Signing
returns unavailable until a matching signed installed host is reviewed and pinned.
Read-only tools require no helper, credentials or agent binding.

The [native host](native-signer-host.md) implements protected state, Keychain
provider binding and native consent. Fake-provider tests and an unsigned build
do not establish live Keychain isolation, owner UI security, opaque framework
buffer erasure, signed runtime authorization or protected installation. Those
remain gates for the packaged-host GUI integration run. Linux principal
separation remains a separate rollout.

## Agent and owner boundaries

A binding identifies an existing platform agent by
`(platformId, platformOwnerRef, platformAgentRef)`, rather than by display name,
harness, active community or a machine-wide default. On Buzz the references are
the existing owner's public key and the agent's public key. Linking does not
create an agent or replace its platform keys.

An owner can eventually link an existing agent to an existing owned .viz credential,
or register a .viz identity for that agent through the native owner interface.
The authoritative credential reference, identity, permitted purposes, revision and
pending operation state stay in the OS protected boundary. Display settings and
adapter-supplied registry responses cannot authorize a binding.

Agent tools expose only ordinary `message-v1` signing, plus public reads. Link
and registration proofs belong to the native owner plane: that host must fetch
and submit them directly to the fixed HTTPS registry origin, reject redirects and
never return join/check signatures through the plugin protocol.

Signing freezes the exact message and binding in a pending native operation.
Native review and authentication happen before the ready response. The core then
revalidates the platform caller before sending commit. The native host checks the
protected binding revision and expiry and consumes the authorization once.
Cancellation, stale membership, revision changes, expiry and replay must not
produce a signature. A caller-provided approval flag is never authority.

The native host and reference policy check canonical UTC millisecond timestamps against the
live clock within five minutes, limits messages to 1 MiB of UTF-8 and admits at
most eight pending operations after sweeping expired entries. Link mutations
validate the identity, public key and opaque credential reference before owner
review. Subject references reject control and bidi characters; the full message
review renders controls, bidi markers and line separators visibly without
changing the signed bytes.

## OS host requirements before release

On macOS, the final `ZipVizSigner.app` runs as the logged-in user from a
root-controlled, symlink-free hierarchy such as
`/Library/Application Support/ZipViz/ZipVizSigner.app`. Every ancestor, ACL and
final file must be checked; `/Library/Application Support` must be non-group-writable
`0755`. An app bundle, Developer ID signature, embedded provisioning profile,
notarization and Hardened Runtime are release gates. There is no entitled Node
interpreter or plugin-controlled code loading.

Every seed item must use the private `<TEAM_ID>.ai.zipviz.signer` Data Protection
Keychain group, `WhenUnlockedThisDeviceOnly` and mandatory `userPresence`.
Link, Register, Unlink and Rebind each require fresh native review and
`LAContext` authentication. Public status and link listing in that same private
group must not trigger authentication simply when an agent tab opens. No seed
may enter plugin settings, agent output, IPC, environment, arguments or logs.
Application-controlled transient seed buffers must be wiped on every exit path;
framework-owned copies and crash behavior need separate verification.

On Linux the existing protected local signer and its existing key remain in place.
The final consent broker must use separated principals, protected state and
noncached owner authorization. A same-UID agent that can reach an authorized signer
socket or owner display is not an eligible deployment. This build changes no
principals, sockets, policies or keys.

Buzz helper releases must declare separate literal path/hash entries for each
supported target, within its 16-process limit. Lazy `uname -sm` output is capped at
128 bytes and used only to select an exact target; it is not authorization.
Unknown targets, malformed replies, absent artifacts and protocol mismatches fail
closed. No PATH fallback or automatic helper download is allowed. Linux artifact paths
reject mutable `current` and `latest` release directory names. The plugin build
checks every transitive bundle input against an explicit allowlist; adding a new
module requires an intentional review of that boundary. Stage and validate
a matching immutable helper before offering the manifest-pinned plugin update.

## Verification

Run the repository checks:

```sh
npm ci --ignore-scripts
npm run typecheck
npm run build
npm run check:buzz
npm test
swift test --package-path native/SignerContracts --disable-keychain --disable-netrc
swift test --package-path native/SignerHost --disable-keychain --disable-netrc
node scripts/check-native-signer.mjs
```

The native XCTest suite needs a full Xcode installation; the macOS CI job runs it
independently of the Node matrix. A [standalone assertion runner](../native/SignerContracts/README.md)
supports Command Line Tools installations without XCTest. Fake-host tests exercise the generated Buzz module, lazy helper
selection and signing lifecycle. The second-adapter canary exercises the same core
without Buzz-specific business logic. Contract fixtures contain public, synthetic
test data.

Before releasing a native host, additionally verify signed-bundle/profile
entitlements, protected paths and ACLs, nested resource tampering, inherited loader
environment, same-user Keychain denial, per-operation consent, buffer cleanup and
crash recovery. Linux rollout must demonstrate that agent principals cannot bypass
the broker. Run an approved two-machine smoke test only after owner-selected
bindings and packaged-host review.
