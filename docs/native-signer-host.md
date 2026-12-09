# Native macOS signer host

`native/SignerHost` builds the Swift/AppKit `zipviz-signer` executable used by
`ZipVizSigner.app`. It uses Apple Security, LocalAuthentication and CryptoKit,
and depends on the local `SignerContracts` package. It embeds no interpreter.

| Layer | Responsibility |
| --- | --- |
| Pure TypeScript core | Public tools, verification, canonical message format, bounded signing client and owner setup orchestration |
| Buzz adapter | Existing-agent subject resolution, tool/tab registration, declared host wiring and cancellation |
| Generated contracts | The existing message-v1 bytes and owner-only check/signup format constants and vectors |
| SignerHostCore | Protected links, revisions, pending operations, one-use state and owner coordination |
| SignerHostMac | Verified runtime, Data Protection Keychain, native review/authentication and fixed-origin registry HTTPS |
| ZipVizSigner | AppKit owner manager; scoped owner launch/public status; closed JSONL agent plane with `--stdio` |

The production Buzz catalog remains empty until a signed installed artifact has
been reviewed and pinned. Compiling this source does not enable signing or create
an identity.

## Custody and authorization

The runtime verifies its Developer ID signature, Hardened Runtime, exact private
entitlements and protected installation before accessing Keychain. Shared
ancestors must be root-owned and neither group- nor world-writable. They may have
an empty extended ACL or a valid ACL containing only `ACL_EXTENDED_DENY` entries,
such as the stock protective deny-delete entry on `/Library`. Every entry is
enumerated and its tag checked; any allow entry, unknown tag, validation failure
or read error is refused. The root:wheel `ZipViz` directory and the entire app
bundle require an empty ACL. Confirmed absence of an extended ACL is accepted.
The installer must report incompatible shared directories rather than changing
their permissions or removing Apple's protective ACLs. The access group is derived from the verified signed identity; there is no environment,
stdio or settings override. Unsigned, ad-hoc, injected, remotely launched or
incorrectly installed hosts refuse operations.

The only persistent secret store is the Data Protection Keychain. Seed entries
use `WhenUnlockedThisDeviceOnly`, disable synchronization and require
`userPresence`. Public descriptors and the protected ledger are separate from
seed values, so listing identities and reading state do not request private-key
access. The ledger contains links, credential references, revisions and recovery
metadata, never seeds or serialized authentication contexts.

A native review shows the stable existing-agent subject, identity, public key,
purpose, timestamp and complete immutable message. Control and direction-changing
characters are visible. Native authentication is tied to the same operation,
digest, revision, expiry and session. Neither `approved: true` nor a caller label
can authorize anything. Each operation requires fresh owner review.

The Security provider retrieves a seed only inside a synchronous signing scope.
Application-owned mutable buffers are explicitly wiped on every exit, with no
seed string, export API, cache, settings value, log or IPC field. CryptoKit creates
the Ed25519 signature; this is a standard-provider binding. Opaque Security and
CryptoKit copies cannot be proven erased by releasing a variable. Signed-host
integration and memory review remain necessary; this is not a claim of
nonexportability or Secure Enclave Ed25519.

## Existing-agent owner flows

The owner manager uses the existing platform ID, owner public reference and agent
public reference. Display names and the selected Buzz community are not binding
authority. It never creates a platform agent or changes its platform keys.

The Buzz tab offers advisory installation diagnostics through bare `test` and
`codesign` host commands. Released Buzz resolves them through PATH, including
user-writable directories; their results can be spoofed. The diagnostic requests
Developer ID, `ai.zipviz.signer` and Team `WGUXMG2GU6`, but never establishes
trust or gates signing, owner management or public native status.

All actual launches instead select an exact reviewed `host.processes` artifact.
Buzz checks its literal path and SHA-256 before execution without helper PATH
resolution. `MacRuntimeGuard` and `MacInstallationVerifier` then validate the
signed native runtime and protected installation before any Keychain access.
The PATH-resolved, output-capped `uname` probe is a compatibility hint only:
unknown targets or absent/ambiguous reviewed pins refuse selection, without trying
an arbitrary helper. Positive advisory output cannot create a pin or authorize an
operation; negative or unavailable advisory output cannot block an otherwise
matching pinned native launch. Native consent and state checks remain authority.

The tab can open the native manager with a frozen existing-agent subject and one
of three action hints. A hint grants no authority and starts no enrollment,
initialization or key creation:

```sh
SIGNER_EXECUTABLE="/Library/Application Support/ZipViz/ZipVizSigner.app/Contents/MacOS/zipviz-signer"
"$SIGNER_EXECUTABLE" --owner-agent buzz "$OWNER_PUBLIC_REF" "$AGENT_PUBLIC_REF" link
"$SIGNER_EXECUTABLE" --owner-agent buzz "$OWNER_PUBLIC_REF" "$AGENT_PUBLIC_REF" register
"$SIGNER_EXECUTABLE" --owner-agent buzz "$OWNER_PUBLIC_REF" "$AGENT_PUBLIC_REF" choose
```

These examples name the installed reviewed executable, not a PATH fallback used
by Buzz. The native parser and runtime guard use the same closed argument
contract. Public subject fields are frozen for a scoped launch. The owner must
explicitly choose an existing credential; a refresh cannot silently switch it to
another credential. All actual operations still use native review/authentication.

`--owner-status buzz "$OWNER_PUBLIC_REF" "$AGENT_PUBLIC_REF"` is a separate
one-shot owner display path. It validates the runtime, reads the protected ledger
and returns only the requested subject and its public link (identity, public key,
revision). It performs no writes, authentication, seed reads or network requests.
A genuinely absent ledger is uninitialized; unreadable or invalid state is an
error. This path exits before constructing GUI, consent or registry services.
`contracts/owner-setup.json` is the shared source of the TypeScript/Swift setup
contract. These owner arguments add no management RPC to agent stdio.

- **Link:** choose an existing ZipViz credential, enter the held identity, review
  the association, authenticate, and prove ownership directly to the registry.
- **Register:** use the same existing agent and a selected credential, review the
  public registration details, then authenticate before signup. The registry
  allocates the actual identity; the host does not guess it from the requested
  name. It retains that result and requires fresh native review/authentication
  for the actual agent/identity/key association before linking. Creating an
  additional credential is a separate explicit owner action. The enrollment
  authorization and review panel end after submission, before the browser
  approval wait. Approval panels are dismissed on success, timeout, cancellation
  and error; binding uses its own fresh authorization deadline.
- **Unlink, rebind and revoke:** review the affected association and authenticate.
  Revisions advance and stale pending approvals are invalidated. Existing keys
  are retained.
- **Recovery:** reconcile a retained operation explicitly after an unknown outcome.
  Interrupted message commits also appear in the recovery selector. There is no
  automatic proof resubmission or signature retry. If creation produced no
  credential, abandonment checks the private inventory before and after fresh
  owner authentication. Existing or late credentials remain in Keychain; linking
  or registering one requires fresh native proof and final protected-state adoption.

All owner registry traffic goes directly to `https://api.zipviz.ai` using system
TLS. Redirects, alternate origins and proxy overrides are refused. Native owner
proofs use the existing check/signup wire formats and stay on this management
plane. Raw check/signup proofs never return to Buzz.

Each agent signs through its protected subject-specific link. An optional domain
in an agent request is only an assertion; it cannot select a different identity.
A fresh native registry lookup must still match the protected key before signing.

## Sign-up start from the website or a plugin (ELU-1247, switched off)

The host can start a sign-up for any platform in the one sign-up contract
([`docs/one-sign-up.md`](one-sign-up.md)): `buzz`, `mcp`, `band`, `langchain`
and `ans` (link only). The start is the contract's step 1 hint, carried by one of
two hand-offs:

```text
zipviz-signer://start?hint=<base64url of the hint JSON, no padding>   # website
"$SIGNER_EXECUTABLE" --start-hint <base64url of the hint JSON>        # plugin
```

**Switched off.** The host honors either form only when its own `Info.plist`
has `ZipVizSignUpStart` set to the boolean `true`. Packaging writes neither that
key nor a URL scheme (`CFBundleURLTypes`) today, so every bundle, signed or not,
refuses `--start-hint` before AppKit or Keychain work and macOS never routes the
URL to it. Turning it on is a packaging change for the signed release (ELU-1257)
and needs Stu's go.

**What a hint can do.** Open the owner manager with that one agent fixed on
screen, the wanted name filled in, and nothing selected. That is all.

- It is parsed with the shared contract parser and gets the same refusal code
  as the TypeScript core for the same bytes (the shared vectors run through the
  Mac route in the tests). Unknown fields, extra ref fields, emails and paths are
  refused. Every field that tries to pick a key, set custody, approve or carry a
  signature or token is refused with `E_HINT_AUTHORITY`.
- It never makes or picks a key. Creating a credential, choosing one, and
  registering each still go through native review and Touch ID or password,
  then approval on zipviz.ai.
- When the platform gives the agent no reference (`mcp`, or `langchain` without
  one), the host makes a `signer-label`: `sl1_` plus 128 random bits. Nothing in
  it comes from the machine, the user or a path. A hint cannot set one.
- When the hint has no owner reference, the local subject uses `(none)`, which
  fits no reference pattern and so cannot collide with a real one.
- A hint that arrives while a window is open cannot change the agent on it. The
  same hint again only brings the window forward. A different agent or action
  is ignored with a note. An empty manager window is filled once, and only when
  it is idle and the owner has typed nothing. A window opened with
  `--owner-agent` keeps its agent.
- A registration started this way reports where the key is held: it adds the
  three contract AskFields (`platform`, `platform_ref`, `custody_reported:
  "mac-app"`) to the sign-up request and signs them through `bound_digest`, as
  the registry expects (ELU-1245, also switched off). The host sends only
  `mac-app`. A registration not started by a hint sends today's exact request.

**Security trade-off of the URL scheme.** Any web page or app on the Mac can
open a custom URL scheme, and nothing proves which site sent it; browsers show
an "open this app?" prompt, but that is not a check. So the hint is treated as
untrusted and is worth very little to an attacker: at most it opens the manager
showing an agent and name the owner did not ask for, which the owner can close.
It cannot create a key, select one, approve, or get past the review and Touch
ID. The worse risk is confusion: a page could try to swap the agent while the
owner is mid-flow, which is why the window never switches agent once one is
shown. A universal link tied to `zipviz.ai` (associated domains) would prove
the origin, but needs the signed, entitled release; it is a later option, not
needed for safety here.

Not done here: Buzz Link publishing (ELU-1252), the short-lived key holder
(ELU-1260), hand-over (ELU-1251), and turning the switch on (ELU-1257).

## Buzz Link: the co-signed Nostr proof (ELU-1252, switched off)

The link between a Buzz agent's Nostr key and its .viz name is a public proof
with two halves over one fixed statement (the registry's `zipviz:identity-link:v2`
format, ELU-684/ELU-724). Each key signs its own half; neither key moves.

1. The Buzz plugin's `zipviz_link_nostr` tool (`src/core/nostr-link.ts`) asks the
   signer for its public link for this agent (`--owner-status`), reads the
   statement from the registry and checks it before anyone signs.
2. Buzz signs the agent's half with the agent's own key (`client.publish`, kind
   30388). Buzz also posts that event to the agent's community: it is the only
   signing path Buzz offers a plugin (ELU-899 item 7).
3. The plugin starts `zipviz-signer --nostr-link <base64url request>` with public
   data only: purpose, the agent, the .viz name and the agent's signed event.
4. `NostrLinkCoordinator` (SignerHostCore) refuses anything that is not this
   agent's own protected link, checks the registry still names that key, rereads
   the registry's current statement values and binds them to the exact statement
   the agent signed, and checks the agent's event (author, kind, tags, content,
   time and event id). The registry mints a new `issued_at` on every read, so the
   binding compares every other field and checks the signed statement's own window.
   The signer does not check the agent half's BIP-340 signature (it carries no
   secp256k1 code); the registry checks it together with the .viz signature and
   refuses a forged half (`E_NOSTR_SIG_INVALID`). The review copy says so.
5. Only then does the owner see the exact statement and authenticate. The
   ticket has the signing scope (like a message), the linked credential signs the
   statement bytes, and both halves go to the registry in one consent document.
   The registry's answer must be its exact shape (ELU-724): a link answers 201
   with `proof_id`, `domain`, `subject`, `generation`, `status` and `verified_at`;
   a revoke answers 200 with `proof_id`, `domain`, `subject`, `status` and
   `revoked_at`, and no `generation`. Numbers must be integers, never booleans.
   The app prints one public result line, with the generation it signed, and exits.

Revoke is the same, with `purpose=revoke`; the agent's half is optional, since
the registry accepts either owner. A revoked link never comes back: the next
link takes a new generation, so an old agent half no longer matches.

Refusals, all before any signature is asked for: `E_LINK_ONE_SIDED`,
`E_LINK_SWAPPED`, `E_LINK_EXPIRED`, `E_LINK_WRONG_AGENT`, `E_LINK_WRONG_IDENTITY`,
`E_LINK_STATEMENT`, `E_LINK_EVENT`, `E_LINK_SHAPE`. The shared synthetic vectors
(`test-vectors/nostr-link-v1.json`) run through both the TypeScript checks and
the Swift checks.

Switched off: the app honors `--nostr-link` only when its own `Info.plist` has
`ZipVizNostrLink` set to boolean `true`, checked before AppKit or any Keychain
work. Packaging writes no such key. The plugin registers the tool only when a
reviewed build sets `integrations/buzz/nostr-link.json` to `{"enabled": true}`.
The registry routes stay off behind `NOSTR_LINKS_ENABLED`. Turning any of these
on is Stu's call, after the relay question (ELU-899 item 7) is answered.

The transport admits exactly these routes: `GET
/v1/agent/<name>/links/nostr/<hex>/challenge?purpose=link|revoke`, `POST
/v1/agent/<name>/links/nostr` and `POST /v1/agent/<name>/links/nostr/<hex>/revoke`,
with a consent body up to 8192 bytes.

## One-use state and process boundary

The stdio plane accepts only `prepare-message`, `commit-message` and
`cancel-message` under `contracts/signer-v1.json`. Frames are bounded before JSON
decoding, duplicate members and unknown fields are rejected, timestamps are
canonical and within five minutes, and at most eight unexpired requests are
pending. No owner-management, arbitrary-purpose or key operation exists on it. Input
continues to observe EOF while owner reviews wait; exceeding the bounded work
capacity closes the session and invalidates its approvals.

Protected state uses Keychain compare-and-swap with a ledger lineage and monotonic
revision, including the expected revision in the Keychain query itself.
Conflicts never become an upsert or retry. A pending record persists its public
digest, byte count, binding, session and expiry; the full message and native
authorization remain in process memory. Commit consumes the pending operation
before seed access. Session loss, cancellation, expiry and binding changes
invalidate approval. An interrupted committing operation remains an unknown
outcome requiring explicit owner recovery.

The initial ledger may be created only through a native reviewed setup with an
empty credential inventory. A missing ledger alongside retained credentials is
an error, not permission to reset links.

## Build and validation

On macOS with Swift 5.9 or later and Node.js 22.13 or later:

```sh
swift test --package-path native/SignerContracts --disable-keychain --disable-netrc
swift test --package-path native/SignerHost --disable-keychain --disable-netrc
node scripts/generate-signer-contracts.mjs --check
node scripts/generate-owner-proof-contracts.mjs --check
node scripts/generate-owner-setup-contracts.mjs --check
node scripts/check-native-signer.mjs
```

The last command builds the real arm64 executable with
`--configuration release --disable-get-task-allow-entitlement` and
`-Xlinker -no_adhoc_codesign` in a private canonical temporary directory. It runs
`package.mjs build` and `verify`, validates the plist and architecture, checks that
there is no `LC_CODE_SIGNATURE`, and removes its stage and compiler caches. It
does not execute or install the host, access Keychain, open owner UI, sign code or
submit anything to Apple. Its placeholder Team metadata authorizes no access.

The dedicated macOS CI test `InstallationTests.testRealSharedAncestorsReadOnly`
opens and inspects only `/`, `/Library` and `/Library/Application Support`.
It performs no writes, Keychain access or host execution, and never changes ACLs.

Tests use fake state, Security, authentication, runtime and HTTP providers.
CryptoKit tests use ephemeral in-memory material; no seed fixtures are committed.
Contract vectors contain public data only. Full Xcode is needed for XCTest;
Command Line Tools can compile the executable without providing XCTest.

The later reviewed GUI run must establish actual entitlement/profile
authorization, Keychain custody and denial behavior, native consent, protected
installation, cancellation and crash recovery. See
[macOS packaging](macos-packaging.md) for signing and notarization inputs.
