# Two-machine fixture rehearsal

This runbook rehearses the Buzz plugin's signing tool, JSONL signer transport,
signature handoff, and the peer's verification tool using only
`machine-a.example.viz` and `machine-b.example.viz`. It generates disposable
Ed25519 keys in isolated child memory and transfers only public data.

The real plugin source is bundled into a temporary **test-only** adapter with a
fixture artifact entry. A fake Buzz host connects it to one of two signer modes:

| Mode | What runs | What is simulated |
| --- | --- | --- |
| Default | Node protocol double; real Ed25519 signatures | Native signer policy, owner review, storage and registry |
| `--native-core` (macOS) | Production `NativeSignerHost` and `SignerContracts`, CryptoKit signatures | Memory storage/registry and simulated owner authorization |

The Swift test executable lives under `native/SignerHost/Tests/`; it imports no
macOS production adapters and never becomes `ZipVizSigner.app`. It accepts only
the two fixed fixture subjects and domains. The production artifact catalog stays
empty, the distributed plugin is unchanged, and the production signer keeps its
runtime and installation checks. This rehearsal performs no registration,
production identity use, Keychain access, signed/notarized release, installation,
or video recording. Real Buzz, native owner UI and protected custody are separate
owner-run release checks. Do not install or run Buzz to follow this runbook.

## Prepare both machines

Use the same reviewed revision on both machines. Machine A can be Linux or macOS;
Machine B needs macOS with Swift to exercise the native core. Both need the
repository's supported Node.js version and development dependencies:

```sh
git rev-parse HEAD
npm ci --ignore-scripts
npm run check:buzz
```

Dependency installation can use the package registry. The rehearsal itself has no
network transport: the fake host intercepts only the plugin's fixed
`https://api.zipviz.ai/v1/verify` request and verifies the exact canonical v1 bytes
with Node's Ed25519 provider before returning a contract-shaped fixture verdict.
It never submits that request. Any other request fails closed.

Choose new output directories outside the checkout for each run. Existing output
directories are refused to preserve prior evidence. Do not supply real keys,
domains, messages, URLs, hostnames or signer paths: the CLI has no such options.

## Local dry run before transfer

```sh
node scripts/two-machine-rehearsal.mjs dry-run --out /tmp/zipviz-fixture-dry-run
```

This signs both fixture directions with fresh isolated signer children, then
verifies each public transfer file in a fresh Node process. It checks a changed
copy of each message returns `E_SIG_MISMATCH`. The resulting `dry-run.json`
explicitly records **one physical machine**, a fake Buzz host, protocol-double
mode, operations, fingerprints, and limitations. It is not a two-device result.
On macOS, add `--native-core` to exercise production native core policy with the
memory-only ports. That compiles a test product using Swift with Keychain and
netrc integration disabled, and deletes its temporary build afterward. It may
take several minutes on a cold compiler cache.

The checked-in [recorded dry run](rehearsal/local-dry-run.json) is a Linux
protocol-double result. Its expired receipts are historical evidence; generate
new receipts to repeat verification. CI separately runs the macOS native-core
fixture path and enforces the expected success and altered-message failure.

## Machine A to Machine B

On Machine A:

```sh
node scripts/two-machine-rehearsal.mjs sign --machine a --out /tmp/zipviz-fixture-a
```

The printed result gives `publicKey`, `transferSha256` and the exact
`prepare-message`, `commit-message` operation sequence. Copy only
`/tmp/zipviz-fixture-a/transfer.json` to Machine B using your existing file-transfer
method. Compare its SHA-256 and public-key fingerprint with Machine A's displayed
values over your normal trusted channel before checking it. Private keys are
never written or transferred. The CLI neither connects to another machine nor
chooses a transfer destination.

On Machine B, run within five minutes of signing:

```sh
node scripts/two-machine-rehearsal.mjs verify --input /tmp/from-machine-a/transfer.json
```

Expected: `result: "passed"`, `verified: true`,
`alteredMessageRejected: true`, `networkRequests: 0`. The verifier enforces the
five-minute timestamp window; a late transfer fails and requires a new signing
run in a new directory. It does not retry or change the timestamp.

## Machine B to Machine A through the native core

On Machine B (macOS):

```sh
node scripts/two-machine-rehearsal.mjs sign --machine b --native-core --out /tmp/zipviz-fixture-b
```

Expected signer mode: `native-core-memory-ports`. The actual native core handles
prepare/review, fresh registry fixture match, binding revision and one-use commit;
the owner and registry are explicitly test doubles. Native canonicalization and
CryptoKit signing must agree with the verifier on Machine A, including the fixed
message's newline, accented character and emoji. The key dies with the fixture
child. The production app executable is never launched.

Copy only `transfer.json` back, compare the displayed public key and file hash,
then on Machine A run within five minutes:

```sh
node scripts/two-machine-rehearsal.mjs verify --input /tmp/from-machine-b/transfer.json
```

The same success fields are required. A non-macOS Machine B can run without
`--native-core` for a protocol-only rehearsal; record that mode honestly.

## Save the result

Retain the reviewed Git SHA, each machine's OS/Node version, the signer mode,
sign and verify JSON outputs, public transfer files, transfer hash comparisons,
and the time of both directions. Record whether these commands ran on one or two
physical machines. No actual two-machine execution is implied by the local dry
run or by two local processes. Keep machine-specific paths and host details out
of a public record.

The public key in a transfer file is self-asserted fixture data. Passing verifies
signature consistency with that key, not registry ownership, protected custody,
native consent, platform authenticity or trust status. A replaced file plus
replaced key can create another internally consistent fixture, which is why the
operator compares its hash and fingerprint independently. This fixture verifier
must never be used to evaluate production identities.

The CLI rejects unknown fields, non-fixture domains, oversized/nonregular or
symlinked input files, unknown arguments and reused output directories. A changed
message, key, identity, signature or expired timestamp exits nonzero. Temporary
bundles/builds and signer processes are cleaned up; output evidence remains for
inspection. Remove only your disposable run directories after recording evidence.
