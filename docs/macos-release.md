# Stage a signed and notarized macOS release

`scripts/macos-signer/release.mjs` builds the production arm64 native app and
orchestrates the existing [macOS packaging checks](macos-packaging.md). It stages
the signed, notarized and stapled app, its distribution ZIP, and an unchanged
snapshot of the reviewed Buzz plugin. It never installs, publishes, creates a
GitHub release, changes the signer catalog or launches the app or Buzz.

The script references only these public identifiers:

| Reference | Value |
| --- | --- |
| Developer ID certificate SHA-1 | `FBBE8452EC2BAE4806EE03C04AD97254B06C0A27` |
| Developer Team | `WGUXMG2GU6` |
| Existing notarytool Keychain profile name | `zipviz-notary` |
| Native bundle | `ai.zipviz.signer` |

These references are not credentials. The existing Developer ID private key and
notary credentials stay in the owner's OS services; the script never obtains or
prints their values. It accepts no identity override, password, Apple ID, API
key, exported keychain, credential environment setting or secret file. A public
Developer ID provisioning profile is an explicit path input, read only during
the later approved release by the existing packaging validator.

## Credential-free check

Check mode can run on Linux, macOS or CI before release approval. It validates
public argument syntax and prints the planned operations and fixed public
references. It reads no profile or filesystem metadata, executes no subprocess,
creates no stage, and checks no certificate or credential availability. A
successful check is not release authorization or proof of notarization.

```sh
node scripts/macos-signer/release.mjs check \
  --version 1.2.3 \
  --staging-dir /nonexistent/zipviz-release-check \
  --provisioning-profile /nonexistent/ZipVizSigner_DeveloperID.provisionprofile
```

Expected output includes `mode: "check"`, `credentialsAccessed: false`,
`commandsExecuted: 0` and `releaseAuthorized: false`. The nonexistent paths are
intentional; they demonstrate that check mode needs no release inputs or
credentials. The release version above is syntax-only example data.

Tests run this real check command with no available tool PATH and a missing
profile, including in macOS CI. Signing and notarization tests use in-process
doubles. No CI job invokes the real release mode.

## Release approval and workstation

Do not run release mode until the independent security scan and release review
have explicitly cleared the release gate for the reviewed revision. Waiting for
a date or passing check mode never clears it. The owner must verify that decision
record before adding `--scan-approved`; the flag records an owner attestation,
not an online check of the decision system.

Then run only in the designated owner release workstation's local GUI Terminal.
The script requires a direct interactive terminal on macOS, the current console
owner, and the Aqua launchd session; it refuses SSH, CI, root and redirected
terminal sessions before preparing the stage or invoking packaging tools. Those
checks establish a local GUI context, not which physical Mac is authorized. The
owner remains responsible for using the designated release workstation.

Before that approved run:

1. Use the exact reviewed Git revision and record `git rev-parse HEAD` locally.
2. Use a supported Node.js release and Swift/Xcode toolchain; run the repository
   test, typecheck, build, bundle and contract checks.
3. Confirm the owner's existing matching Developer ID identity, public
   provisioning profile and named notary profile are already provisioned through
   the approved OS workflow. Do not export or copy private material into the repo
   or the script.
4. Choose a new canonical absolute staging path outside the source checkout,
   under an existing safe directory. Existing stages and symlinked ancestors are
   refused. The provisioning profile must be outside that new stage.

Only after approval, set the public values in the GUI Terminal and invoke:

```sh
node scripts/macos-signer/release.mjs release \
  --version "$APP_VERSION" \
  --staging-dir "$RELEASE_STAGE" \
  --provisioning-profile "$PUBLIC_PROVISIONING_PROFILE" \
  --scan-approved
```

The wrapper deliberately has no credential discovery, keychain unlock/import,
password prompt fallback, remote mode, automatic retry or alternate helper path.
The OS may request owner approval when its signing service uses the existing
key. Do not run it over SSH to work around that prompt.

## Operations and results

The wrapper compiles only the production `zipviz-signer` product for arm64,
using release configuration, disabled debug entitlement signing, no linker
ad-hoc signature, and disabled SwiftPM Keychain/netrc integration. Child processes
have a fixed system PATH, the existing home directory and stage-local compiler
cache paths; credential and runtime-injection environment variables are not
forwarded. Tool output is bounded and never copied to script output or errors.

It calls the existing `buildBundle` and `verifyBundle` implementations, then
validates and freezes the initial unpinned plugin snapshot before signing or
submission. A changed nonempty catalog or invalid plugin input stops there.
It then calls the existing `signBundle` and `notarizeBundle` implementations.
The signing stage validates the public profile,
uses the exact certificate, secure timestamp and closed Hardened Runtime
entitlements, and checks the actual resulting identity. Notarization requires
an `Accepted` result and clean matching log, staples and validates the app,
requires Gatekeeper's `Notarized Developer ID` acceptance, and builds a fresh ZIP
containing the stapled ticket. It does not accept a plain Developer ID assessment
or disabled Gatekeeper checks.

Successful output is public artifact metadata, also saved as
`release-result.json` in the private stage:

- `ZipVizSigner.app` and `ZipVizSigner.zip` paths, executable/archive SHA-256,
  version, certificate fingerprint and accepted submission ID.
- `buzz/manifest.json` and `buzz/plugin.js`, copied unchanged with SHA-256 hashes.
- Explicit `published: false`, `installed: false` and `catalogModified: false`.

The Buzz snapshot retains the reviewed empty catalog. It is not a plugin with an
enabled native signer pin. Reviewing a real signed artifact pin, enabling that
catalog and applying the protected root-controlled installation remain separate
steps. Never put an unsigned fixture hash or a guessed pin in the catalog.

The stage stays private (`0700`); the app has distribution modes from the
existing packaging tool. The wrapper preserves compiler caches, bundle and other
stage contents on either success or failure. Inspect and remove only the
task-created stage after recording the result.

On any failure, stop and preserve the stage. Signing may have mutated the bundle;
submission may have completed even after a timeout or unknown response. A valid
public submission ID is retained in the sanitized error when available. Reconcile
the existing submission with Apple's approved owner workflow before deciding on
a new attempt; do not blindly rerun or resubmit. The wrapper never repairs or
reuses a partially completed stage.

This script and its credential-free tests cannot establish actual Keychain
custody, native consent, installation safety or runtime authorization. Those
checks require the separately approved owner-run integration procedure.
