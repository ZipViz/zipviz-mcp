# Prepare the native macOS app

The packaging tools assemble an explicitly supplied native Mach-O executable into
`ZipVizSigner.app`. They do not implement the SignerHost, create credentials,
change agent bindings, install software or modify the Buzz artifact catalog.

The production source is the Swift/AppKit host in `native/SignerHost`. See
[native host architecture and tests](native-signer-host.md). Build its explicit
`zipviz-signer` product for arm64 with `--configuration release`,
`--disable-get-task-allow-entitlement` and `-Xlinker -no_adhoc_codesign` before
packaging; there is no fallback stub or substitution of a contract test runner.

The unsigned smoke test uses the distinct `ZipVizSignerFixture.app` and
`ai.zipviz.signer.fixture` identifier. It is marked non-distributable, never
executed, and rejected by the signing and notarization commands.

## Unsigned preparation

Use Node.js 22.13 or later on macOS and a private, canonical staging directory.
The executable and output paths must be explicit. Existing output is not
overwritten. Symbolic links and unsafe staging paths are refused.

```sh
node scripts/macos-signer/package.mjs build \
  --executable "$SIGNER_EXECUTABLE" \
  --output "$STAGING_DIR/ZipVizSigner.app" \
  --version "$APP_VERSION" \
  --team-id "$DEVELOPER_TEAM_ID" \
  --arch arm64

node scripts/macos-signer/package.mjs verify \
  --bundle "$STAGING_DIR/ZipVizSigner.app"
```

The native input must already be built for the requested architecture without
a linker ad-hoc signature (for Swift, pass `-Xlinker -no_adhoc_codesign`). The linker flag alone does not disable SwiftPM's separate debug entitlement signing
step; the host check disables that step and rejects any signature. Packaging
does not execute it, invoke an interpreter or download another executable.
The app root, internal directories and executable use distribution mode `0755`;
public plist/metadata files use `0644`, while the staging parent remains private.
The resulting bundle contains `Contents/Info.plist`,
`Contents/MacOS/zipviz-signer` and packaging metadata in `Contents/Resources`.
Production metadata uses `ai.zipviz.signer`, `LSUIElement=true` and the
`zipviz-signer` executable name.

Unsigned build/verification performs no signing, credential lookup, profile
installation or notarization. No provisioning profile or active entitlements are
embedded in an unsigned bundle. Structural validation and hashes do **not** prove
Hardened Runtime, Developer ID identity, profile authorization, Keychain custody,
notarization or Gatekeeper acceptance.

## Later owner-run GUI release

The [release orchestration runbook](macos-release.md) provides a credential-free
check mode and the later explicitly approved local GUI staging command. It reuses
the signing and notarization operations below without changing the release gate.

Run this stage only after review, using a real production SignerHost and the
owner's macOS GUI session. Signing and notarization commands reject SSH sessions
and test fixtures. They never unlock a keychain, import a key, change key ACLs,
use a password argument or fall back to ad-hoc signing. Signing mutates the
private stage; after a failure, preserve it for inspection and prepare a fresh
unsigned stage rather than attempting an automatic repair or retry.

The owner supplies these inputs outside the repository:

- A Developer ID Application certificate identity, selected by its SHA-1
  fingerprint, whose private key is already in the owner's keychain.
- The public Team ID and a matching Developer ID distribution provisioning
  profile authorizing this app's restricted Keychain access group.
- The name of an existing `notarytool` Keychain credential profile.

The certificate alone does not authorize `keychain-access-groups`. A matching
profile is required and is embedded at
`Contents/embedded.provisionprofile` during the GUI release stage.
The scripts generate only the closed entitlement set:
`com.apple.application-identifier`,
`com.apple.developer.team-identifier` and `keychain-access-groups`.
Debugging, JIT, DYLD environment and disabled library-validation exceptions are
not enabled.

This project requires the profile App ID prefix to equal the supplied Team ID;
legacy profiles with a different prefix are rejected. A profile may allow a
Team wildcard, but the actual signed entitlements must name only the exact
private access group above.

```sh
node scripts/macos-signer/package.mjs sign \
  --bundle "$STAGING_DIR/ZipVizSigner.app" \
  --identity "$DEVELOPER_ID_CERT_SHA1" \
  --team-id "$DEVELOPER_TEAM_ID" \
  --provisioning-profile "$DEVELOPER_ID_PROFILE"

node scripts/macos-signer/package.mjs notarize \
  --bundle "$STAGING_DIR/ZipVizSigner.app" \
  --team-id "$DEVELOPER_TEAM_ID" \
  --provisioning-profile "$DEVELOPER_ID_PROFILE" \
  --identity "$DEVELOPER_ID_CERT_SHA1" \
  --keychain-profile "$NOTARY_PROFILE_NAME" \
  --archive "$STAGING_DIR/ZipVizSigner.zip"
```

The signing stage requests a secure timestamp and Hardened Runtime with
`codesign --options runtime --timestamp --entitlements`, then verifies the
actual signature, exact code identifier, Team, Hardened Runtime CodeDirectory,
secure timestamp and signed entitlements. A local `Signed Time=` is insufficient. It does not use `--deep` signing.
The native bundle has no embedded Node or Python interpreter; these are
packaging tools outside the app.

Profile decoding and field checks establish consistency, **not** proof that Apple
authorized the profile. In particular, successful `security cms -D` decoding
must not be treated as profile authentication. macOS separately checks Apple's
profile signature and authorization when the app executes. Actual production
Keychain access and native owner-consent behavior remain integration gates.

Notarization uses only `--keychain-profile NAME`, waits for a terminal result
and requires `Accepted`. It staples and validates the **app**, assesses it with
Gatekeeper, then recreates the distribution ZIP to include the stapled ticket.
The assessment must explicitly accept the app as `Notarized Developer ID`;
disabled assessments, local overrides and plain `Developer ID` do not qualify.
Archive output must remain outside the app under case-insensitive path comparison.
ZIP files cannot themselves be stapled. A timeout or unknown submission outcome
must be reconciled with Apple before another submission; the tool does not
blindly retry.

No credential is accepted through repository configuration. A profile name is a
lookup name, not its stored secret. Do not put Apple IDs, app-specific passwords,
API keys, signing keys or exported keychains in source, fixtures, command files,
chat or logs.

## Verification used by this PR

```sh
npm ci --ignore-scripts
npm test
npm run typecheck
npm run build
npm run check:buzz

# macOS only: builds and inspects a non-distributable unsigned fixture
node scripts/check-macos-packaging.mjs

# macOS only: compiles the real arm64 host, packages and verifies without running it
node scripts/check-native-signer.mjs
```

The macOS smoke test compiles a dedicated test fixture with
`-Xlinker -no_adhoc_codesign`, packages it in a private temporary directory and
checks the bundle with the production unsigned verifier, `plutil`, `lipo` and
`otool`. It confirms that no `LC_CODE_SIGNATURE` load command exists and tests
the real plist decoder with synthetic date/data values. It never launches the
fixture or invokes signing, submission or Keychain operations. Scratch output
and compiler caches are removed on exit.

The macOS CI job also runs the packaging unit suite with `TMPDIR=/tmp`, forcing
the symlinked temporary-directory case rather than relying on Linux-only paths.

Unit tests exercise release-tool command construction and failure paths through
fake command runners. These checks cannot establish a valid Developer ID
signature, approved entitlements, notarization or production-host functionality.
Those results must come from the later reviewed GUI release and integration run.
The real-host unsigned check establishes compilation, architecture and bundle
structure only; it does not establish live Keychain or consent behavior.

## Deployment boundary

This pipeline stages artifacts; it does not install them. The final native app
still needs the reviewed root-controlled, symlink-free installation hierarchy
under `/Library/Application Support/ZipViz/ZipVizSigner.app`, with every ancestor,
ACL and final bundle verified. The actual signed artifact pins must be reviewed
separately before enabling the Buzz signer catalog. Do not use unsigned fixture
hashes or placeholder production pins.

Apple references:
[distribution signing](https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac),
[Hardened Runtime](https://developer.apple.com/documentation/security/hardened-runtime),
[Keychains on macOS](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains),
[provisioning profiles](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles),
[notarization workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow).
