# ZipViz for Buzz 1.0

A thin Buzz adapter for the shared ZipViz core. Install `manifest.json` and the
self-contained `plugin.js` once. Public verification needs neither Node nor a
separate MCP server. Signing also needs the reviewed native app, installed
explicitly by its owner.

| Tool | Purpose |
| --- | --- |
| `zipviz_lookup` | Read a public agent card; registrant prose is labelled untrusted. |
| `zipviz_verify` | Verify an exact message against the claimed identity. |
| `zipviz_explain_verification` | Compatibility notice; caller-provided verdicts are never explained. |
| `zipviz_status` | Read public standing, separately from message authenticity. |
| `zipviz_sign_message` | Request native owner-reviewed signing for the calling agent's protected link. |

**The production native artifact catalog is still empty.** This draft implements
setup and tests its ready paths with fixtures; it supplies no downloadable signer
release or usable production artifact pin. Signing and native management remain
unavailable until a signed matching release is reviewed. An unsigned smoke
artifact is never an installation candidate or a release pin.

Activation performs no probes, network calls, helper launches or key operations.
Lookup, verify, standing and the compatibility notice continue to work without a
signer. The plugin never downloads or installs executable code, uses file keys,
creates a platform agent, or picks a machine-wide identity.

## Compatible Buzz builds

The manifest targets released desktop Buzz
[v1.0.11](https://github.com/block/buzz-app/tree/v1.0.11) and
[v1.0.22](https://github.com/block/buzz-app/tree/v1.0.22). On 29/12/2026 every
host call and manifest rule the plugin relies on was compared with the source of
both, and of
[v1.0.23-preview.30](https://github.com/block/buzz-app/tree/v1.0.23-preview.30),
and nothing it uses had changed. That is a source check, not a run in the app.

The manifest omits `minBuzzVersion`: v1.0.22 accepts it, but v1.0.11 rejects
unknown manifest keys. Browser Buzz and Buzz 0.X cannot load this plugin. The API
is a preview, so check it again before relying on a newer build.

The plugin uses classic `ctx.react.createElement` and host React hooks, contributes
an existing-agent tab with `registerTab`, and owns work through `ctx.effect`.
The manifest declares only the fixed API origin, capped commands and any reviewed
artifact processes generated from the catalog. It requests no file, account,
agent-creation, hook or collector grants.

## Install a reviewed plugin revision

1. Disable `zipviz.verify` first if it is enabled. Both IDs use the same global
   tool names. Keep the old installation for rollback.
2. In Settings → Plugins → Manage plugins → Add → Add from Git, use
   `https://github.com/ZipViz/zipviz-mcp`.
3. Choose the reviewed branch/tag and folder `integrations/buzz`, then Find.
4. Review ZipViz's API origin and declared commands, then confirm. An update adding
   process grants needs explicit owner approval through Settings; reload cannot
   apply a changed host grant.
5. Verify the five tools with `plugin_status`. Try public lookup and exact-message
   verification, then open an existing local agent's **ZipViz** tab for setup.

For folder installation, use **Browse** under Add from folder and select
`integrations/buzz`. Dragging copies the folder instead of preserving its reload
source. To roll back, disable `zipviz` and re-enable `zipviz.verify`. Neither
installation infers links or changes agent keys or accounts.

## First run: check the native app

The existing agent's ZipViz tab offers an owner-initiated installation check.
Opening the tab or enabling the plugin does not authenticate or read a seed.

On macOS, installation diagnostics run the declared bare commands `test` and
`codesign`. Released Buzz requires bare program names and resolves them through
its command PATH, including user-writable directories ahead of system tools.
**These checks are advisory and can be spoofed.** The signature diagnostic asks
for Developer ID, `ai.zipviz.signer` and **Team `WGUXMG2GU6`**, but its output
cannot prove publisher trust, authorize signing, select an executable or prevent
a matching pinned app from starting. Missing/failed diagnostic results guide
installation or troubleshooting only.

Every actual helper launch—message signing, owner management and public native
status—uses a reviewed `host.processes` artifact with a literal path and
SHA-256. Buzz verifies those bytes before execution without a PATH search for the
helper. The app then validates its own signature, Hardened Runtime, exact
entitlements and protected installation through `MacRuntimeGuard` and
`MacInstallationVerifier` before touching Keychain. Native review and owner
authentication remain required for every signing or state mutation. Advisory
success is never a substitute for these checks; diagnostic failure does not gate
them.

The capped `uname -sm` command is also PATH-resolved. It supplies only a
compatibility hint for exact supported-target/catalog selection, never identity,
permission or signature authority. An unknown target or absent/ambiguous reviewed
pin gives no executable route; the plugin tries no arbitrary helper or fallback.

If installation is needed, the owner follows the
[official release page](https://github.com/ZipViz/zipviz-mcp/releases), selects a
reviewed signed/notarized release matching the plugin's artifact pin, and
explicitly installs it through the reviewed installer procedure. There is no
automatic download, permission repair, unsigned fallback, helper PATH search or app
replacement. If no matching release has been published, setup stays unavailable.

The protected canonical location is:

```text
/Library/Application Support/ZipViz/ZipVizSigner.app
```

Do not move it to a home directory or an admin-writable Applications directory.
The root-controlled installation, ancestor/ACL checks, pinned executable, signed
bundle and native runtime validation are complementary requirements. A signature
or a display cache alone does not establish all of them. See
[the native host](../../docs/native-signer-host.md) and
[packaging and owner-run release gates](../../docs/macos-packaging.md).

## Link or register for an existing agent

Setup always uses the selected existing agent's stable
`(platform, owner public reference, agent public reference)`. Display names,
harness changes and the selected community do not select a key. A link applies
across that agent's communities on this device. Hosted, elsewhere, deleting,
unfinished, remote-execution or unresolved agents are ineligible. Membership
resolution is rechecked across asynchronous setup waits.

- **Link an identity already held:** open native Link from the agent tab. The
  native manager shows and freezes that agent's public subject. Explicitly select
  a held credential, enter an identity such as `first.example.viz`, review the
  exact association, and authenticate. The existing native coordinator checks
  authoritative registry possession before committing the protected link.
- **Register for an agent without an identity:** open native Register for that
  same agent. Initialize the store or create an additional credential only as
  separate native owner actions when needed. Explicitly select a credential,
  review registration details and approve. The registry allocates the actual
  identity; a requested name is not a promise of an exact domain. Fresh native
  consent is required for the returned agent/identity/key association.
- **Choose between several:** use the native chooser to select a credential
  explicitly. There is no first-key default or inferred link from a single
  credential. A refresh preserves only the same still-present selection. Switching
  a linked identity requires native rebind review and advances its revision.

The plugin's action is a public routing hint, never consent. All mutations remain
inside the existing native owner manager and protected coordinator. Keys, opaque
credential references and registration/check proofs never return to Buzz.
Public status displays only this subject's linked identity, public key and
revision; it cannot authorize signing or overwrite protected state. Locked or
invalid state fails closed without silently creating a store.
A missing ledger alongside retained credentials needs recovery, not initialization
or reset. The native window preserves operation errors when refreshing its status.

Every message signature still requires native review/authentication and a fresh
authoritative registry match. An optional signing domain is an assertion against
the agent's existing link, not a key selector.

## Link proof for Buzz (switched off)

`zipviz_link_nostr` publishes or revokes the public proof that this
Buzz agent's key and its linked .viz name belong together. The agent signs its
own half with its own Buzz key; Buzz posts that half to the agent's community.
The owner reviews and approves the .viz half in ZipVizSigner with Touch ID. The
plugin passes only public data and gains no crypto or key code. The tool is not
registered unless a reviewed build sets `nostr-link.json` to `{"enabled": true}`;
it is `false`. See [the native host](../../docs/native-signer-host.md).

## Maintainer checks

```sh
npm ci --ignore-scripts
node scripts/generate-owner-setup-contracts.mjs --check
npm run build:buzz
npm run check:buzz
npm run typecheck
npm run build
npm test
```

`plugin-source.ts` imports only the shared core facade. The adapter supplies Buzz
registration, host calls, lifecycle, membership resolution and UI. The core owns
setup state, public contracts, parsing, advisory diagnostics, artifact routing, verification and signing
transport. A second thin adapter exercises the same setup core unchanged.

`contracts/owner-setup.json` generates shared TypeScript and Swift owner contract
metadata. Owner setup uses separate native launch/status arguments, never new
management operations on the message-only agent stdio channel.

`signer-artifacts.json` remains a reviewed build input, currently `[]`. Its
literal target/path/hash entries generate matching process grants and compile-time
selection. There are no runtime path/catalog overrides or placeholder pins.
Linux signing still requires its approved isolated broker/client/owner principals.

Commit generated `manifest.json`, `plugin.js` and contract outputs. The build
checks every esbuild input, including tree-shaken modules, against an explicit
allowlist and emits one import-free module. Tests use fake hosts and
`.example.viz` identities. Real app installation, Keychain, native consent,
notarization and custody validation remain owner-run release gates.
