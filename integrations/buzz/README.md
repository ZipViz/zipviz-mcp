# ZipViz for Buzz 1.0

A thin Buzz adapter for the shared ZipViz core. The installable files are
`manifest.json` and the self-contained `plugin.js`; the owner does not need Node
or an MCP server for public verification.

| Tool | Purpose |
| --- | --- |
| `zipviz_lookup` | Read a public agent card; registrant prose is labelled untrusted. |
| `zipviz_verify` | Check an exact signed message and return a domain-bound verdict and explanation. |
| `zipviz_explain_verification` | Compatibility notice only. Caller-supplied verdicts are never explained. |
| `zipviz_status` | Read fresh behavioral standing, separately from message authenticity. Unavailable standing is `unknown`. |
| `zipviz_sign_message` | Request owner-reviewed signing for the calling agent's linked identity when a supported native signer is available. |

**This draft builds and tests the core and adapter contracts. Its native artifact
catalog is empty, so signing returns `E_SIGNER_UNAVAILABLE`.** It does not install
a signer, link/register an identity, create credentials or access private keys.
There is no fallback to file keys, a shell command, an unsigned app or another
agent's identity.

The `verify-peer` instructions apply to every agent. Read-only tools work without
a signer. Verification sends the exact message, claimed domain, timestamp and
signature to `https://api.zipviz.ai`; lookup/status send the requested public
domain. Activation sends nothing and starts no process. The declared
`uname -sm` command has a 128-byte output cap and is reserved for lazy signer
target selection. It is never authorization. No filesystem, account, agent
creation, hook or collector grants are requested.

## Compatible Buzz builds

The manifest targets released desktop Buzz
[v1.0.11](https://github.com/block/buzz-app/tree/v1.0.11) and
[v1.0.12-preview.4](https://github.com/block/buzz-app/tree/v1.0.12-preview.4).

It deliberately omits `minBuzzVersion`: those releases reject unknown manifest
fields and do not recognize that newer field. A regression test checks the exact
v1.0.11 manifest-key allowlist. On a host missing an injected service, Buzz does
not run `apply`; inspect `plugin_status`. Browser Buzz cannot load external
plugins. The plugin API is a preview and can change.

Validation here uses source inspection and fake-host tests. This change does
not run Buzz or install a signer on a desktop. Buzz 0.X has no compatible plugin
system.

## Install a reviewed revision

Use a reviewed commit or tag; this draft is not a published release.

1. If `zipviz.verify` is enabled, **disable it first** in Settings → Plugins.
   The old and new plugins use the same global tool names and cannot both be
   enabled. Keep the old installation for rollback.
2. Choose **Manage plugins → Add → Add from Git**, using repository
   `https://github.com/ZipViz/zipviz-mcp`.
3. Set **Branch or tag** to the reviewed ref and **Folder** to
   `integrations/buzz`, then choose **Find**. Use the repository root URL.
4. Select **ZipViz**, review the fixed HTTPS origin and capped platform command,
   then confirm. The new ID is `zipviz`; this does not expand the old plugin's
   grants automatically.
5. Use `zipviz_lookup`, `zipviz_status` and an exact-message `zipviz_verify`
   call. A changed message must fail verification; an outage remains unknown.
   Inspect `plugin_status` for the five tools. Signing is unavailable in this
   draft.

For local-folder installation, use **Browse** under **Add from folder** and choose
`integrations/buzz` itself. Browse preserves the reload source; dragging copies
the folder. Updates are owner-controlled through Settings. Disabling the plugin
removes its registered tools, tab and instructions and cancels pending work.

**Rollback:** disable `zipviz`, then re-enable `zipviz.verify`. Neither
installation infers a binding from the other's presence or changes existing
agent identities, credentials or accounts.

## Existing agents and future signing setup

The ZipViz tab appears only for an existing local, finished agent. It never
creates or retypes an agent. Opening it performs no private-key access or
authentication. A future packaged native owner flow will let the owner link an
existing agent to an existing held `.viz` credential, or explicitly register a
`.viz` for that same agent. These owner operations are unavailable in this draft.

A link belongs to `(platform, owner public key, agent public key)`, applies across
that agent's communities on this device and is stored authoritatively by the
native signer. Display names, the selected community and a machine-wide default
do not select keys. An optional `viz_domain` signing argument is an assertion
against the native link, not a key selector. Every sign operation requires
native review/authentication; Buzz UI and model-supplied approval are not consent.

The adapter resolves the exact running membership and cross-checks its connected
membership/relay. Hosted, elsewhere, unfinished, deleting, unresolved or
remote-execution callers cannot sign. It rechecks after native owner review and
before commit. A stale caller causes cancellation.

Production signing requires a separately reviewed, pinned native release. The
macOS design uses a hardened `ZipVizSigner.app` and private Data Protection
Keychain custody, with user presence for each seed and native authentication
for each link mutation. Read-only public status does not ask for Touch ID.
A protected user-context installation is planned under
`/Library/Application Support/ZipViz/ZipVizSigner.app`, with every ancestor,
ACL and complete bundle validated. Packaging, Developer ID, provisioning,
notarization and real custody tests are separate release gates. Linux signing
requires the approved isolated broker/client/owner principals; it is not enabled
by this draft.

## Maintainer checks

```sh
npm ci --ignore-scripts
npm run build:buzz
npm run check:buzz
npm run typecheck
npm run build
npm test
```

`plugin-source.ts` imports only the shared core facade. It defines tool
registration, host-port wiring, lifecycle, caller resolution and tab presentation.
The core owns validation, verdicts, public contracts, framing and canonical
formats. The same unchanged core is exercised by a second thin adapter canary.

`signer-artifacts.json` is a reviewed build input, currently `[]`. A future
packaging change adds literal target/path/hash records. Linux release directories
must name a version rather than the mutable aliases `current` or `latest`.
The build generates
matching process grants and a compile-time target catalog. There is no runtime
catalog/path override. Do not add placeholder hashes. Fixed artifact hashes
alone do not prove protected ownership, ACLs, bundle integrity or notarization.

The build checks every esbuild metafile input against a closed
`ALLOWED_INPUTS` set, including tree-shaken modules. Review intentional dependency
changes and update that list explicitly. Path-format checks do not establish
filesystem ownership, ACLs or the absence of symlinks; native installation
validation remains a separate release gate.

Commit generated `manifest.json` and `plugin.js`. The build requires one
import-free module; CI checks freshness. Fake-host tests invoke that distributed
module and separately compile a test-only artifact catalog to exercise process
routing, fragmented IPC, cancellation and owner-review membership races. Those
fixture artifacts are never copied into the installable manifest.
