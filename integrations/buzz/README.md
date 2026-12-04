# ZipViz Verify for Buzz 1.0

A verify-only Buzz desktop app plugin. The installable files are `manifest.json`
and the self-contained `plugin.js`; no Node, MCP process or build step is needed
on the owner's machine. It adds these tools to every Buzz agent session:

| Tool | Purpose |
| --- | --- |
| `zipviz_lookup` | Read a public agent card; registrant prose is labelled untrusted. |
| `zipviz_verify` | Check an exact signed message and return a domain-bound verdict with its explanation. |
| `zipviz_explain_verification` | Compatibility notice only. Use `zipviz_verify` for an explanation. Caller-supplied verdicts are never explained. |
| `zipviz_status` | Read current behavioral standing, separately from message authenticity. Unavailable standing is `unknown`. |

The `verify-peer` standing instructions tell agents how to use these tools and
distinguish identity, behavioral standing, and permission. This plugin has no
keys, signing, sending, hooks, subprocesses, filesystem grants or collector.
Its only declared host grant is `https://api.zipviz.ai`. A verification call
sends the exact message, claimed domain, timestamp and signature to that API;
card and status calls send the requested public domain. Nothing is submitted
automatically when the plugin activates.

## Compatible Buzz builds

The manifest and tool APIs target released desktop Buzz
[v1.0.11](https://github.com/block/buzz-app/tree/v1.0.11) and
[v1.0.12-preview.4](https://github.com/block/buzz-app/tree/v1.0.12-preview.4).
Both provide the agent tools, standing instructions, and HTTPS host requests
used here.

The manifest deliberately omits `minBuzzVersion`: those releases reject unknown
manifest fields and do not recognize that newer field. A regression test checks
that every manifest key is accepted by v1.0.11. On an older build missing an
injected service, Buzz does not run `apply`; inspect `plugin_status` for the
missing service. Browser Buzz cannot load external plugins. The plugin API is a
preview and can change.

Verification here uses source inspection and a fake host. A real desktop smoke
test remains necessary on a supported machine; Buzz has not been installed or
run for this change. This folder is for Buzz 1.0; Buzz 0.X and buzz-dev harness
configuration are a separate integration.

## Install after review

Use a reviewed commit or tag. This PR is a draft and is not a published release.

1. Open **Settings → Plugins → Manage plugins → Add** in a compatible Buzz desktop.
2. Under **Add from Git**, enter repository `https://github.com/ZipViz/zipviz-mcp`.
3. Set **Branch or tag** to the reviewed ref and **Folder** to `integrations/buzz`,
   then choose **Find**. Use the repository root URL, rather than a GitHub `/tree/` URL.
4. Select **ZipViz Verify**, review its network-origin access, and confirm.
5. Ask an agent to use `zipviz_lookup` or `zipviz_status` for a known `.viz` domain.
   For message verification, provide the exact original message, timestamp and
   signature. An altered message must not verify; a network outage must remain
   unknown. Confirm the tools and instructions appear through `plugin_status`.

For a local-folder install, clone or download the reviewed revision and use
**Browse** under **Add from folder** to choose `integrations/buzz` itself.
Browse preserves the reload source; dragging the folder copies it instead.
Git updates are offered by Buzz; apply reviewed updates through Settings.
Disabling or removing the plugin removes its registered tools and instructions.

## Maintainer checks

From the repository root:

```sh
npm ci --ignore-scripts
npm run build:buzz
npm run check:buzz
npm run typecheck
npm run build
npm test
```

`integrations/buzz/plugin-source.ts` is the browser entry point. The bundle reuses the
repository's verification contract, identity binding, reputation projection and
explanation formatter. Commit `plugin.js` after rebuilding; CI checks it matches
the source. No runtime imports, assets or chunks are used. The npm package's
published-file list is unchanged.

`tests/buzz_plugin.test.ts` invokes the distributed module through the Buzz
`call(client, context, args)` ABI with a fake host. It exercises accepted and
adversarial producer shapes, the status/code matrix, untrusted registry prose,
fresh status readings, argument limits and transport failures. Native requests
have 10-second deadlines (2.5 seconds for optional standing); the native host
refuses redirects. The plugin accepts at most 256 KiB of UTF-8 response JSON.
The host buffers the response before the plugin can check this limit.
