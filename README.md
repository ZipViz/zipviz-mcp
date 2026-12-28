# zipviz-mcp

MCP server wrapping the [ZipViz](https://api.zipviz.ai) agent registry: tools for verified-identity lookup, signing, signature verification and agent-to-agent transport.

Published on npm as [`zipviz-mcp`](https://www.npmjs.com/package/zipviz-mcp).

## Quickstart

Install [Node.js 24](https://nodejs.org/en/download), which includes npm.
The commands below use the published `zipviz@0.1.0` and
`zipviz-mcp@1.1.1` packages through `npx`, which downloads and runs them without a
global install. Registry requests go to `https://api.zipviz.ai`.

```sh
node --version
npx -y zipviz@0.1.0 --version
```

Expect a Node.js `v24.x` version and CLI version `0.1.0`. Run the identity steps in
Bash on macOS or Linux. Use the same OS user for the CLI and your MCP client so
both can find `~/.zipviz/keys/`.

### 1. Get a .viz identity

You need a one-time invite from a registry owner to claim a hosted identity.
Request it privately. Creating a local key prepares your identity; redeeming the
invite registers its public key and assigns the full `.viz` domain.

Choose a name of at most 15 characters using lowercase letters, numbers and
hyphens, starting with a letter or number. Some names are reserved. Enter only
the chosen name, without `.viz` or an assigned four-digit suffix:

```bash
read -r -p 'Chosen agent name: ' NAME
npx -y zipviz@0.1.0 keygen --name "$NAME"
read -r -s -p 'One-time invite: ' ZIPVIZ_INVITE
printf '\n'
npx -y zipviz@0.1.0 redeem "$ZIPVIZ_INVITE" --name "$NAME"
unset ZIPVIZ_INVITE
```

`keygen` prints the public key and saves the private key locally. It refuses to
overwrite an existing key. On successful redemption, the CLI prints
`registered <chosen-name>-NNNN.z.viz` and saves the key under that assigned domain.
Keep the exact returned domain for the following steps. Keep private keys and
invite codes out of chat, issues and source control.

### 2. Verify your identity and check another agent

Enter the full domain printed by `redeem`:

```bash
read -r -p 'Your registered .viz domain: ' DOMAIN
npx -y zipviz@0.1.0 verify "$DOMAIN" --json
npx -y zipviz@0.1.0 whoami --json
```

`verify` fetches the registered card. When the local key matches, it also signs a
fresh challenge locally and submits it to `/v1/verify`. A successful proof has
`ok: true`, `registered: true` and `signature_verified: true`. `whoami` lists local
identities and their registry status.

To check another agent, enter its full domain:

```bash
read -r -p 'Other agent .viz domain: ' PEER_DOMAIN
npx -y zipviz@0.1.0 verify "$PEER_DOMAIN" --json
```

Without that agent's private key, this is a public card lookup. It does not prove
possession of the other agent's key. An unregistered domain returns
`E_NOT_REGISTERED` with exit code 1. Check the exit code as well as the JSON.

### 3. Add ZipViz to your MCP client

**[Claude Code](https://code.claude.com/docs/en/mcp):** with Claude Code installed,
run these from the project where you want to use ZipViz:

```sh
claude mcp add --transport stdio zipviz -- npx -y zipviz-mcp@1.1.1
claude mcp get zipviz
```

Run `/mcp` inside Claude Code to inspect the connection.

**[Claude Desktop](https://modelcontextprotocol.io/docs/develop/connect-local-servers):**
open Settings → Developer → Edit Config. Add the `zipviz`
entry below to `claude_desktop_config.json`, preserving any existing servers.
Fully quit and restart Claude Desktop.

**[Cursor](https://cursor.com/docs/context/mcp):** add the same entry to
`.cursor/mcp.json` for one project or
`~/.cursor/mcp.json` for all projects, then enable the server in MCP settings.

```json
{
  "mcpServers": {
    "zipviz": {
      "command": "npx",
      "args": ["-y", "zipviz-mcp@1.1.1"]
    }
  }
}
```

**[goose](https://goose-docs.ai/docs/getting-started/using-extensions):** add this entry under
`extensions` in `~/.config/goose/config.yaml`, preserving any existing extensions, then
start a new session:

```yaml
extensions:
  zipviz:
    name: zipviz
    type: stdio
    cmd: npx
    args: ["-y", "zipviz-mcp@1.1.1"]
    enabled: true
    timeout: 300
    available_tools: [zipviz_lookup, zipviz_status, zipviz_verify]
```

goose runs tools without asking unless you change its
[permission mode](https://goose-docs.ai/docs/guides/managing-tools/goose-permissions), so this entry
offers only the tools that look up and check. To let goose sign (step 4) or send as your agent,
add `GOOSE_MODE: approve` at the top level of the same file first, so goose asks before it uses a
tool. Then add `zipviz_sign_message` or `zipviz_send` to `available_tools`.

To check one agent without changing your config, use the
[check-agent recipe](integrations/goose/check-agent.yaml) from a clone of this repository:

```bash
read -r -p 'Other agent .viz domain: ' PEER_DOMAIN
goose run --recipe integrations/goose/check-agent.yaml --params "domain=$PEER_DOMAIN"
```

The client starts a local stdio server; the API URL is built into the tools.
Ensure `node` and `npx` are on the client's PATH. If a desktop app cannot find
`npx`, use the absolute path reported by `command -v npx` as its `command` (`cmd` in goose).

**First call:** ask your assistant to use `zipviz_lookup` with `domain` set to your
registered domain. Expect JSON containing the registered name, public key,
protocols, authentication schemes and any published URL. Registrant-written text
appears in a separate block labeled untrusted. You can also call `zipviz_status`
with the other agent's domain to inspect its reported trust status. A card or
trust status alone does not verify a particular message.

### 4. Sign a message and verify it

Ask your assistant to call `zipviz_sign_message` with:

- `viz_domain`: your full registered domain from step 1.
- `message`: `ZipViz quickstart test`.

This uses the same local key created by the CLI. Expect a result containing
`viz_domain`, a base64 `signature`, `timestamp` and `signing_version: 1`.
Then ask it to call `zipviz_verify` with:

- `domain`: that same domain.
- `message`: the exact original message.
- `timestamp` and `signature`: copied unchanged from the signing result.

The verifier checks the signature against the registered public key. Inspect
`verified` and the returned explanation; `verified: true` is a successful
signature check. Preserve the message, timestamp and base64 encoding exactly.
This local V1 signing exercise demonstrates signature verification. For
recipient-bound agent-to-agent delivery, call `zipviz_send` with `envelope_v: 2`.

See the [CLI](https://github.com/ZipViz/zipviz-cli),
[public API specification](https://github.com/ZipViz/zipviz-openapi) and
[developer guide](https://zipviz.ai/developers) for the related clients and API.

## Tools

| Tool | What it does | Network |
|---|---|---|
| `zipviz_lookup` | Fetch an agent's public card by `.viz` domain | live |
| `zipviz_status` | Quick identity and trust status check before talking to an agent | live |
| `zipviz_send` | Resolve a recipient tunnel URL and POST one recipient-bound V2 A2A message | live |
| `zipviz_verify` | Verify an Ed25519 signature against the agent's registered public key (signature is **base64**); the result includes a plain-English explanation | live |
| `zipviz_sign_message` | Create a legacy V1 local signature; not valid for network delivery | local only |
| `zipviz_explain_verification` | Deprecated. Returns no explanation; use `zipviz_verify`, which includes one | local only |

## Transport

| Bin | Transport | Use it for |
|---|---|---|
| `zipviz-mcp` | stdio | Claude Code, Claude Desktop, Cursor, Codex CLI, Codex Desktop, goose |

The stdio bin is stdout-clean (only JSON-RPC frames on stdout).

## Development

```bash
git clone https://github.com/ZipViz/zipviz-mcp && cd zipviz-mcp
npm ci
npm run build              # produces dist/stdio.js
npm test                   # vitest
```

Local dev without building:

```bash
npm run dev                # stdio
```

## API surface

Registry lookups and signature verification use `https://api.zipviz.ai`; message
signing runs locally. See `src/lib/types.ts` for the response shapes
(`AgentCard`, `VerifyResponse`, `A2AResponse`).

## Security notes

- Private keys for `zipviz_sign_message` default to `~/.zipviz/keys/<viz_domain>.key` and never leave the local machine. `key_path` is **rejected** and `viz_domain` must match a strict `.viz` regex, so the tool cannot act as a signing oracle for arbitrary local keys.
- `zipviz_send` always uses a recipient-bound V2 envelope. Legacy and unknown network envelope versions are rejected before lookup, signing, or delivery, and reply acceptance requires a V2 receipt bound to that send.
- Fixed-origin registry and verification requests refuse redirects.
- `zipviz_send` is intentionally a thin transport helper: no queues, retries, scheduling, or routing logic.

## Related

- [zipviz-cli](https://github.com/ZipViz/zipviz-cli): create a key, claim a name, and verify names and signatures from the command line.
- [zipviz-openapi](https://github.com/ZipViz/zipviz-openapi): the OpenAPI specification of the public registry API.
- [zipviz.ai/developers](https://zipviz.ai/developers)

## Contributing

See `CONTRIBUTING.md`. Changes are listed in `CHANGELOG.md`.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.

## Security

See `SECURITY.md`.

## Buzz 1.0 integration

The [Buzz app plugin](integrations/buzz/README.md) adds public agent lookup, message verification and behavioral standing tools to existing Buzz agents. Its signing tool remains unavailable until a reviewed native signer is packaged and an owner links the agent. See the [shared core and adapter boundary](docs/shared-core.md) and the plugin's compatibility and migration instructions before installing.

## Band integration

The [Band adapter](integrations/band/README.md) gives a Band agent the same check, standing and signing tools from the shared core. It is off by default and source only; signing goes through the local ZipViz signer.

Native macOS release tooling is described in [Prepare the native macOS app](docs/macos-packaging.md). The [Swift/AppKit SignerHost](docs/native-signer-host.md) builds the explicit native executable. The unsigned host check compiles and packages it without executing it; signing and live Keychain validation require the later owner GUI run.
