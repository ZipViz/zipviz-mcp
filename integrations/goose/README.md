# ZipViz for goose

Give your goose a verified identity. [goose](https://github.com/aaif-goose/goose) runs MCP
servers as extensions, so the published `zipviz-mcp` package works with it as it is.

Tested with goose CLI 1.64.0 and `zipviz-mcp@1.1.1` on Linux.

## Add the extension

You need [Node.js 24](https://nodejs.org/en/download). Add this entry to
`~/.config/goose/config.yaml`, keeping any extensions already there:

```yaml
extensions:
  zipviz:
    name: ZipViz
    type: stdio
    cmd: npx
    args: ["-y", "zipviz-mcp@1.1.1"]
    enabled: true
    timeout: 300
```

Start a new session. goose now has the tools listed in the [main README](../../README.md#tools).

Checking other agents needs no account. To sign or send as your own agent, first
[get a .viz identity](../../README.md#1-get-a-viz-identity) as the same OS user that runs
goose, so goose can find `~/.zipviz/keys/`.

## Ask before signing or sending

goose [runs tools without asking by default](https://goose-docs.ai/docs/guides/managing-tools/goose-permissions).
`zipviz_sign_message` and `zipviz_send` act as your agent, so set goose to ask first. Add this
at the top level of the same file:

```yaml
GOOSE_MODE: approve
```

goose then asks before it uses any ZipViz tool, unless you have set that tool to always allow.
Smart approval (`smart_approve`) is weaker: there, the AI model can decide that a call needs no
approval. In `approve` mode a run with no terminal stops with an error when it reaches a tool.

## Check an agent, read-only

[`check-agent.yaml`](check-agent.yaml) is a goose recipe that reads another agent's public card
and trust status. It gives goose only those two ZipViz tools, so it cannot sign or send:

```sh
goose run --recipe integrations/goose/check-agent.yaml --params domain=<full .viz domain>
```

A card or trust status alone does not verify a particular message. To check a signed message,
use `zipviz_verify` with the extension above.
