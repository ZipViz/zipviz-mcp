# ZipViz for LangChain

A thin LangChain adapter on the shared ZipViz core. A LangChain agent can
check another agent, show its standing and ask the local ZipViz signer to sign. The
adapter has no sign-up logic, no key storage and no crypto of its own. It is the same
shape as the second-adapter canary in `tests/fixtures/second-adapter.ts`.

**Not released.** This is source in this repository, not part of the npm package, and
nothing is live. Signing needs a ZipViz signer transport, which the public package does
not ship yet (`docs/local-signer-route.md`), so today only the read-only tools can be
used.

| Tool | Purpose |
| --- | --- |
| `zipviz_lookup` | Read a public agent card. Registrant prose is labeled untrusted. |
| `zipviz_verify` | Verify an exact message against the claimed identity. |
| `zipviz_status` | Read public standing, separately from message authenticity. |
| `zipviz_sign_message` | Ask the local signer to sign for this agent. Only offered when you pass a signer and the agent's reference. |

## Two ways in

| You use | Route | What you get |
| --- | --- | --- |
| LangChain JS or LangGraph JS | this adapter | lookup, verify, standing; signing as platform `langchain` once a signer transport ships |
| LangChain Python, LangGraph Python or CrewAI | the existing `zipviz-mcp` server, unchanged, through their MCP adapters | the `zipviz-mcp` tools, as platform `mcp` |

This adapter is TypeScript, so Python agents can't import it. They load `zipviz-mcp` as a
stdio MCP server instead: LangChain's `MCPAdapter` (Python `langchain[mcp]`, JS
`@langchain/mcp-adapters`) and CrewAI's `MCPServerStdio` both start a stdio server as
a child process. Those agents sign up as platform `mcp`, with a signer-assigned label.

## Use it (LangChain JS)

```ts
import { tool, createAgent } from "langchain";
import { zipvizLangChainTools } from "./integrations/langchain/adapter.js";

const tools = zipvizLangChainTools({
  tool,
  // Your HTTPS transport to https://api.zipviz.ai. No redirects.
  request: async ({ url, method, headers, body, timeoutMs }) => {
    const res = await fetch(url, { method, headers, body, redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
    return { status: res.status, headers: {}, body: await res.text() };
  },
});
const agent = createAgent({ model, tools });
```

`tool()` takes the core's plain JSON Schemas as they are (`@langchain/core` 1.5.3,
`dist/tools/index.d.ts` line 220), so the adapter adds no LangChain or zod dependency.

To offer signing, also pass `signer` (the local signer client) and `agentRef`, this
agent's public reference. With neither, the tools are read-only. That is the default.

## The agent's reference

LangChain gives an agent no identity of its own, and no owner reference. The contract
(`docs/one-sign-up.md`, platform `langchain`) allows:

- **No reference** (the usual case): the signer assigns a `signer-label` at sign-up. Pass
  that label as `agentRef`.
- **A `platform-id`**: on LangSmith Agent Server, the assistant's id or graph id. The
  docs do not say whether these survive a redeploy, so treat them as hints only.

The signer is asked for `{ platformId: "langchain", platformOwnerRef: "(none)",
platformAgentRef: agentRef }`, the same stand-in the Mac signer uses for a platform with
no owner reference. Every reference is unverified and carries no proof weight. An email
address or a file path is refused.

## Where the agent runs

- **On the owner's own machine** (the agent is a library in their process): the local
  signer can run beside it. This is the case this adapter covers.
- **Hosted** (LangSmith Cloud): the owner can't install a signer there. Such an agent can
  only sign with a short-lived key its owner's signer grants (`docs/session-keys.md`). Not covered here.

## Tests

`tests/langchain_adapter.test.ts`, fixtures only: an import allowlist proves the adapter
bundles only the portable core, signing is refused when the signer has no link for the
agent, a tampered message fails verify, and the shared sign-up vectors pass.
