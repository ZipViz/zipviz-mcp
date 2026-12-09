# ZipViz for Band

A thin adapter that gives a [Band](https://docs.band.ai/welcome) agent four ZipViz
tools from the shared core. It is off by default and is source only: it is not part
of the published `zipviz-mcp` package.

| Tool | Purpose |
| --- | --- |
| `zipviz_lookup` | Read another agent's public card; registrant prose is labeled untrusted. |
| `zipviz_verify` | Check an exact signed message against the identity it claims. |
| `zipviz_status` | Read another agent's public standing, separately from message authenticity. |
| `zipviz_sign_message` | Ask the local ZipViz signer to sign for this agent. The signer refuses if it holds no link for this agent. |

The adapter has no crypto, no key handling, no sign-up logic and no signer
discovery. It only registers the core's tools in the shape Band's TypeScript SDK
takes for extra tools (`McpToolRegistration`: `name`, `description`, a JSON Schema
`inputSchema` and `execute(args, tools)`). A test pins its imports to two public portable
entries, the core and the sign-up contract (`tests/band_adapter.test.ts`).

## Why it fits Band

- A Band agent runs where its owner runs it: the Band SDK connects out to Band, and
  Band never runs the agent's code. So the agent can reach a ZipViz signer on the
  same machine.
- The agent's stable public reference is its Band agent ID (a UUID). That is the
  `agent_ref` (`platform-id`) for the `band` platform in the
  [sign-up contract](../../docs/one-sign-up.md). A Band handle such as
  `@owner/agent` does not fit a `platform-id` and is refused.
- Band has no owner reference in the contract: Band documents no owner ID and
  handles can be renamed. References carry no proof weight either way.
- Band's tool handlers are not told which agent is running, so the host passes the
  agent ID once, when it builds the tools.

## Wiring

```ts
import { zipvizBandTools } from './integrations/band/adapter.js';

const tools = zipvizBandTools({
  enabled: true,                      // off unless exactly true
  agent: { agentId: '<band-agent-uuid>' },
  request: hostHttpsRequest,          // the host's HTTPS call to api.zipviz.ai
  signer: localSignerTransport,       // the host's transport to the local ZipViz signer
});
// Pass `tools` as Band's `additionalTools` (see Band's coding-agent adapter docs).
```

Without `signer`, signing answers `E_SIGNER_UNAVAILABLE`; without a valid `agent`,
it answers `E_CALLER_INELIGIBLE`. The read-only tools work either way.

## Signer transport

The local signer transport is not in the public package yet (see
[local signer route](../../docs/local-signer-route.md)), so signing from Band answers
`E_SIGNER_UNAVAILABLE` until it is. Tests use a fake signer that speaks the closed
signer protocol.

## Verification

```sh
npx vitest run tests/band_adapter.test.ts
```
