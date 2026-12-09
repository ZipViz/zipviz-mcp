// Band adapter. Thin by design: it registers the shared core's check, standing and
// sign tools in the shape Band's TypeScript SDK takes for extra agent tools
// (`McpToolRegistration`: name, description, JSON Schema `inputSchema`,
// `execute(args, tools)`). Lookup, verification, standing and the signer protocol
// all live in the core. This file has no crypto, no key handling, no sign-up logic
// and no signer discovery: the host passes in the transport to its local signer.
import {
  createZipVizCore, createSignerClient, ZIPVIZ_TOOLS,
  type AgentSubject, type CoreHostRequest, type CoreHostResponse, type SignerTransport,
} from '../../src/core/index.js';
// The public sign-up contract entry (`zipviz-mcp/one-sign-up`): reference checks only.
import { parseStartHint } from '../../src/core/one-sign-up.js';

/** The tools a Band agent gets: check another agent, show standing, ask the signer to sign. */
export const BAND_TOOL_NAMES = ['zipviz_lookup', 'zipviz_verify', 'zipviz_status', 'zipviz_sign_message'] as const;
export type BandToolName = (typeof BAND_TOOL_NAMES)[number];

/** Band's public references for the running agent: its agent ID and its owner's id. Public, unverified hints. */
export type BandAgent = Readonly<{ agentId: string; ownerRef: string }>;

export type BandToolResult = { content: [{ type: 'text'; text: string }] };
/** Matches Band's `McpToolRegistration`. The second `execute` argument (room tools) is not used. */
export type BandToolRegistration = Readonly<{
  name: BandToolName;
  description: string;
  inputSchema: Readonly<Record<string, unknown>>;
  execute(args: Record<string, unknown>, tools?: unknown): Promise<BandToolResult>;
}>;

export type BandAdapterOptions = {
  /** Off by default. Only `true` registers any tool. */
  enabled?: boolean;
  /** The Band agent this process runs as. Without it, signing is refused. */
  agent?: BandAgent;
  /** The host's HTTPS port to the registry (read-only calls). */
  request: (input: CoreHostRequest) => Promise<CoreHostResponse>;
  /** The host's transport to the local ZipViz signer. Without it, signing is unavailable. */
  signer?: SignerTransport;
};

/**
 * True when both references fit the sign-up contract's `band` platform rule
 * (`platform-id`: ASCII letters, digits and `. _ : -`, at most 128). A Band handle
 * such as `@owner/agent` does not fit; the agent ID does.
 */
export function isBandAgent(agent: unknown): agent is BandAgent {
  if (!agent || typeof agent !== 'object' || Array.isArray(agent)) return false;
  const a = agent as Record<string, unknown>;
  if (Object.keys(a).length !== 2 || typeof a.agentId !== 'string' || typeof a.ownerRef !== 'string') return false;
  return parseStartHint(JSON.stringify({ v: 1, type: 'zipviz.signup.hint', platform: 'band', action: 'link',
    agent_ref: { kind: 'platform-id', value: a.agentId }, owner_ref: { kind: 'platform-id', value: a.ownerRef } })).ok;
}

export function zipvizBandTools(options: BandAdapterOptions): BandToolRegistration[] {
  if (options.enabled !== true) return [];
  const subject: AgentSubject | undefined = isBandAgent(options.agent)
    ? Object.freeze({ platformId: 'band', platformOwnerRef: options.agent.ownerRef, platformAgentRef: options.agent.agentId })
    : undefined;
  const core = createZipVizCore({
    request: input => options.request(input),
    ...(options.signer ? { signer: createSignerClient(options.signer) } : {}),
  });
  return ZIPVIZ_TOOLS.filter(tool => (BAND_TOOL_NAMES as readonly string[]).includes(tool.name)).map(tool => Object.freeze({
    name: tool.name as BandToolName,
    description: tool.description,
    inputSchema: tool.inputSchema,
    async execute(args: Record<string, unknown>): Promise<BandToolResult> {
      const text = await core.callTool(tool.name, args, tool.name === 'zipviz_sign_message' ? { subject } : {});
      return { content: [{ type: 'text', text }] };
    },
  }));
}
