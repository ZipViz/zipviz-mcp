// ZipViz for LangChain JS: a thin adapter on the shared core (ELU-1255).
// It checks other agents, shows standing and asks the local ZipViz signer to
// sign. No sign-up logic, no key storage and no crypto of its own: lookup,
// verify, standing and signing all run in the portable core, unchanged.
import { createZipVizCore, ZIPVIZ_TOOLS, type AgentSubject, type CoreHostRequest, type CoreHostResponse, type SignerPort } from "../../src/core/index.js";
import { isSignerLabel, parseStartHint } from "../../src/core/one-sign-up.js";

/** The contract's platform id for LangChain (one sign-up contract, ELU-1244). */
export const LANGCHAIN_PLATFORM = "langchain";
/** LangChain gives an agent no owner reference; the signers use this fixed stand-in. */
export const LANGCHAIN_NO_OWNER_REF = "(none)";

/** The fields LangChain's `tool()` takes. `schema` is a plain JSON Schema object. */
export interface LangChainToolFields {
    name: string;
    description: string;
    schema: Record<string, unknown>;
}
/** `tool` from `langchain` (or `@langchain/core/tools`), passed in so this adapter has no dependency on it. */
export type LangChainToolFactory<T> = (
    func: (input: Record<string, unknown>, config?: { signal?: AbortSignal }) => Promise<string>,
    fields: LangChainToolFields,
) => T;

export interface ZipVizLangChainOptions<T> {
    tool: LangChainToolFactory<T>;
    /** HTTPS transport to the fixed registry origin, supplied by the host. */
    request: (request: CoreHostRequest) => Promise<CoreHostResponse>;
    /** The local ZipViz signer. Without it, and without `agentRef`, the tools are read-only. */
    signer?: SignerPort;
    /** This agent's public reference: its LangChain id, or the label its signer assigned. Unverified. */
    agentRef?: string;
    now?: () => Date;
}

/**
 * The routing subject for one LangChain agent. Accepts what the contract accepts:
 * a `platform-id` that is valid in a LangChain start hint, or a signer-assigned
 * `signer-label`. Throws on anything else, such as an email address or a path.
 */
export function langchainSubject(agentRef: string): AgentSubject {
    const hint = JSON.stringify({ v: 1, type: "zipviz.signup.hint", platform: LANGCHAIN_PLATFORM, action: "link",
        agent_ref: { kind: "platform-id", value: agentRef } });
    if (!isSignerLabel(agentRef) && !parseStartHint(hint).ok)
        throw new Error("Invalid LangChain agent reference.");
    return Object.freeze({ platformId: LANGCHAIN_PLATFORM, platformOwnerRef: LANGCHAIN_NO_OWNER_REF, platformAgentRef: agentRef });
}

/**
 * LangChain tools for ZipViz. Read-only by default: lookup, verify and standing.
 * `zipviz_sign_message` is added only when both a signer and this agent's
 * reference are given, and every signature comes from that signer.
 */
export function zipvizLangChainTools<T>(options: ZipVizLangChainOptions<T>): T[] {
    const signing = options.signer !== undefined && options.agentRef !== undefined;
    const subject = signing ? langchainSubject(options.agentRef!) : undefined;
    const core = createZipVizCore({ request: options.request, ...(signing ? { signer: options.signer } : {}), ...(options.now ? { now: options.now } : {}) });
    return ZIPVIZ_TOOLS
        .filter(t => t.name !== "zipviz_explain_verification" && (t.name !== "zipviz_sign_message" || signing))
        .map(t => options.tool(
            (input, config) => core.callTool(t.name, input, { ...(subject ? { subject } : {}), ...(config?.signal ? { signal: config.signal } : {}) }),
            { name: t.name, description: t.description, schema: t.inputSchema as unknown as Record<string, unknown> },
        ));
}
