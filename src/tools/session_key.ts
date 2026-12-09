// ELU-1258: tools for an agent's short-lived key (custody label "session").
// Registered only when ZIPVIZ_SESSION_KEYS=1, so the default tool list is
// unchanged. The key is made on this machine and never leaves it: requests
// carry only the public half, and no tool returns or takes a private key.
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { MAX_DOMAIN_CHARS, MAX_TIMESTAMP_CHARS } from "../lib/input-limits.js";
import { SESSION_KEY_PURPOSES } from "../lib/key-custody.js";
import { SessionKeyAgent, SessionKeyError, sessionKeysEnabled, type SessionKeyAgentOptions } from "../lib/session-key-agent.js";

const text = (value: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] });
const refusal = (error: unknown) => ({
  content: [{ type: "text" as const, text: error instanceof SessionKeyError
    ? JSON.stringify({ code: error.code, message: error.message })
    : JSON.stringify({ code: "E_SESSION_KEY_UNVERIFIED", message: "The short-lived key step failed. Nothing was signed." }) }],
  isError: true,
});

/** Registers the three tools when the route is on. Returns whether it did. */
export function registerSessionKeyTools(server: McpServer, opts: SessionKeyAgentOptions = {}): boolean {
  if (!sessionKeysEnabled(opts.env ?? process.env)) return false;
  const agent = new SessionKeyAgent(opts);
  const domain = z.string().max(MAX_DOMAIN_CHARS).describe("The agent's .viz name, e.g. helper.acme.viz");

  server.registerTool("zipviz_session_key_request", {
    description:
      "Ask for a short-lived key for an unattended or hosted agent. The key is made on this machine and stays here; " +
      "this returns only the public request, for the owner to approve with their ZipViz signer (Mac app, server signer, " +
      "or the command line with the OS password store). The weaker route: this agent can read the key. 30 days at most, " +
      "listed uses only, no renewal.",
    inputSchema: {
      viz_domain: domain,
      uses: z.array(z.enum(SESSION_KEY_PURPOSES as [string, ...string[]])).min(1).max(SESSION_KEY_PURPOSES.length)
        .describe("What the key may sign. Payments, key changes and new grants are never allowed."),
      days: z.number().int().min(1).max(30).describe("How long the key lasts, 1 to 30 days."),
    },
  }, async ({ viz_domain, uses, days }) => {
    try { return text(await agent.request({ domain: viz_domain, uses, days })); } catch (error) { return refusal(error); }
  });

  server.registerTool("zipviz_session_key_status", {
    description:
      "Show this agent's short-lived key: pending, active (with the time left), or ended (expired, revoked, or the owner " +
      "key changed). Checked against the registry card.",
    inputSchema: { viz_domain: domain },
  }, async ({ viz_domain }) => {
    try { return text(await agent.status(viz_domain)); } catch (error) { return refusal(error); }
  });

  server.registerTool("zipviz_session_key_sign", {
    description:
      "Sign a message (v=1 canonical JSON, as zipviz_sign_message) with this agent's short-lived key, after checking " +
      "the owner's grant on the registry card. Refuses any use the key was not granted. Never falls back to another key.",
    inputSchema: {
      viz_domain: domain,
      message: z.string().describe("The message content to sign (UTF-8)"),
      timestamp: z.string().max(MAX_TIMESTAMP_CHARS).optional().describe("Optional ISO 8601 timestamp to sign."),
    },
  }, async ({ viz_domain, message, timestamp }) => {
    try { return text(await agent.signMessage({ domain: viz_domain, message, timestamp })); } catch (error) { return refusal(error); }
  });
  return true;
}
