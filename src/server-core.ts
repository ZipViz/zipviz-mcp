import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { registerLookup } from "./tools/lookup.js";
import { registerStatus } from "./tools/status.js";
import { registerSend } from "./tools/send.js";
import { registerVerify } from "./tools/verify.js";
import { registerExplainVerification } from "./tools/explain_verification.js";
import { registerSignMessage } from "./tools/sign_message.js";
import { registerJoinTools } from "./tools/join.js";
import { joinClientFor, type SignUpRouteOptions } from "./lib/signup-route.js";
import { signingRouteFor } from "./signer/local-signer.js";
import { registerSessionKeyTools } from "./tools/session_key.js";
import type { SessionKeyAgentOptions } from "./lib/session-key-agent.js";

/**
 * The client tool surface: lookup, status, send, verify, explain_verification,
 * sign_message and the join tools (join_start, join_status, join_cancel,
 * join_adopt). This package serves stdio only, which the join tools require.
 * `instrument` runs before any tool is registered.
 */
export function createClientServer(opts?: {
  instrument?: (server: McpServer) => void;
  /**
   * Sign-up and signing routes. Defaults read the environment; the
   * route is off unless ZIPVIZ_LOCAL_SIGNER_ROUTE=1. Tests pass fakes here.
   */
  signUp?: SignUpRouteOptions;
  /**
   * ELU-1258 short-lived key tools. Registered only when
   * ZIPVIZ_SESSION_KEYS=1; off, the tool list is unchanged. Tests pass fakes here.
   */
  sessionKeys?: SessionKeyAgentOptions;
}): McpServer {
  const server = new McpServer({
    name: "zipviz-mcp",
    version: "2.1.0",
  });

  opts?.instrument?.(server);

  registerLookup(server);
  registerStatus(server);
  const signUp = opts?.signUp ?? {};
  const signing = signingRouteFor({ env: signUp.env, signer: signUp.signer, store: signUp.store, platform: signUp.platform, names: signUp.names });

  registerSend(server, signing);
  registerVerify(server);
  registerExplainVerification(server);
  registerSignMessage(server, signing);
  registerJoinTools(server, joinClientFor(signUp));
  registerSessionKeyTools(server, opts?.sessionKeys);

  return server;
}
