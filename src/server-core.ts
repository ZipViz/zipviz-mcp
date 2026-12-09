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

/**
 * The client tool surface: lookup, status, send, verify, explain_verification,
 * sign_message and the join tools (join_start, join_status, join_cancel,
 * join_adopt). This package serves stdio only, which the join tools require.
 * `instrument` runs before any tool is registered.
 */
export function createClientServer(opts?: {
  instrument?: (server: McpServer) => void;
  /**
   * ELU-1248 sign-up and signing routes. Defaults read the environment; the
   * route is off unless ZIPVIZ_LOCAL_SIGNER_ROUTE=1. Tests pass fakes here.
   */
  signUp?: SignUpRouteOptions;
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

  return server;
}
