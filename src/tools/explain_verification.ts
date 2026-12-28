import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export { explainVerification } from "../core/verification.js";

// ============================================================================
// Plain-English explanation of a verification
// ============================================================================
// This is a PURE FORMATTER over a verdict THIS PROCESS produced, and that is
// the whole security property. It is not exposed as a tool that accepts a
// verdict from a caller, because there is no way for such a tool to know
// whether the verdict is real.
//
// What it used to be, and why binding alone was not enough. The tool took a
// `result` object and explained it. Nothing tied that object to a verification
// anyone had performed, and over a relay the caller is remote — so
// the caller wrote the verdict it was then told the meaning of:
//
//   {verified:true, blue_tick_status:"verified", signer:"attacker.viz"}
//     => "The cryptographic signature is valid. The signer is attacker.viz.
//         Trust status: verified."
//
// The first fix required the caller to name a `domain` and bound the verdict's
// echoed `identity` to it. That is necessary and it is not provenance: a caller
// can fabricate a matching pair — `domain` and `identity` are both fields it
// writes. A symbol-keyed proof cannot close the
// gap either, because `zipviz_verify` and this call are separate MCP calls: the
// verdict is serialised to text for the model and arrives back as re-parsed
// JSON, and symbols do not survive JSON.
//
// So verification and explanation are fused. `zipviz_verify` fetches,
// validates, binds, and returns the explanation alongside its verdict, derived
// from the same validated object. There is nothing left for a caller to hand
// in, and therefore nothing to forge. The standalone tool remains registered
// only as a deprecation notice that mints no claim of any kind.
//
// The second live defect this file had is gone with the input: it read
// `signer ?? domain`, and `/v1/verify` emits `identity`, so every real
// verification rendered "The signer could not be identified" and "The .viz
// domain was not found in the registry" — impossible, since the endpoint looks
// the key up BY domain and 404s when there is no row.
// ============================================================================

/**
 * Turn a verdict this process produced into a sentence a person can read.
 *
 * Takes `VerifyToolResult` — the projected, contract-validated, identity-bound
 * verdict built by `verifyMessage` — and nothing else. It cannot be handed a
 * body off the network or out of a model's context.
 */
/**
 * The standalone tool is a DEPRECATION NOTICE, not an explainer.
 *
 * It is kept registered rather than deleted so an existing configuration gets a
 * sentence telling it where the explanation went, instead of "unknown tool" —
 * and because a tool that mints nothing is safe to leave in the surface. It
 * accepts and ignores whatever it is given; it never reads the input, so there
 * is nothing to fabricate.
 */
export function registerExplainVerification(server: McpServer) {
  server.registerTool(
    "zipviz_explain_verification",
    {
      description:
        "DEPRECATED and non-functional. zipviz_verify now returns the " +
        "plain-English explanation alongside its verdict, derived from the " +
        "verification it performed. This tool explains nothing: a verification " +
        "result supplied by a caller cannot be told apart from one a caller " +
        "invented, so explaining it would mint a trust claim with nothing " +
        "behind it.",
      inputSchema: {
        result: z
          .unknown()
          .optional()
          .describe("Ignored. Call zipviz_verify instead."),
      },
    },
    async () => ({
      content: [
        {
          type: "text" as const,
          text:
            "zipviz_explain_verification is deprecated and explains nothing. " +
            "Call zipviz_verify with the domain, message, timestamp and " +
            "signature: it returns the verdict and its plain-English " +
            "explanation together, built from the verification it performed. " +
            "An explanation of a result supplied by the caller would be a " +
            "trust claim with nothing behind it.",
        },
      ],
    })
  );
}
