import { isValidVizDomain, sameVizIdentity } from "../lib/viz-domain.js";
import { projectProducerReputation, tickMatchesReputation } from "../lib/producer-reputation.js";
import { cardFreeText, cardName, cardTokens, wrapCardFreeText } from "../lib/registry-card.js";
import type { AgentCard } from "../lib/types.js";
import { boundModelText } from "../lib/model-text.js";
import { isCanonicalEd25519Signature } from "../lib/ed25519-signature.js";
import { isCanonicalIsoTimestamp } from "../lib/iso-timestamp.js";
import { explainVerification, projectVerification, type VerifyToolResult } from "./verification.js";
import { DEPRECATED_EXPLANATION } from "./tools.js";
import { isAgentSubject, type CoreCallContext, type CoreHostRequest, type CoreHostResponse, type SignerPort } from "./ports.js";
import { SignerError, isSignerErrorCode } from "./signer-client.js";
type Args = Record<string, unknown>;
const json = (value: unknown) => JSON.stringify(value, null, 2);
const encoder = new TextEncoder();
const ok = (res: CoreHostResponse) => Number.isInteger(res.status) && res.status >= 200 && res.status < 300;
const invalid = () => new Error("Invalid tool arguments. Use the declared schema and a lowercase .viz domain.");
export function parseCoreResponse(res: CoreHostResponse): unknown {
    if (typeof res.body !== "string" || res.body.length > 256 * 1024 || encoder.encode(res.body).byteLength > 256 * 1024)
        throw new Error("Invalid or oversized ZipViz response.");
    return JSON.parse(res.body);
}
export function createZipVizCore(ports: {
    request: (request: CoreHostRequest) => Promise<CoreHostResponse>;
    signer?: SignerPort;
    uuid?: () => string;
    now?: () => Date;
}) {
    const request = (path: string, body?: string, timeoutMs = 10000) => ports.request({ url: "https://api.zipviz.ai" + path, method: body === undefined ? "GET" : "POST", headers: { "Content-Type": "application/json" }, ...(body === undefined ? {} : { body }), timeoutMs });
    function validate(args: Args, keys: string[], optional: string[] = []) {
        if (!args || typeof args !== "object" || Array.isArray(args) || Object.keys(args).some(k => !keys.includes(k) && !optional.includes(k)) || keys.some(k => typeof args[k] !== "string") || optional.some(k => args[k] !== undefined && typeof args[k] !== "string"))
            throw invalid();
        if (args.domain !== undefined && !isValidVizDomain(args.domain) || args.viz_domain !== undefined && !isValidVizDomain(args.viz_domain))
            throw invalid();
        if (typeof args.timestamp === "string" && args.timestamp.length > 64 || typeof args.signature === "string" && args.signature.length > 128 || typeof args.message === "string" && encoder.encode(JSON.stringify(args)).byteLength > 1024 * 1024)
            throw invalid();
    }
    async function card(domain: string): Promise<AgentCard> {
        let res: CoreHostResponse;
        try {
            res = await request(`/v1/agent/${encodeURIComponent(domain)}/card`);
        }
        catch {
            throw new Error("ZipViz registry could not be reached.");
        }
        if (!ok(res))
            throw new Error(`ZipViz API error: ${Number.isInteger(res.status) ? res.status : "unknown"}`);
        let value: unknown;
        try {
            value = parseCoreResponse(res);
        }
        catch {
            throw new Error("Invalid ZipViz registry response.");
        }
        if (!value || typeof value !== "object" || Array.isArray(value))
            throw new Error("Invalid ZipViz registry response.");
        return value as AgentCard;
    }
    async function callTool(name: string, args: Args, context: CoreCallContext = {}): Promise<string> {
        if (name === "zipviz_explain_verification")
            return DEPRECATED_EXPLANATION;
        if (name === "zipviz_sign_message") {
            validate(args, ["message"], ["timestamp", "viz_domain"]);
            if (args.timestamp !== undefined && !isCanonicalIsoTimestamp(args.timestamp))
                throw invalid();
            const error = (code: string) => json({ error: code, message: "Signing did not complete. Review the existing agent's link and signer availability in the owner interface." });
            if (!isAgentSubject(context.subject) || context.signal?.aborted)
                return error(context.signal?.aborted ? "E_CANCELLED" : "E_CALLER_INELIGIBLE");
            const subject = Object.freeze({ ...context.subject });
            const timestamp = (args.timestamp as string | undefined) ?? (ports.now?.() ?? new Date()).toISOString();
            const input = Object.freeze({ subject, message: args.message as string, timestamp, ...(args.viz_domain === undefined ? {} : { expectedDomain: args.viz_domain as string }) });
            if (!ports.signer)
                return error("E_SIGNER_UNAVAILABLE");
            try {
                if (context.revalidate && !(await context.revalidate()))
                    return error("E_CALLER_INELIGIBLE");
                const receipt = await ports.signer.signMessage(input, { signal: context.signal, revalidate: context.revalidate });
                if (context.signal?.aborted)
                    return error("E_CANCELLED");
                if (context.revalidate && !(await context.revalidate()))
                    return error("E_CALLER_INELIGIBLE");
                if (!receipt || Object.keys(receipt).length !== 4 || Object.keys(receipt).some(k => !["viz_domain", "signature", "timestamp", "signing_version"].includes(k)) || !isValidVizDomain(receipt.viz_domain) || !isCanonicalEd25519Signature(receipt.signature) || receipt.timestamp !== timestamp || receipt.signing_version !== 1 || input.expectedDomain !== undefined && !sameVizIdentity(input.expectedDomain, receipt.viz_domain))
                    return error("E_PROTOCOL");
                return json({ viz_domain: receipt.viz_domain, signature: receipt.signature, timestamp: receipt.timestamp, signing_version: 1 });
            }
            catch (cause) {
                return error(cause instanceof SignerError && isSignerErrorCode(cause.code) ? cause.code : "E_SIGNER_UNAVAILABLE");
            }
        }
        if (name !== "zipviz_lookup" && name !== "zipviz_verify" && name !== "zipviz_status")
            throw new Error("Unknown ZipViz tool.");
        validate(args, name === "zipviz_verify" ? ["domain", "message", "timestamp", "signature"] : ["domain"]);
        const domain = args.domain as string;
        if (name === "zipviz_verify") {
            let result: VerifyToolResult;
            let res: CoreHostResponse;
            try {
                res = await request("/v1/verify", JSON.stringify({ from: domain, message: args.message, timestamp: args.timestamp, signature: args.signature }));
            }
            catch {
                result = { verified: "unknown", domain, unavailable_reason: "transport" };
                return json({ ...result, explanation: explainVerification(result) });
            }
            let body: unknown;
            try {
                body = parseCoreResponse(res);
            }
            catch {
                result = { verified: "unknown", domain, unavailable_reason: "unparseable" };
                return json({ ...result, explanation: explainVerification(result) });
            }
            result = projectVerification(domain, res.status, body);
            return json({ ...result, explanation: explainVerification(result) });
        }
        const value = await card(domain);
        if (name === "zipviz_lookup") {
            const structured = { name: cardName(value), url: typeof value.url === "string" ? boundModelText(value.url, 2048) : undefined,
                public_key: typeof value.public_key === "string" && /^[A-Za-z0-9+/=_-]{1,512}$/.test(value.public_key) ? value.public_key : undefined,
                protocols: cardTokens(value.protocols), authentication: { schemes: cardTokens(value.authentication?.schemes) },
                created: typeof value.created === "string" ? boundModelText(value.created, 64) : undefined,
                ...(typeof value.blue_tick === "boolean" ? { blue_tick: value.blue_tick } : {}) };
            const prose = cardFreeText(value);
            return json(structured) + (prose ? "\n\n" + wrapCardFreeText(domain, prose, ports.uuid) : "");
        }
        let behaviour: Args | undefined;
        try {
            const res = await request(`/v1/blue-tick/${encodeURIComponent(domain)}`, undefined, 2500);
            const data = ok(res) ? parseCoreResponse(res) as Args | null : null;
            if (data && !Array.isArray(data) && sameVizIdentity(data.identity, domain) && typeof data.blue_tick === "boolean") {
                const reputation = projectProducerReputation(data.reputation);
                if (reputation && tickMatchesReputation(data.blue_tick, reputation))
                    behaviour = { blue_tick: data.blue_tick, ...reputation };
            }
        }
        catch { /* Optional behaviour enrichment remains unknown on failure. */ }
        const nameValue = cardName(value);
        const prose = nameValue === undefined && typeof value.name === "string" ? wrapCardFreeText(domain, { name: boundModelText(value.name, 253, true) }, ports.uuid) : undefined;
        return json({ domain, name: nameValue, blueTick: behaviour ? behaviour.blue_tick : "unknown", protocols: cardTokens(value.protocols), ...(behaviour ? { behaviour } : {}) }) + (prose ? "\n\n" + prose : "");
    }
    return { callTool };
}
