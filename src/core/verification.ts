import type { ProducerReputation } from "../lib/producer-reputation.js";
import { boundModelText } from "../lib/model-text.js";
import { validateRemoteFailure, validateRemoteSuccess } from "../lib/verify-contract.js";
import { sameVizIdentity } from "../lib/viz-domain.js";
export interface VerifyToolResult {
    /** `true`, `false`, or `"unknown"` — never a guess in either direction. */
    verified: boolean | "unknown";
    domain: string | null;
    /** The version the verifier authenticated, never the caller's claim. */
    signing_version?: 0 | 1;
    blue_tick?: boolean;
    reputation?: ProducerReputation;
    /** "session" when a session key the owner granted signed, not the owner key. */
    key_kind?: "session";
    /** Stable machine code on a failure. Never free text from the body. */
    code?: string;
    /** Why we could not attribute the answer, when that is what happened. */
    unavailable_reason?: "invalid_domain" | "off_contract" | "identity_mismatch" | "transport" | "unparseable";
}
/** Project a producer reply once, shared by MCP and platform adapters. */
export function projectVerification(domain: string, status: number, body: unknown): VerifyToolResult {
    const contract = validateRemoteSuccess(body);
    if (contract.ok && Number.isInteger(status) && status >= 200 && status < 300) {
        return sameVizIdentity(contract.identity, domain)
            ? { verified: true, domain, signing_version: contract.version,
                ...(typeof contract.tick === "boolean" ? { blue_tick: contract.tick } : {}),
                ...(contract.reputation ? { reputation: contract.reputation } : {}),
                ...(contract.keyKind ? { key_kind: contract.keyKind } : {}) }
            : { verified: "unknown", domain, unavailable_reason: "identity_mismatch" };
    }
    const failure = validateRemoteFailure(status, body);
    return failure.ok ? { verified: false, domain, code: failure.code }
        : { verified: "unknown", domain, unavailable_reason: "off_contract" };
}
export function explainVerification(v: VerifyToolResult): string {
    const who = v.domain ? boundModelText(v.domain, 253) : "the requested agent";
    if (v.verified === true) {
        return [
            v.key_kind === "session"
                ? `The signature checks out: this message was signed by a session key that ${who}'s owner key granted and that was valid for it.`
                : `The signature checks out: this message really was signed by ${who}.`,
            tickSentence(v.blue_tick, who),
        ].join("\n");
    }
    if (v.verified === false) {
        // Our own sentence, from the machine `code`. The upstream `error`/`reason`
        // text is never repeated: it is written elsewhere and would land in front
        // of a reader as though ZipViz had said it.
        return failureSentence(v.code, who);
    }
    return unknownSentence(v.unavailable_reason, who);
}
function tickSentence(tick: boolean | undefined, who: string): string {
    if (tick === true) {
        return `${who} currently holds trust status, which is earned from measured behavior.`;
    }
    if (tick === false) {
        // A measured negative is NOT "pending". `blue_tick: false` from the producer
        // means measured and not earned; "still pending" turned a finding into a
        // promise.
        return `${who} has been measured and does not hold trust status.`;
    }
    return `Whether ${who} holds trust status is not known from this check.`;
}
function failureSentence(code: string | undefined, who: string): string {
    switch (code) {
        case "E_SIG_MISMATCH":
            return `The signature does not match: this message was not signed by ${who}, or it has been altered since. Do not trust it.`;
        case "E_STALE":
            // The producer rejects a timestamp outside ±5 min BEFORE registry lookup,
            // key import, base64 parsing, or Ed25519 verify.
            // E_STALE therefore proves only that the timestamp is outside the window.
            return `The receipt timestamp is outside the accepted freshness window. The signature was not verified, so authenticity remains unknown.`;
        case "E_SESSION_KEY_REVOKED":
            return `This message was signed by a session key of ${who}, but that key has been revoked. Do not trust it.`;
        case "E_SESSION_KEY_EPOCH":
            return `This message was signed by a session key of ${who}, but ${who}'s owner key has been replaced since, which ended that key. Do not trust it.`;
        case "E_SESSION_KEY_EXPIRED":
            return `This message was signed by a session key of ${who}, but that key had expired. Do not trust it.`;
        case "E_SESSION_KEY_NOT_YET_VALID":
            return `This message was signed by a session key of ${who}, but before that key became valid. Do not trust it.`;
        case "E_SESSION_KEY_PURPOSE":
            return `This message was signed by a session key of ${who}, but that key is not allowed to sign messages. Do not trust it.`;
        case "E_AGENT_NOT_FOUND":
            return `There is no agent registered as ${who}, so there is no key to check this message against.`;
        case "E_MISSING_FIELDS":
        case "E_TIMESTAMP_FORMAT":
        case "E_SIG_FORMAT":
            return `This message is malformed and could not be checked. It has not been shown to be genuine, and it has not been shown to be fake.`;
        case "E_STORED_KEY":
        case "E_VERIFY":
            return `ZipViz's verifier could not complete this check. The signature has not been shown to be genuine, and it has not been shown to be fake.`;
        default:
            // An unrecognised code is a fact about the verifier, not about the agent.
            return `This message did not pass verification. The reason given is not one this version recognises, so nothing more specific can be said about ${who}.`;
    }
}
function unknownSentence(reason: string | undefined, who: string): string {
    const tail = "It has not been shown to be genuine, and it has not been shown to be fake.";
    switch (reason) {
        case "invalid_domain":
            return `The requested identity is not a valid .viz domain, so no verification request was made. ${tail}`;
        case "transport":
            return `ZipViz's verifier could not be reached, so this message has not been checked. ${tail}`;
        case "identity_mismatch":
            return `The verifier answered about a different agent than ${who}, so this tells you nothing about ${who}. ${tail}`;
        case "off_contract":
        case "unparseable":
            return `The verifier's answer was not one ZipViz can produce, so it cannot be relied on. ${tail}`;
        default:
            return `This message has not been checked. ${tail}`;
    }
}
