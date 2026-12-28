import { SIGNER_SUBJECT_REF_PATTERN, SIGNER_SUBJECT_REF_MAX_LENGTH } from "./signer-contract.generated.js";

const subjectReferencePattern = new RegExp(SIGNER_SUBJECT_REF_PATTERN, "u");

/** Only public platform routing identity; never a key reference or model choice. */
export interface AgentSubject {
    platformId: string;
    platformOwnerRef: string;
    platformAgentRef: string;
}
export interface CoreHostRequest {
    url: string;
    method: "GET" | "POST";
    headers: Record<string, string>;
    body?: string;
    timeoutMs: number;
}
export interface CoreHostResponse {
    status: number;
    headers: Readonly<Record<string, string>>;
    body: string;
}
export interface CoreCallContext {
    subject?: AgentSubject;
    signal?: AbortSignal;
    revalidate?: () => boolean | Promise<boolean>;
}
export interface SignRequest {
    subject: AgentSubject;
    message: string;
    timestamp: string;
    expectedDomain?: string;
}
export interface SignerReceipt {
    viz_domain: string;
    signature: string;
    timestamp: string;
    signing_version: 1;
}
export interface SignerPort {
    signMessage(request: SignRequest, options: {
        signal?: AbortSignal;
        revalidate?: () => boolean | Promise<boolean>;
    }): Promise<SignerReceipt>;
}
export function isAgentSubject(value: unknown): value is AgentSubject {
    if (!value || typeof value !== "object" || Array.isArray(value))
        return false;
    const v = value as Record<string, unknown>;
    return Object.keys(v).length === 3 && typeof v.platformId === "string" && /^[a-z][a-z0-9.-]{0,31}$/.exec(v.platformId)?.[0] === v.platformId &&
        [v.platformOwnerRef, v.platformAgentRef].every(x => typeof x === "string" && x.length >= 1 && x.length <= SIGNER_SUBJECT_REF_MAX_LENGTH * 2 &&
            Array.from(x).length <= SIGNER_SUBJECT_REF_MAX_LENGTH && subjectReferencePattern.exec(x)?.[0] === x);
}
