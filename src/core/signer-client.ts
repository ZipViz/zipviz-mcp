import { isValidVizDomain, sameVizIdentity } from "../lib/viz-domain.js";
import { isCanonicalEd25519Signature } from "../lib/ed25519-signature.js";
import { isCanonicalIsoTimestamp } from "../lib/iso-timestamp.js";
import { isAgentSubject, type AgentSubject, type SignerPort, type SignRequest, type SignerReceipt } from "./ports.js";
import { SIGNER_PROTOCOL, SIGNER_ERROR_CODES, SIGNER_MAX_FRAME_BYTES, SIGNER_KEYS } from "./signer-contract.generated.js";
export type SignerErrorCode = (typeof SIGNER_ERROR_CODES)[number];
export function isSignerErrorCode(value: unknown): value is SignerErrorCode { return typeof value === "string" && (SIGNER_ERROR_CODES as readonly string[]).includes(value); }
export class SignerError extends Error {
    constructor(readonly code: SignerErrorCode) { super(code); this.name = "SignerError"; }
}
type Obj = Record<string, unknown>;
const record = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const exact = (v: unknown, keys: readonly string[]): v is Obj => record(v) && Object.keys(v).length === keys.length && Object.keys(v).every(k => keys.includes(k));
const equalSubject = (a: unknown, b: AgentSubject): boolean => isAgentSubject(a) && a.platformId === b.platformId && a.platformOwnerRef === b.platformOwnerRef && a.platformAgentRef === b.platformAgentRef;
const idOk = (id: unknown): id is string => typeof id === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(id);
const pendingOk = (id: unknown): id is string => typeof id === "string" && /^[A-Za-z0-9_-]{16,128}$/.test(id);
export interface SignerTransport {
    exchange(request: Obj, options?: {
        signal?: AbortSignal;
    }): Promise<unknown>;
}
export interface JsonLineChannel extends SignerTransport {
    receive(chunk: string): void;
    fail(code?: SignerErrorCode): void;
    close(): void;
}
/** Public framed transport only: it cannot grant owner authorization. */
export function createJsonLineChannel(write: (line: string) => void | Promise<void>, close: () => void, options: {
    maxFrameBytes?: number;
    timeoutMs?: number;
    maxPending?: number;
} = {}): JsonLineChannel {
    const bounded = (value: number | undefined, ceiling: number) => Number.isSafeInteger(value) && value! > 0 ? Math.min(value!, ceiling) : ceiling;
    const limit = bounded(options.maxFrameBytes, SIGNER_MAX_FRAME_BYTES);
    const timeout = bounded(options.timeoutMs, 120000);
    const maxPending = bounded(options.maxPending, 8);
    const encoder = new TextEncoder();
    const pending = new Map<string, {
        resolve: (v: unknown) => void;
        reject: (v: SignerError) => void;
        cleanup: () => void;
    }>();
    let buffer = "", ended = false;
    function fail(code: SignerErrorCode = "E_SIGNER_UNAVAILABLE") {
        if (ended)
            return;
        ended = true;
        buffer = "";
        for (const item of pending.values()) {
            item.cleanup();
            item.reject(new SignerError(code));
        }
        pending.clear();
        try {
            close();
        }
        catch { /* Closing never exposes host error text. */ }
    }
    function receive(chunk: string) {
        if (ended)
            return;
        if (typeof chunk !== "string" || chunk.length > limit) {
            fail("E_PROTOCOL");
            return;
        }
        buffer += chunk;
        while (buffer.includes("\n")) {
            const end = buffer.indexOf("\n"), line = buffer.slice(0, end);
            buffer = buffer.slice(end + 1);
            if (encoder.encode(line).byteLength > limit) {
                fail("E_PROTOCOL");
                return;
            }
            let value: unknown;
            try {
                value = JSON.parse(line);
            }
            catch {
                fail("E_PROTOCOL");
                return;
            }
            if (!record(value) || !idOk(value.id) || !pending.has(value.id)) {
                fail("E_PROTOCOL");
                return;
            }
            const item = pending.get(value.id)!;
            pending.delete(value.id);
            item.cleanup();
            item.resolve(value);
        }
        if (buffer.length > limit || encoder.encode(buffer).byteLength > limit)
            fail("E_PROTOCOL");
    }
    async function exchange(request: Obj, callOptions: {
        signal?: AbortSignal;
    } = {}): Promise<unknown> {
        if (ended)
            throw new SignerError("E_SIGNER_UNAVAILABLE");
        if (callOptions.signal?.aborted)
            throw new SignerError("E_CANCELLED");
        if (!idOk(request.id) || pending.has(request.id) || pending.size >= maxPending)
            throw new SignerError("E_PROTOCOL");
        let line: string;
        try {
            line = JSON.stringify(request) + "\n";
        }
        catch {
            throw new SignerError("E_PROTOCOL");
        }
        if (encoder.encode(line).byteLength > limit)
            throw new SignerError("E_PROTOCOL");
        return new Promise((resolve, reject) => {
            const abort = () => fail("E_CANCELLED");
            const timer = setTimeout(() => fail("E_TIMEOUT"), Math.max(1, timeout));
            const cleanup = () => { clearTimeout(timer); callOptions.signal?.removeEventListener("abort", abort); };
            pending.set(request.id as string, { resolve, reject, cleanup });
            callOptions.signal?.addEventListener("abort", abort, { once: true });
            try {
                Promise.resolve(write(line)).catch(() => fail());
            }
            catch {
                fail();
            }
        });
    }
    return { exchange, receive, fail, close: () => fail("E_CANCELLED") };
}
/** Prepare/review -> host revalidation -> one-use commit. No automatic retry. */
export function createSignerClient(transport: SignerTransport, options: {
    now?: () => number;
    uuid?: () => string;
} = {}): SignerPort {
    const now = options.now ?? Date.now;
    const uuid = options.uuid ?? (() => globalThis.crypto.randomUUID());
    async function call(op: string, fields: Obj, signal?: AbortSignal): Promise<Obj> {
        const id = uuid();
        if (!idOk(id))
            throw new SignerError("E_PROTOCOL");
        if (signal?.aborted)
            throw new SignerError("E_CANCELLED");
        const value = await transport.exchange({ protocol: SIGNER_PROTOCOL, id, op, ...fields }, { signal });
        if (!record(value) || value.protocol !== SIGNER_PROTOCOL || value.id !== id)
            throw new SignerError("E_PROTOCOL");
        if (exact(value, SIGNER_KEYS.errorEnvelope) && exact(value.error, SIGNER_KEYS.error) && isSignerErrorCode(value.error.code))
            throw new SignerError(value.error.code);
        if (!exact(value, SIGNER_KEYS.envelope) || !record(value.result))
            throw new SignerError("E_PROTOCOL");
        return value.result;
    }
    async function signMessage(request: SignRequest, callOptions: {
        signal?: AbortSignal;
        revalidate?: () => boolean | Promise<boolean>;
    } = {}): Promise<SignerReceipt> {
        if (!isAgentSubject(request.subject) || typeof request.message !== "string" || !isCanonicalIsoTimestamp(request.timestamp) || request.expectedDomain !== undefined && !isValidVizDomain(request.expectedDomain))
            throw new SignerError("E_PROTOCOL");
        const subject = Object.freeze({ ...request.subject });
        const input = Object.freeze({ subject, message: request.message, timestamp: request.timestamp, ...(request.expectedDomain === undefined ? {} : { expectedDomain: request.expectedDomain }) });
        const ready = await call("prepare-message", input, callOptions.signal);
        if (!exact(ready, SIGNER_KEYS.ready) || ready.state !== "ready" || !pendingOk(ready.pendingId) || !equalSubject(ready.subject, subject) || !isValidVizDomain(ready.viz_domain) || ready.timestamp !== input.timestamp || !Number.isSafeInteger(ready.expiresAt) || !Number.isSafeInteger(ready.bindingRevision) || (ready.bindingRevision as number) < 1 || input.expectedDomain !== undefined && !sameVizIdentity(input.expectedDomain, ready.viz_domain))
            throw new SignerError("E_PROTOCOL");
        const pendingId = ready.pendingId, viz_domain = ready.viz_domain, expiresAt = ready.expiresAt as number;
        async function cancel() {
            try {
                const result = await call("cancel-message", { subject, pendingId }, AbortSignal.timeout(1000));
                if (!exact(result, SIGNER_KEYS.cancelled) || result.state !== "cancelled")
                    throw new SignerError("E_PROTOCOL");
            }
            catch { /* Unknown cancellation is never retried or treated as authorization. */ }
        }
        if (callOptions.signal?.aborted) {
            await cancel();
            throw new SignerError("E_CANCELLED");
        }
        if (expiresAt <= now() || expiresAt > now() + 120000) {
            await cancel();
            throw new SignerError("E_TIMEOUT");
        }
        let eligible: boolean;
        try {
            eligible = callOptions.revalidate ? await callOptions.revalidate() : true;
        }
        catch {
            eligible = false;
        }
        if (!eligible) {
            await cancel();
            throw new SignerError("E_CALLER_INELIGIBLE");
        }
        if (callOptions.signal?.aborted) {
            await cancel();
            throw new SignerError("E_CANCELLED");
        }
        if (expiresAt <= now() || expiresAt > now() + 120000) {
            await cancel();
            throw new SignerError("E_TIMEOUT");
        }
        const result = await call("commit-message", { subject, pendingId }, callOptions.signal);
        if (!exact(result, SIGNER_KEYS.receipt) || result.viz_domain !== viz_domain || result.timestamp !== input.timestamp || result.signing_version !== 1 || !isCanonicalEd25519Signature(result.signature))
            throw new SignerError("E_PROTOCOL");
        return { viz_domain, signature: result.signature, timestamp: input.timestamp, signing_version: 1 };
    }
    return { signMessage };
}
