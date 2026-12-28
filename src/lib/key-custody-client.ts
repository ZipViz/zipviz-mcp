import { randomUUID } from "node:crypto";
import { joinTransport, type JoinTransport } from "./join-client.js";
import {
  buildRevocation, buildRotation, approveSessionKey, requestSessionKey, isCustodyDomain, isIncarnation,
  KeyCustodyCodecError, SESSION_KEY_MAX_LIFE_MS, type CustodyKey, type RotationReason, type SessionKeyRequest,
} from "./key-custody.js";

// Client flows for owner key rotation and session keys.
//
// Every request is signed from a fresh read of the lookup. The registry's
// answers are checked against a closed list; anything off that list is an
// unknown outcome, never a refusal or a success.

/**
 * Where the new owner key waits during a rotation. The order is what keeps a
 * crash from leaving the identity with no usable key:
 *   stage(new) -> send -> commit(new) on success, or abandon(new) on a refusal.
 * After an unknown outcome neither is called: both keys stay, and
 * recoverRotation() asks the registry which one is current.
 * `commit` makes the new key the owner key and only then removes the old one.
 */
export interface RotationStore {
  stage(domain: string, next: CustodyKey): Promise<void>;
  commit(domain: string, nextPublicKey: string): Promise<void>;
  abandon(domain: string, nextPublicKey: string): Promise<void>;
}

/** Codes the three routes send, by status. */
const REFUSALS: Readonly<Record<number, readonly string[]>> = {
  400: ["E_IDENTITY_SHAPE"],
  401: ["E_IDENTITY_AUD", "E_STALE"],
  403: ["E_IDENTITY_AUTH", "E_IDENTITY_SUSPENDED", "E_IDENTITY_INACTIVE"],
  404: ["E_NOT_FOUND"],
  409: ["E_IDENTITY_CONFLICT", "E_KEY_REGISTERED", "E_KEY_PENDING", "E_SESSION_KEY_LIMIT"],
  413: ["E_IDENTITY_TOO_LARGE"],
  429: ["E_RATE_LIMIT", "E_RATE_LIMITED"],
};

export const KEY_CUSTODY_MESSAGES: Readonly<Record<string, string>> = {
  E_IDENTITY_SHAPE: "The request has an invalid shape.",
  E_IDENTITY_AUD: "The registry audience does not match.",
  E_STALE: "The signing clock is outside the accepted window. Check the clock and try again.",
  E_IDENTITY_AUTH: "The registry did not accept the signature.",
  E_IDENTITY_SUSPENDED: "This identity is suspended.",
  E_IDENTITY_INACTIVE: "This identity is not active.",
  E_NOT_FOUND: "Key rotation and session keys are not enabled on this registry.",
  E_IDENTITY_CONFLICT: "The identity changed. Read it again and sign a new request.",
  E_KEY_REGISTERED: "That key is already known to the registry. Make a fresh key.",
  E_KEY_PENDING: "That key is in a pending signup. Make a fresh key.",
  E_SESSION_KEY_LIMIT: "This identity already has eight live session keys.",
  E_IDENTITY_TOO_LARGE: "The request is too large.",
  E_RATE_LIMIT: "Too many requests. Wait before trying again.",
  E_RATE_LIMITED: "Too many requests. Wait before trying again.",
  E_KEY_MISMATCH: "The registry's owner key is not the local key. Nothing was changed.",
  E_KEY_CUSTODY_UNAVAILABLE: "The registry does not publish key epochs yet. Nothing was changed.",
  E_OUTCOME_UNKNOWN: "The result is uncertain. Both keys were kept; run recovery to finish.",
  E_UNEXPECTED_RESPONSE: "The registry response does not match the contract.",
  E_SESSION_REQUEST_SIGNATURE: "The session key request is not signed by its session key.",
  E_KEY_INVALID: "The signing key is invalid.",
};

export class KeyCustodyClientError extends Error {
  constructor(
    readonly code: string,
    readonly outcome: "refused" | "unknown" | "local",
    readonly retryAfter?: number,
  ) {
    super(KEY_CUSTODY_MESSAGES[code] ?? KEY_CUSTODY_MESSAGES.E_UNEXPECTED_RESPONSE);
    this.name = "KeyCustodyClientError";
  }
}
const local = (code: string): never => { throw new KeyCustodyClientError(code, "local"); };
const unknown = (): never => { throw new KeyCustodyClientError("E_OUTCOME_UNKNOWN", "unknown"); };

type Obj = Record<string, unknown>;
const isObject = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const count = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
const HEX64 = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** A refusal on the closed list, or null. */
function refusal(status: number, body: unknown): string | null {
  if (!isObject(body) || typeof body.code !== "string") return null;
  return REFUSALS[status]?.includes(body.code) ? body.code : null;
}

export interface KeyState { publicKey: string; incarnation: string; revision: number; keyEpoch: number }
export interface RotationResult { publicKey: string; keyEpoch: number; revision: number; keyEffectiveAtMs: number }
export interface SessionKeyResult { sessionPublicKey: string; keyEpoch: number; notBeforeMs: number; expiresAtMs: number }

export interface KeyCustodyClientOptions {
  transport?: JoinTransport;
  now?: () => number;
  uuid?: () => string;
  audience?: string;
}

export class KeyCustodyClient {
  private readonly transport: JoinTransport;
  private readonly now: () => number;
  private readonly uuid: () => string;
  private readonly audience: string;

  constructor(options: KeyCustodyClientOptions = {}) {
    this.transport = options.transport ?? joinTransport;
    this.now = options.now ?? Date.now;
    this.uuid = options.uuid ?? randomUUID;
    this.audience = options.audience ?? "api.zipviz.ai";
  }

  /** The values a signed request must name, read fresh from the lookup. */
  async readKeyState(domain: string): Promise<KeyState> {
    if (!isCustodyDomain(domain)) local("E_IDENTITY_SHAPE");
    const response = await this.transport(`/v1/agent/${domain}`, "GET");
    if (response.status !== 200 || !isObject(response.body)) throw new KeyCustodyClientError("E_UNEXPECTED_RESPONSE", "local");
    const b = response.body;
    if (b.domain !== domain) local("E_UNEXPECTED_RESPONSE");
    if (!("key_epoch" in b) || b.key_epoch === undefined) local("E_KEY_CUSTODY_UNAVAILABLE");
    const publicKey = typeof b.public_key === "string" ? b.public_key.trim().toLowerCase() : "";
    if (!HEX64.test(publicKey) || !isIncarnation(b.incarnation) || !count(b.revision) || !count(b.key_epoch)) {
      local("E_UNEXPECTED_RESPONSE");
    }
    return { publicKey, incarnation: b.incarnation as string, revision: b.revision as number, keyEpoch: b.key_epoch as number };
  }

  private async owned(domain: string, key: CustodyKey): Promise<KeyState> {
    const state = await this.readKeyState(domain);
    if (state.publicKey !== key.publicKey) local("E_KEY_MISMATCH");
    return state;
  }

  private async post(path: string, body: string): Promise<{ status: number; body: unknown; retryAfter?: number }> {
    try { return await this.transport(path, "POST", body); } catch { return unknown(); }
  }

  /**
   * Replace the owner key. On E_IDENTITY_CONFLICT it reads the lookup again
   * and signs one new request; every other refusal stops. A 5xx, a network
   * failure, a replay refusal or an answer off the contract is an unknown
   * outcome: both keys are kept for recoverRotation().
   */
  async rotate(p: { domain: string; current: CustodyKey; next: CustodyKey; reason: RotationReason; store: RotationStore }): Promise<RotationResult> {
    let state = await this.owned(p.domain, p.current);
    await p.store.stage(p.domain, p.next);
    for (let attempt = 0; ; attempt++) {
      let body: string;
      try {
        body = await buildRotation({ domain: p.domain, audience: this.audience, incarnation: state.incarnation,
          revision: state.revision, keyEpoch: state.keyEpoch, reason: p.reason, issuedAtMs: this.now(),
          nonce: this.uuid(), current: p.current, next: p.next });
      } catch (error) {
        await p.store.abandon(p.domain, p.next.publicKey);
        throw error instanceof KeyCustodyCodecError ? new KeyCustodyClientError(error.code, "local") : error;
      }
      const response = await this.post(`/v1/agent/${p.domain}/key`, body);
      if (response.status === 200) {
        const r = response.body;
        if (!isObject(r) || r.domain !== p.domain || r.public_key !== p.next.publicKey || r.incarnation !== state.incarnation
          || r.key_epoch !== state.keyEpoch + 1 || r.revision !== state.revision + 1
          || !count(r.key_effective_at_ms) || typeof r.request_id !== "string" || !UUID.test(r.request_id)) return unknown();
        await p.store.commit(p.domain, p.next.publicKey);
        return { publicKey: p.next.publicKey, keyEpoch: r.key_epoch, revision: r.revision, keyEffectiveAtMs: r.key_effective_at_ms };
      }
      const code = refusal(response.status, response.body);
      if (code === null) return unknown();
      if (code === "E_IDENTITY_CONFLICT" && attempt === 0) {
        try { state = await this.owned(p.domain, p.current); } catch (error) {
          // The key moved under us: let recovery decide which key is current.
          if (error instanceof KeyCustodyClientError && error.code === "E_KEY_MISMATCH") return unknown();
          throw error;
        }
        continue;
      }
      await p.store.abandon(p.domain, p.next.publicKey);
      throw new KeyCustodyClientError(code, "refused", response.retryAfter);
    }
  }

  /** After an unknown outcome: ask the registry which key is current and finish or undo. */
  async recoverRotation(p: { domain: string; current: CustodyKey; next: CustodyKey; store: RotationStore }): Promise<"completed" | "abandoned"> {
    const state = await this.readKeyState(p.domain);
    if (state.publicKey === p.next.publicKey) { await p.store.commit(p.domain, p.next.publicKey); return "completed"; }
    if (state.publicKey === p.current.publicKey) { await p.store.abandon(p.domain, p.next.publicKey); return "abandoned"; }
    return local("E_KEY_MISMATCH");
  }

  /**
   * On the machine that will hold the session key: read the lookup and sign
   * the request. The owner approves it later, on the machine with the owner key.
   */
  async prepareSessionKey(p: { domain: string; session: CustodyKey; purposes: readonly string[]; lifetimeMs: number }): Promise<SessionKeyRequest> {
    if (!count(p.lifetimeMs) || p.lifetimeMs < 1 || p.lifetimeMs > SESSION_KEY_MAX_LIFE_MS) local("E_IDENTITY_SHAPE");
    const state = await this.readKeyState(p.domain);
    const now = this.now();
    try {
      return await requestSessionKey({ domain: p.domain, audience: this.audience, incarnation: state.incarnation,
        keyEpoch: state.keyEpoch, purposes: p.purposes, notBeforeMs: now, expiresAtMs: now + p.lifetimeMs,
        requestedAtMs: now, nonce: this.uuid(), session: p.session });
    } catch (error) {
      throw error instanceof KeyCustodyCodecError ? new KeyCustodyClientError(error.code, "local") : error;
    }
  }

  /** On the owner's machine: check the request against the registry, sign it, and register it. */
  async approveAndRegisterSessionKey(p: { domain: string; owner: CustodyKey; request: SessionKeyRequest }): Promise<SessionKeyResult> {
    const state = await this.owned(p.domain, p.owner);
    const g = p.request?.grant;
    if (!isObject(g) || g.domain !== p.domain) local("E_IDENTITY_SHAPE");
    if (g.incarnation !== state.incarnation || g.key_epoch !== state.keyEpoch) local("E_IDENTITY_CONFLICT");
    let body: string;
    try { body = await approveSessionKey(p.request, { owner: p.owner, issuedAtMs: this.now() }); } catch (error) {
      throw error instanceof KeyCustodyCodecError ? new KeyCustodyClientError(error.code, "local") : error;
    }
    const response = await this.post(`/v1/agent/${p.domain}/session-keys`, body);
    if (response.status === 201) {
      const r = response.body;
      if (!isObject(r) || r.domain !== p.domain || r.session_public_key !== g.session_public_key || r.key_epoch !== g.key_epoch
        || r.incarnation !== g.incarnation || r.not_before_ms !== g.not_before_ms || r.expires_at_ms !== g.expires_at_ms
        || typeof r.request_id !== "string" || !UUID.test(r.request_id)) return unknown();
      return { sessionPublicKey: g.session_public_key, keyEpoch: g.key_epoch, notBeforeMs: g.not_before_ms, expiresAtMs: g.expires_at_ms };
    }
    const code = refusal(response.status, response.body);
    if (code === null) return unknown();
    throw new KeyCustodyClientError(code, "refused", response.retryAfter);
  }

  /** Revoke a session key, signed by the owner key or by that session key itself. */
  async revokeSessionKey(p: { domain: string; sessionPublicKey: string; signer: CustodyKey }): Promise<{ sessionPublicKey: string; endedAtMs: number }> {
    if (!isCustodyDomain(p.domain) || !HEX64.test(p.sessionPublicKey)) local("E_IDENTITY_SHAPE");
    const state = await this.readKeyState(p.domain);
    let body: string;
    try {
      body = await buildRevocation({ domain: p.domain, audience: this.audience, incarnation: state.incarnation,
        keyEpoch: state.keyEpoch, sessionPublicKey: p.sessionPublicKey, issuedAtMs: this.now(), nonce: this.uuid(), signer: p.signer });
    } catch (error) {
      throw error instanceof KeyCustodyCodecError ? new KeyCustodyClientError(error.code, "local") : error;
    }
    const response = await this.post(`/v1/agent/${p.domain}/session-keys/revoke`, body);
    if (response.status === 200) {
      const r = response.body;
      if (!isObject(r) || r.domain !== p.domain || r.session_public_key !== p.sessionPublicKey || r.status !== "revoked"
        || !count(r.ended_at_ms) || typeof r.request_id !== "string" || !UUID.test(r.request_id)) return unknown();
      return { sessionPublicKey: p.sessionPublicKey, endedAtMs: r.ended_at_ms };
    }
    const code = refusal(response.status, response.body);
    if (code === null) return unknown();
    throw new KeyCustodyClientError(code, "refused", response.retryAfter);
  }
}
