// ELU-1258: the agent's side of a short-lived key (custody label "session").
//
// For an agent that can't have a person approve each signature, or that runs
// where no signer can be installed. The agent makes the short-lived key here,
// keeps it in an owner-only folder (~/.zipviz/session-keys, 0700/0600, the
// same checked writer as the join tools), and sends only the public request.
// Its owner's signer reviews and signs the grant (session-grant-approval.ts).
//
// It is the weaker route, and says so: the agent can read this key. It lasts
// 30 days at most, signs only the uses the owner granted, and ends on time, on
// revoke, or when the owner key changes. Nothing renews it: a new key needs the
// owner again. Every signature first reads the card and checks the grant there
// (the owner key's signature on it, the key version, the window); if that fails
// nothing is signed. It never falls back to the owner key, which this side
// never holds.
//
// Switched off: nothing here does anything unless ZIPVIZ_SESSION_KEYS is
// exactly "1".
import { createHash, generateKeyPairSync, randomUUID, sign as edSign, type KeyObject } from "node:crypto";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { JoinStore } from "./join-store.js";
import { joinTransport, type JoinTransport } from "./join-client.js";
import { canonicalMessageV1 } from "../core/message-v1.js";
import { isValidVizDomain } from "./viz-domain.js";
import {
  fileCustodyKey, liveSessionKeys, sessionKeyMaySign, SESSION_KEY_MAX_LIFE_MS, SESSION_KEY_PENDING_MS, SESSION_KEY_PURPOSES,
  type SessionKeyRequest,
} from "./key-custody.js";
import { KeyCustodyClient, KeyCustodyClientError } from "./key-custody-client.js";
import { SESSION_GRANT_LABEL } from "./session-grant-approval.js";

/** The route is used only when this is exactly "1". Off by default. */
export const SESSION_KEYS_FLAG = "ZIPVIZ_SESSION_KEYS";
/** The custody label from the ELU-1244 contract, shown on the card through ELU-1245. */
export const SESSION_KEY_LABEL = SESSION_GRANT_LABEL;
export const SESSION_KEYS_DIR = "session-keys";
const DAY_MS = 86_400_000;
const MAX_DAYS = SESSION_KEY_MAX_LIFE_MS / DAY_MS;

type Env = Readonly<Record<string, string | undefined>>;
export function sessionKeysEnabled(env: Env = process.env): boolean {
  return env[SESSION_KEYS_FLAG] === "1";
}

export type SessionKeyErrorCode =
  | "E_SESSION_KEY_OFF" | "E_SESSION_KEY_INPUT" | "E_SESSION_KEY_EXISTS" | "E_SESSION_KEY_NONE" | "E_SESSION_KEY_PENDING"
  | "E_SESSION_KEY_UNVERIFIED" | "E_SESSION_KEY_PURPOSE" | "E_SESSION_KEY_NOT_YET_VALID" | "E_SESSION_KEY_EXPIRED"
  | "E_SESSION_KEY_REVOKED" | "E_SESSION_KEY_EPOCH" | "E_SESSION_KEY_OUTLIVES" | "E_SESSION_KEY_STORE";

/** Draft wording; Stu may change it. Every message says nothing was signed where that is the outcome. */
export const SESSION_KEY_MESSAGES: Readonly<Record<SessionKeyErrorCode, string>> = Object.freeze({
  E_SESSION_KEY_OFF: "Short-lived keys are switched off. Nothing was made or signed.",
  E_SESSION_KEY_INPUT: `Ask for 1 to ${MAX_DAYS} days and at least one use from the allowed list. Nothing was made.`,
  E_SESSION_KEY_EXISTS: "This agent already has a short-lived key that has not ended. Revoke it first; nothing renews a key.",
  E_SESSION_KEY_NONE: "This agent has no short-lived key on this machine. Nothing was signed.",
  E_SESSION_KEY_PENDING: "The owner has not approved this short-lived key yet. Nothing was signed.",
  E_SESSION_KEY_UNVERIFIED: "The registry could not be read, so the short-lived key could not be checked. Nothing was signed.",
  E_SESSION_KEY_PURPOSE: "The short-lived key was not granted this use. Nothing was signed.",
  E_SESSION_KEY_NOT_YET_VALID: "The short-lived key's start time has not come yet. Nothing was signed.",
  E_SESSION_KEY_EXPIRED: "The short-lived key has ended. Ask the owner for a new one. Nothing was signed.",
  E_SESSION_KEY_REVOKED: "The short-lived key was revoked. Ask the owner for a new one. Nothing was signed.",
  E_SESSION_KEY_EPOCH: "The owner key changed, which ends every short-lived key. Ask the owner for a new one. Nothing was signed.",
  E_SESSION_KEY_OUTLIVES: "Nothing a short-lived key signs may outlive it. Nothing was signed.",
  E_SESSION_KEY_STORE: "The short-lived key folder is unsafe or unreadable. Nothing was signed.",
});

export class SessionKeyError extends Error {
  constructor(readonly code: SessionKeyErrorCode) {
    super(SESSION_KEY_MESSAGES[code]);
    this.name = "SessionKeyError";
  }
}
const fail = (code: SessionKeyErrorCode): never => { throw new SessionKeyError(code); };

/** Draft wording; Stu may change it. Shown with every request and status. */
export const SESSION_KEY_ROUTE_NOTE =
  "Short-lived key: the weaker route. This agent holds the key and can read it. It lasts at most 30 days, " +
  "signs only the uses its owner granted, and ends on time, on revoke or when the owner key changes. " +
  "The stronger routes are the ZipViz Mac app and the ZipViz server signer.";

export type SessionKeyState = "none" | "pending" | "request-expired" | "active" | "not-yet-valid" | "ended";

export interface SessionKeyStatus {
  viz_domain: string;
  label: typeof SESSION_KEY_LABEL;
  state: SessionKeyState;
  session_key_fingerprint?: string;
  uses?: string[];
  ends_at?: string;
  remaining_ms?: number;
  ended?: "E_SESSION_KEY_EXPIRED" | "E_SESSION_KEY_REVOKED" | "E_SESSION_KEY_EPOCH";
  note: string;
}

type Slot = { keyId: string; publicKey: string; request: SessionKeyRequest; granted: boolean };

/** A UUIDv4-shaped record id derived from the name, so the record path is fixed. */
function slotId(domain: string): string {
  const h = createHash("sha256").update(`zipviz session-key slot v1\0${domain}`, "utf8").digest("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${"89ab"[parseInt(h[16], 16) & 3]}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}
const fingerprint = (hex: string) => `sha256:${createHash("sha256").update(Buffer.from(hex, "hex")).digest("hex")}`;

/** An ISO 8601 UTC time with an optional millisecond part and Z, that names a real instant; else null. */
export function strictUtcMs(value: unknown): number | null {
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value)) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms) || new Date(ms).toISOString() !== (value.includes(".") ? value : value.replace("Z", ".000Z"))) return null;
  return ms;
}

export interface SessionKeyAgentOptions {
  root?: string;
  transport?: JoinTransport;
  now?: () => number;
  uuid?: () => string;
  audience?: string;
  env?: Env;
}

export class SessionKeyAgent {
  private readonly root: string;
  private readonly transport: JoinTransport;
  private readonly now: () => number;
  private readonly uuid: () => string;
  private readonly audience?: string;
  private readonly env: Env;
  private storeCache?: JoinStore;

  constructor(opts: SessionKeyAgentOptions = {}) {
    this.root = opts.root ?? join(homedir(), ".zipviz", SESSION_KEYS_DIR);
    this.transport = opts.transport ?? joinTransport;
    this.now = opts.now ?? Date.now;
    this.uuid = opts.uuid ?? randomUUID;
    this.audience = opts.audience;
    this.env = opts.env ?? process.env;
  }

  private on(): void { if (!sessionKeysEnabled(this.env)) fail("E_SESSION_KEY_OFF"); }
  private get store(): JoinStore { return (this.storeCache ??= new JoinStore(this.root)); }
  private client(): KeyCustodyClient {
    return new KeyCustodyClient({ transport: this.transport, now: this.now, uuid: this.uuid, audience: this.audience });
  }

  private async slot(domain: string): Promise<Slot | null> {
    // Look before reading: reading would create the folders.
    if (!existsSync(join(this.root, "pending", `${slotId(domain)}.json`))) return null;
    let value: unknown;
    try { value = await this.store.read(slotId(domain)); } catch { return fail("E_SESSION_KEY_STORE"); }
    const v = value as Record<string, unknown> | null;
    const req = v?.request as SessionKeyRequest | undefined;
    if (!v || typeof v !== "object" || v.schema_version !== "1.0" || v.domain !== domain || typeof v.key_id !== "string"
      || typeof v.public_key !== "string" || !req || req.grant?.domain !== domain
      || req.grant?.session_public_key !== v.public_key || typeof v.granted !== "boolean") return fail("E_SESSION_KEY_STORE");
    return { keyId: v.key_id, publicKey: v.public_key, request: req, granted: v.granted };
  }

  private async key(slot: Slot): Promise<KeyObject> {
    let key: KeyObject;
    try { key = await this.store.readKey(slot.keyId); } catch { return fail("E_SESSION_KEY_STORE"); }
    if (fileCustodyKey(key).publicKey !== slot.publicKey) fail("E_SESSION_KEY_STORE");
    return key;
  }

  /** The card, read fresh. Any failure is E_SESSION_KEY_UNVERIFIED: no signature without a checked grant. */
  private async card(domain: string): Promise<Record<string, unknown>> {
    try {
      const response = await this.transport(`/v1/agent/${domain}`, "GET");
      const body = response.body as Record<string, unknown> | null;
      if (response.status !== 200 || !body || typeof body !== "object" || body.domain !== domain) return fail("E_SESSION_KEY_UNVERIFIED");
      return body;
    } catch (error) {
      if (error instanceof SessionKeyError) throw error;
      return fail("E_SESSION_KEY_UNVERIFIED");
    }
  }

  /** Why a key that is not live on the card has ended, or that it is still pending. */
  private whyNotLive(slot: Slot, card: Record<string, unknown>, nowMs: number): SessionKeyErrorCode {
    const g = slot.request.grant;
    if (card.key_epoch !== g.key_epoch || card.incarnation !== g.incarnation) return "E_SESSION_KEY_EPOCH";
    if (nowMs >= g.expires_at_ms) return "E_SESSION_KEY_EXPIRED";
    if (nowMs < g.not_before_ms) return "E_SESSION_KEY_NOT_YET_VALID";
    return "E_SESSION_KEY_REVOKED";
  }

  /**
   * Make a short-lived key here and build the request the owner approves.
   * Only the public request leaves this machine; the key stays in the
   * owner-only folder.
   */
  async request(p: { domain: string; uses: readonly string[]; days: number }): Promise<{
    viz_domain: string; label: typeof SESSION_KEY_LABEL; session_key_fingerprint: string; ends_at: string;
    request: SessionKeyRequest; note: string;
  }> {
    this.on();
    if (!isValidVizDomain(p.domain) || !Number.isSafeInteger(p.days) || p.days < 1 || p.days > MAX_DAYS
      || !Array.isArray(p.uses) || p.uses.length === 0
      || !p.uses.every(u => (SESSION_KEY_PURPOSES as readonly string[]).includes(u))) fail("E_SESSION_KEY_INPUT");
    const existing = await this.slot(p.domain);
    if (existing && this.now() < existing.request.grant.expires_at_ms) {
      // A key that is live on the card may not be replaced: nothing renews it.
      // A request still waiting for the owner (under 24 hours, never granted)
      // may not be replaced either, since the owner may approve it. One the
      // owner revoked, or one that ended with an owner key change, or a
      // request that waited too long, may be.
      const card = await this.card(p.domain);
      const now = this.now();
      const live = liveSessionKeys(card, p.domain, now).some(k => k.publicKey === existing.publicKey);
      const waiting = !existing.granted && now - existing.request.grant.requested_at_ms <= SESSION_KEY_PENDING_MS
        && this.whyNotLive(existing, card, now) !== "E_SESSION_KEY_EPOCH";
      if (live || waiting) fail("E_SESSION_KEY_EXISTS");
    }
    const { privateKey } = generateKeyPairSync("ed25519");
    const session = fileCustodyKey(privateKey);
    let request: SessionKeyRequest;
    try {
      request = await this.client().prepareSessionKey({ domain: p.domain, session, purposes: p.uses, lifetimeMs: p.days * DAY_MS });
    } catch (error) {
      if (error instanceof KeyCustodyClientError && error.code === "E_IDENTITY_SHAPE") fail("E_SESSION_KEY_INPUT");
      return fail("E_SESSION_KEY_UNVERIFIED");
    }
    const keyId = this.uuid();
    try {
      await this.store.create(keyId, privateKey);
      await this.store.write(slotId(p.domain), { schema_version: "1.0", domain: p.domain, key_id: keyId,
        public_key: session.publicKey, request, granted: false });
    } catch { fail("E_SESSION_KEY_STORE"); }
    return { viz_domain: p.domain, label: SESSION_KEY_LABEL, session_key_fingerprint: fingerprint(session.publicKey),
      ends_at: new Date(request.grant.expires_at_ms).toISOString(), request, note: SESSION_KEY_ROUTE_NOTE };
  }

  /** Where this agent's short-lived key stands, checked against the card. */
  async status(domain: string): Promise<SessionKeyStatus> {
    this.on();
    if (!isValidVizDomain(domain)) fail("E_SESSION_KEY_INPUT");
    const base = { viz_domain: domain, label: SESSION_KEY_LABEL, note: SESSION_KEY_ROUTE_NOTE } as const;
    const slot = await this.slot(domain);
    if (!slot) return { ...base, state: "none" };
    const g = slot.request.grant;
    const facts = { session_key_fingerprint: fingerprint(slot.publicKey), uses: [...g.purposes],
      ends_at: new Date(g.expires_at_ms).toISOString() };
    const card = await this.card(domain);
    const now = this.now();
    const live = liveSessionKeys(card, domain, now).find(k => k.publicKey === slot.publicKey);
    if (live) {
      await this.noteGranted(domain, slot);
      return { ...base, ...facts, uses: [...live.purposes], ends_at: new Date(live.expiresAtMs).toISOString(),
        state: "active", remaining_ms: live.expiresAtMs - now };
    }
    const why = this.whyNotLive(slot, card, now);
    if (why === "E_SESSION_KEY_EPOCH" || why === "E_SESSION_KEY_EXPIRED") return { ...base, ...facts, state: "ended", ended: why };
    if (why === "E_SESSION_KEY_NOT_YET_VALID") return { ...base, ...facts, state: "not-yet-valid" };
    // Not listed, same owner key, inside the window: revoked if it was ever granted, else still waiting for the owner.
    if (slot.granted) return { ...base, ...facts, state: "ended", ended: "E_SESSION_KEY_REVOKED" };
    return { ...base, ...facts, state: now - g.requested_at_ms > SESSION_KEY_PENDING_MS ? "request-expired" : "pending" };
  }

  /** Notes, once, that the owner's grant was seen on the card, so "not listed" later means revoked. */
  private async noteGranted(domain: string, slot: Slot): Promise<void> {
    if (slot.granted) return;
    try {
      await this.store.write(slotId(domain), { schema_version: "1.0", domain, key_id: slot.keyId, public_key: slot.publicKey,
        request: slot.request, granted: true });
    } catch { fail("E_SESSION_KEY_STORE"); }
    slot.granted = true;
  }

  /**
   * Sign canonical bytes for one use with the short-lived key. The grant is
   * checked on a fresh read of the card first; `untilMs` is the signed item's
   * own expiry, which may not be later than the key's end; `signedAtMs` is the
   * time the signed item says it was made, which must fall inside the key's
   * window (start included, end excluded).
   */
  async sign(domain: string, purpose: string, canonical: string, untilMs?: number, signedAtMs?: number):
    Promise<{ signature: string; session_public_key: string }> {
    this.on();
    if (!isValidVizDomain(domain)) fail("E_SESSION_KEY_INPUT");
    const slot = await this.slot(domain);
    if (!slot) return fail("E_SESSION_KEY_NONE");
    // Uses the grant never could carry are refused before anything else.
    if (!(SESSION_KEY_PURPOSES as readonly string[]).includes(purpose) || !slot.request.grant.purposes.includes(purpose as never)) {
      fail("E_SESSION_KEY_PURPOSE");
    }
    const card = await this.card(domain);
    const now = this.now();
    const live = liveSessionKeys(card, domain, now).find(k => k.publicKey === slot.publicKey);
    if (!live) {
      const why = this.whyNotLive(slot, card, now);
      if (why === "E_SESSION_KEY_REVOKED" && !slot.granted) fail("E_SESSION_KEY_PENDING");
      return fail(why);
    }
    await this.noteGranted(domain, slot);
    const check = sessionKeyMaySign(live, purpose, now, untilMs);
    if (!check.ok) {
      fail(check.code === "E_SESSION_PURPOSE" ? "E_SESSION_KEY_PURPOSE" : check.code === "E_SESSION_NOT_YET_VALID"
        ? "E_SESSION_KEY_NOT_YET_VALID" : check.code === "E_SESSION_EXPIRED" ? "E_SESSION_KEY_EXPIRED" : "E_SESSION_KEY_OUTLIVES");
    }
    if (signedAtMs !== undefined) {
      if (!Number.isSafeInteger(signedAtMs) || signedAtMs < 0) fail("E_SESSION_KEY_INPUT");
      if (signedAtMs < live.notBeforeMs) fail("E_SESSION_KEY_NOT_YET_VALID");
      if (signedAtMs >= live.expiresAtMs) fail("E_SESSION_KEY_OUTLIVES");
    }
    const key = await this.key(slot);
    return { signature: edSign(null, Buffer.from(canonical, "utf8"), key).toString("base64"), session_public_key: slot.publicKey };
  }

  /** A message-v1 signature with the short-lived key. */
  async signMessage(p: { domain: string; message: string; timestamp?: string }): Promise<{
    viz_domain: string; signature: string; timestamp: string; signing_version: 1; key_kind: "session";
    session_key_fingerprint: string;
  }> {
    this.on();
    // A caller-supplied time must be one exact UTC instant, and it is held to
    // the key's window like everything else the key signs.
    const timestamp = p.timestamp ?? new Date(this.now()).toISOString();
    const signedAtMs = strictUtcMs(timestamp);
    if (signedAtMs === null) return fail("E_SESSION_KEY_INPUT");
    const canonical = canonicalMessageV1({ from: p.domain, message: p.message, timestamp });
    const signed = await this.sign(p.domain, "message-v1", canonical, undefined, signedAtMs);
    return { viz_domain: p.domain, signature: signed.signature, timestamp, signing_version: 1, key_kind: "session",
      session_key_fingerprint: fingerprint(signed.session_public_key) };
  }

  /** Revoke this agent's short-lived key, signed by that key itself. The owner can revoke from either signer too. */
  async revoke(domain: string): Promise<{ viz_domain: string; ended_at: string }> {
    this.on();
    if (!isValidVizDomain(domain)) fail("E_SESSION_KEY_INPUT");
    const slot = await this.slot(domain);
    if (!slot) return fail("E_SESSION_KEY_NONE");
    const key = await this.key(slot);
    try {
      const result = await this.client().revokeSessionKey({ domain, sessionPublicKey: slot.publicKey, signer: fileCustodyKey(key) });
      await this.noteGranted(domain, slot);
      return { viz_domain: domain, ended_at: new Date(result.endedAtMs).toISOString() };
    } catch (error) {
      if (error instanceof SessionKeyError) throw error;
      return fail("E_SESSION_KEY_UNVERIFIED");
    }
  }
}
