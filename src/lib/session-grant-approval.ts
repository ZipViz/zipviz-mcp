// ELU-1258: the owner's side of a short-lived key (custody label "session").
//
// An agent that cannot have a person approve each signature, or that runs
// where no signer can be installed, asks for a short-lived key. The agent makes
// that key itself and sends only the public request (session-key-agent.ts).
// The owner's signer (the Mac app, the server signer, or the OS password store
// route) then runs ONE new closed operation: sign a session-key grant, and
// nothing else.
//
// The closed operation, as every owner signer must run it:
//   1. The bytes are exactly "ZipViz session-key-grant v1", 0x00, then the
//      RFC 8785 canonical JSON of a grant. Any other label is refused, so this
//      operation can never sign a key change, a revoke, a payment or a message.
//   2. The grant is for the name this signer holds, lasts 30 days at most, and
//      lists only uses from the fixed list (no payment receipts, no grants, no
//      key changes). Checked before anything is shown or signed.
//   3. It is the request the owner reviewed: its digest (everything except the
//      owner's approval time) matches the review. A changed request is refused.
//   4. The owner approved it no more than 24 hours after the agent asked.
//   5. The signer shows the review built from the bytes it will sign (agent,
//      uses, end date), asks the owner (Touch ID on the Mac app, a typed yes on
//      the server signer and the command line), and only then signs.
//
// Honest limits, by design: the short-lived key is made and kept on the
// agent's side, so the agent can read it. The owner key stays in the signer.
// The grant is proven by the owner key's signature; where the short-lived key
// is kept is not proven by anything.
import { createHash } from "node:crypto";
import { canonicalize } from "./owner-proof-formats.js";
import {
  grantShape, isCustodyDomain, keyCustodySigningBytes, KEY_CUSTODY_FRESHNESS_MS, KEY_CUSTODY_LABELS, KEY_CUSTODY_TYPES,
  possessionBytes, SESSION_KEY_MAX_LIFE_MS, SESSION_KEY_PENDING_MS, SESSION_KEY_PURPOSES, verifyCustodySignature,
  type CustodyKey, type SessionKeyRequest,
} from "./key-custody.js";
import { KeyCustodyClient, type SessionKeyResult } from "./key-custody-client.js";
import type { JoinTransport } from "./join-client.js";

/** The custody label the card shows for these keys (ELU-1244 contract, ELU-1245 card). */
export const SESSION_GRANT_LABEL = "session" as const;
/** The closed operation's name in the ELU-1244 contract (`ownerOperations`). */
export const SESSION_GRANT_OPERATION = "session-grant" as const;

export type SessionGrantRefusalCode =
  | "E_GRANT_SHAPE" | "E_GRANT_TOO_LONG" | "E_GRANT_USES" | "E_GRANT_STALE" | "E_GRANT_SIGNATURE"
  | "E_GRANT_CHANGED" | "E_GRANT_DECLINED" | "E_GRANT_NAME" | "E_GRANT_UNSUPPORTED";

/** Draft wording; Stu may change it. */
export const SESSION_GRANT_MESSAGES: Readonly<Record<SessionGrantRefusalCode, string>> = Object.freeze({
  E_GRANT_SHAPE: "This is not a short-lived key request. Nothing was signed.",
  E_GRANT_TOO_LONG: "A short-lived key can last 30 days at most. Nothing was signed.",
  E_GRANT_USES: "The request asks for a use a short-lived key can never have. Nothing was signed.",
  E_GRANT_STALE: "The request is more than 24 hours old, or its times are wrong. Ask the agent for a new request. Nothing was signed.",
  E_GRANT_SIGNATURE: "The request is not signed by the short-lived key it names. Nothing was signed.",
  E_GRANT_CHANGED: "The request changed after you reviewed it. Nothing was signed.",
  E_GRANT_DECLINED: "You did not approve the short-lived key. Nothing was signed.",
  E_GRANT_NAME: "This signer does not hold the owner key for that name. Nothing was signed.",
  E_GRANT_UNSUPPORTED: "This signer cannot approve short-lived keys yet. Nothing was signed.",
});

export class SessionGrantRefused extends Error {
  constructor(readonly code: SessionGrantRefusalCode) {
    super(SESSION_GRANT_MESSAGES[code]);
    this.name = "SessionGrantRefused";
  }
}
const refuse = (code: SessionGrantRefusalCode): never => { throw new SessionGrantRefused(code); };

/** What the owner sees before approving. Public data only. */
export interface SessionGrantReview {
  agent: string;
  label: typeof SESSION_GRANT_LABEL;
  session_key: string;
  session_key_fingerprint: string;
  uses: string[];
  starts_at: string;
  ends_at: string;
  lifetime_ms: number;
  requested_at: string;
  /** SHA-256 of the request the owner reviewed (everything except the owner's approval time). */
  request_digest: string;
  note: string;
}

/** Draft wording; Stu may change it. */
export const SESSION_GRANT_NOTE =
  "This lets the agent sign the listed uses by itself until the end date, with a key the agent holds and can read. " +
  "It can't change the name, grant another key or sign a payment. Revoke it at any time.";

type Obj = Record<string, unknown>;
const isObject = (v: unknown): v is Obj =>
  typeof v === "object" && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const count = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
const REQUEST_KEYS = ["audience", "domain", "expires_at_ms", "incarnation", "key_epoch", "nonce", "not_before_ms",
  "purposes", "requested_at_ms", "schema_version", "session_public_key", "type"];
const exactKeys = (o: Obj, keys: readonly string[]) =>
  Object.keys(o).length === keys.length && keys.every(k => Object.hasOwn(o, k));

/** Structure first, then the policy limits, each with its own code. */
function checkGrantCore(g: Obj): void {
  if (g.schema_version !== "1.0" || g.type !== KEY_CUSTODY_TYPES.grant || !isCustodyDomain(g.domain)
    || !count(g.not_before_ms) || !count(g.expires_at_ms) || !count(g.requested_at_ms)
    || typeof g.session_public_key !== "string" || !Array.isArray(g.purposes) || g.purposes.length === 0
    || g.purposes.length > 32 || !g.purposes.every(p => typeof p === "string")) refuse("E_GRANT_SHAPE");
  const purposes = g.purposes as string[];
  const allowed = SESSION_KEY_PURPOSES as readonly string[];
  if (!purposes.every((p, i) => allowed.includes(p) && (i === 0 || purposes[i - 1] < p))) refuse("E_GRANT_USES");
  const life = (g.expires_at_ms as number) - (g.not_before_ms as number);
  if (life <= 0) refuse("E_GRANT_SHAPE");
  if (life > SESSION_KEY_MAX_LIFE_MS) refuse("E_GRANT_TOO_LONG");
}

/** The time rules, checked against the owner's approval time. */
function checkGrantTimes(g: Obj, approvedAtMs: number): void {
  const requested = g.requested_at_ms as number;
  if (!count(approvedAtMs) || approvedAtMs - requested > SESSION_KEY_PENDING_MS || requested - approvedAtMs > KEY_CUSTODY_FRESHNESS_MS
    || (g.expires_at_ms as number) <= approvedAtMs || (g.not_before_ms as number) - approvedAtMs > KEY_CUSTODY_FRESHNESS_MS) {
    refuse("E_GRANT_STALE");
  }
}

function digestOf(g: Obj): string {
  return createHash("sha256").update(possessionBytes(g)).digest("hex");
}

function reviewOf(g: Obj): SessionGrantReview {
  const key = g.session_public_key as string;
  return {
    agent: g.domain as string,
    label: SESSION_GRANT_LABEL,
    session_key: key,
    session_key_fingerprint: `sha256:${createHash("sha256").update(Buffer.from(key, "hex")).digest("hex")}`,
    uses: [...(g.purposes as string[])],
    starts_at: new Date(g.not_before_ms as number).toISOString(),
    ends_at: new Date(g.expires_at_ms as number).toISOString(),
    lifetime_ms: (g.expires_at_ms as number) - (g.not_before_ms as number),
    requested_at: new Date(g.requested_at_ms as number).toISOString(),
    request_digest: digestOf(g),
    note: SESSION_GRANT_NOTE,
  };
}

/**
 * Checks an agent's request and builds the review the owner sees. Refuses,
 * with a specific code, anything an owner signer must never sign.
 */
export function reviewSessionGrant(request: unknown, nowMs: number): SessionGrantReview {
  if (!isObject(request) || !exactKeys(request, ["grant", "session_signature"]) || !isObject(request.grant)
    || !exactKeys(request.grant, REQUEST_KEYS) || typeof request.session_signature !== "string") refuse("E_GRANT_SHAPE");
  const req = request as Obj;
  const g = req.grant as Obj;
  checkGrantCore(g);
  checkGrantTimes(g, nowMs);
  // The full registry shape, with the owner's time added.
  if (!grantShape({ grant: { ...g, issued_at_ms: nowMs }, owner_signature: req.session_signature,
    session_signature: req.session_signature }, g.domain as string)) refuse("E_GRANT_SHAPE");
  if (!verifyCustodySignature(g.session_public_key as string, req.session_signature as string, possessionBytes(g))) {
    refuse("E_GRANT_SIGNATURE");
  }
  return reviewOf(g);
}

/**
 * The signer-side check of the closed operation, run on the exact bytes about
 * to be signed. Returns the review built from those bytes (what the signer
 * shows). Throws SessionGrantRefused for anything else.
 */
export function checkGrantBytesForSigning(bytes: Uint8Array, nowMs: number, expect: { domain: string; reviewDigest: string }):
  SessionGrantReview {
  const text = Buffer.from(bytes).toString("utf8");
  const prefix = `${KEY_CUSTODY_LABELS.grant}\0`;
  if (!text.startsWith(prefix)) refuse("E_GRANT_SHAPE");
  let parsed: unknown;
  try { parsed = JSON.parse(text.slice(prefix.length)); } catch { return refuse("E_GRANT_SHAPE"); }
  if (!isObject(parsed) || !exactKeys(parsed, [...REQUEST_KEYS, "issued_at_ms"])) refuse("E_GRANT_SHAPE");
  const g = parsed as Obj;
  // One reading only: the bytes must be the canonical form.
  if (canonicalize(g) !== text.slice(prefix.length) || !Buffer.from(text, "utf8").equals(Buffer.from(bytes))) refuse("E_GRANT_SHAPE");
  if (g.domain !== expect.domain) refuse("E_GRANT_NAME");
  checkGrantCore(g);
  const { issued_at_ms: issued, ...core } = g;
  if (digestOf(core) !== expect.reviewDigest) refuse("E_GRANT_CHANGED");
  if (!count(issued) || Math.abs(nowMs - issued) > KEY_CUSTODY_FRESHNESS_MS) refuse("E_GRANT_STALE");
  checkGrantTimes(core, issued as number);
  if (!grantShape({ grant: g, owner_signature: "A".repeat(85) + "A==", session_signature: "A".repeat(85) + "A==" }, expect.domain)) {
    refuse("E_GRANT_SHAPE");
  }
  return reviewOf(core);
}

/** The closed operation's input: the exact bytes, for one name, tied to one review. */
export interface SessionGrantOperation { domain: string; bytes: Buffer; reviewDigest: string }

/**
 * An owner signer that can approve a short-lived key. The Mac app, the server
 * signer and the OS password store route each implement this. `signSessionGrant`
 * is the closed operation: it must run checkGrantBytesForSigning (or the same
 * rules natively), show the owner the review, and sign only on approval.
 */
export interface OwnerGrantSigner {
  /** The owner public key this signer holds for the name (hex). */
  ownerPublicKey(domain: string): Promise<string>;
  /** Returns the base64 owner signature over op.bytes, or throws SessionGrantRefused. */
  signSessionGrant(op: SessionGrantOperation): Promise<string>;
}

/**
 * Builds the closed operation for a signer whose key this process can use
 * (the OS password store route, test fakes). The owner sees the review built
 * from the bytes, never from what the caller claims.
 */
export function closedGrantOperation(p: {
  now: () => number;
  confirm: (review: SessionGrantReview) => boolean | Promise<boolean>;
  signBytes: (bytes: Buffer) => Uint8Array | Promise<Uint8Array>;
}): (op: SessionGrantOperation) => Promise<string> {
  return async (op) => {
    // Copy first: what is checked, shown and signed is this copy, so a caller
    // that changes its buffer while the owner reads the review changes nothing.
    const bytes = Buffer.from(op.bytes);
    const review = checkGrantBytesForSigning(bytes, p.now(), { domain: op.domain, reviewDigest: op.reviewDigest });
    if ((await p.confirm(review)) !== true) refuse("E_GRANT_DECLINED");
    return Buffer.from(await p.signBytes(Buffer.from(bytes))).toString("base64");
  };
}

/**
 * The owner key as KeyCustodyClient needs it, where every signature goes
 * through the closed operation. It checks the bytes here as well, so a signer
 * that skipped its own check still never sees anything but a grant.
 */
export function signerGrantKey(p: {
  signer: OwnerGrantSigner; domain: string; publicKey: string; reviewDigest: string; now?: () => number;
}): CustodyKey {
  const now = p.now ?? Date.now;
  return {
    publicKey: p.publicKey,
    sign: async (input) => {
      const bytes = Buffer.from(input);
      checkGrantBytesForSigning(bytes, now(), { domain: p.domain, reviewDigest: p.reviewDigest });
      const signature = await p.signer.signSessionGrant({ domain: p.domain, bytes: Buffer.from(bytes), reviewDigest: p.reviewDigest });
      return Buffer.from(signature, "base64");
    },
  };
}

/**
 * The owner approves an agent's request: check and review it, ask the owner's
 * signer to sign the grant through the closed operation, and register it.
 * Nothing is sent to the registry unless the signer signed.
 */
export async function approveSessionKeyGrant(p: {
  domain: string;
  request: SessionKeyRequest;
  signer: OwnerGrantSigner;
  transport?: JoinTransport;
  now?: () => number;
  audience?: string;
}): Promise<{ review: SessionGrantReview; result: SessionKeyResult }> {
  const now = p.now ?? Date.now;
  const review = reviewSessionGrant(p.request, now());
  if (review.agent !== p.domain) refuse("E_GRANT_NAME");
  const publicKey = await p.signer.ownerPublicKey(p.domain);
  const owner = signerGrantKey({ signer: p.signer, domain: p.domain, publicKey, reviewDigest: review.request_digest, now });
  const client = new KeyCustodyClient({ transport: p.transport, now, audience: p.audience });
  const result = await client.approveAndRegisterSessionKey({ domain: p.domain, owner, request: p.request });
  return { review, result };
}

/** What the OS password store route needs to approve a grant (ELU-1259 types, kept structural). */
export interface GrantStore { signSync(account: string, bytes: Buffer): Buffer }
export interface GrantNames { lookup(domain: string): Promise<{ signupId: string; publicKey: string } | null> }

/**
 * The OS password store route as an owner signer (ELU-1259): the command line
 * approves the grant with the stored owner key, after the owner types yes.
 * Only a name adopted through the store on this computer can approve.
 */
export function osStoreGrantSigner(p: {
  store: GrantStore; names: GrantNames; confirm: (review: SessionGrantReview) => boolean | Promise<boolean>; now?: () => number;
}): OwnerGrantSigner {
  const now = p.now ?? Date.now;
  return {
    async ownerPublicKey(domain) {
      const name = await p.names.lookup(domain);
      return name ? name.publicKey : refuse("E_GRANT_NAME");
    },
    async signSessionGrant(op) {
      const name = await p.names.lookup(op.domain);
      if (!name) refuse("E_GRANT_NAME");
      return closedGrantOperation({ now, confirm: p.confirm, signBytes: (bytes) => p.store.signSync(name!.signupId, bytes) })(op);
    },
  };
}

/**
 * The installed signer (Mac app or server signer, ELU-1248's LocalSigner) as
 * an owner signer. The signer runs the closed operation itself, review and
 * Touch ID or typed yes included; this side checks the bytes first.
 */
export function localSignerGrantSigner(signer: {
  binding(identity: string, purpose: "message-v1"): Promise<{ publicKey: string }>;
  signSessionGrant?(op: { domain: string; bytes: string; reviewDigest: string }): Promise<string>;
}): OwnerGrantSigner {
  return {
    async ownerPublicKey(domain) { return (await signer.binding(domain, "message-v1")).publicKey; },
    async signSessionGrant(op) {
      if (typeof signer.signSessionGrant !== "function") refuse("E_GRANT_UNSUPPORTED");
      return signer.signSessionGrant!({ domain: op.domain, bytes: op.bytes.toString("base64"), reviewDigest: op.reviewDigest });
    },
  };
}
