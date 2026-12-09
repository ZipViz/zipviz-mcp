import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto";
import { signFileKeySync, signCanonicalSync } from "../signer/backend.js";
import type { JoinHandle } from "../signer/join-handle.js";
export type JoinSigningKey = KeyObject | JoinHandle;
import { z } from "zod";

export const JOIN_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export const JOIN_DOMAIN = /^[a-z0-9-]{1,20}\.z\.viz$/;
export const JOIN_BODY_MAX_BYTES = 4096;
export const JOIN_SIGNING_DOMAINS = { start: ownerProofFormats.prefixes.start, cancel: ownerProofFormats.prefixes.cancel } as const;
export const JOIN_RUNTIMES = ["claude", "codex", "buzz", "openclaw", "hermes", "other"] as const;
export type Runtime = typeof JOIN_RUNTIMES[number];
/**
 * The one sign-up contract's AskFields: where the sign-up came from and where the signer says
 * the key is held. Reported, never proven. When present they are bound into
 * the proof through bound_digest, the same rule as the registry.
 */
export interface ReportedFields {
  platform: SignUpPlatform;
  platform_ref: PlatformRef;
  custody_reported: CustodyLabel;
}
export const REPORTED_FIELD_NAMES = ["platform", "platform_ref", "custody_reported"] as const;
export interface StartFields {
  name: string;
  owner_email: string;
  runtime: Runtime;
  introduced_by: string | null;
}

import { ownerProofFormats } from "./owner-proof-formats.generated.js";
import {
  SIGN_UP_PLATFORMS, isCustodyLabel, isSignerLabel, type CustodyLabel, type PlatformRef, type SignUpPlatform,
} from "../core/one-sign-up.js";
import { JoinCodecError, canonicalize } from "./owner-proof-formats.js";
export { JoinCodecError, canonicalize } from "./owner-proof-formats.js";
function fail(code = "E_SIGNUP_SHAPE", status = 400): never { throw new JoinCodecError(code, status); }
const ms = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
const audienceSchema = z.string().min(1).max(253);
const signatureSchema = z.object({
  alg: z.literal("Ed25519"), key_id: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  value_base64url: z.string().regex(/^[A-Za-z0-9_-]{86}$/),
}).strict();
const proofSchema = z.object({
  schema_version: z.literal("1.0"), type: z.literal("zipviz.signup.start"),
  signup_id: z.string().regex(JOIN_UUID), public_key: z.string(),
  audience: audienceSchema, issued_at_ms: ms, bound_digest: z.string().regex(/^[0-9a-f]{64}$/),
  signature: signatureSchema,
}).strict();
const requestSchema = z.object({
  proof: proofSchema, name: z.string().max(254), owner_email: z.string(),
  runtime: z.string(), introduced_by: z.string().max(1024).nullable(),
  platform: z.string().optional(), platform_ref: z.object({ kind: z.string(), value: z.string() }).strict().optional(),
  custody_reported: z.string().optional(),
}).strict();
export type StartRequest = Omit<z.infer<typeof requestSchema>, "runtime" | keyof ReportedFields> & { runtime: Runtime } & Partial<ReportedFields>;

const REF_PATTERNS: Readonly<Record<string, RegExp>> = {
  "platform-key": /^[0-9a-f]{64}$/,
  "platform-id": /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/,
};
function reportedValid(value: Partial<Record<keyof ReportedFields, unknown>>): boolean {
  const present = REPORTED_FIELD_NAMES.filter(name => value[name] !== undefined);
  if (present.length === 0) return true;
  if (present.length !== REPORTED_FIELD_NAMES.length) return false;
  const ref = value.platform_ref as Record<string, unknown> | null;
  if (typeof value.platform !== "string" || !(SIGN_UP_PLATFORMS as readonly string[]).includes(value.platform)) return false;
  if (!isCustodyLabel(value.custody_reported)) return false;
  if (!ref || typeof ref !== "object" || Object.keys(ref).sort().join(",") !== "kind,value" || typeof ref.value !== "string") return false;
  if (typeof ref.kind !== "string") return false;
  if (ref.kind === "signer-label") return isSignerLabel(ref.value);
  // Own keys only: a kind such as "toString" must not reach Object.prototype.
  return Object.hasOwn(REF_PATTERNS, ref.kind) && REF_PATTERNS[ref.kind].test(ref.value);
}

export const hash = (input: string | Uint8Array): string => createHash("sha256").update(input).digest("hex");
export function publicKeyHex(key: JoinSigningKey): string {
  if ("signupId" in key) {
    if (!/^[0-9a-f]{64}$/.test(key.publicKey)) fail("E_KEY_INVALID");
    return key.publicKey;
  }
  if (key.asymmetricKeyType !== "ed25519") fail("E_KEY_INVALID");
  const publicKey = key.type === "public" ? key : createPublicKey(key);
  const der = publicKey.export({ format: "der", type: "spki" });
  if (der.length !== 44 || der.subarray(0, 12).toString("hex") !== "302a300506032b6570032100") fail("E_KEY_INVALID");
  return der.subarray(12).toString("hex");
}
export function keyId(publicKey: string): string {
  if (!/^[0-9a-f]{64}$/.test(publicKey)) fail("E_KEY_INVALID");
  return `sha256:${hash(Buffer.from(publicKey, "hex"))}`;
}
export function fingerprint(publicKey: string): string {
  return keyId(publicKey).slice(7, 23).match(/.{4}/g)!.join(" ");
}
export function normalizeEmail(email: string): string {
  if (typeof email !== "string") fail();
  const normalized = email.trim().toLowerCase();
  if (normalized.length < 3 || normalized.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) fail();
  return normalized;
}
export function boundDigest(fields: Pick<StartFields, "owner_email" | "runtime" | "introduced_by"> & Partial<ReportedFields>): string {
  const bound: Record<string, unknown> = { introduced_by: fields.introduced_by, owner_email: normalizeEmail(fields.owner_email), runtime: fields.runtime };
  for (const name of REPORTED_FIELD_NAMES) if (fields[name] !== undefined) bound[name] = fields[name];
  return hash(canonicalize(bound));
}
export function signingBytes(unsigned: Record<string, unknown>, domain: string): Buffer {
  const { signature: _signature, ...object } = unsigned;
  return Buffer.from(`${domain}\0${canonicalize(object)}`, "utf8");
}
function signed(unsigned: Record<string, unknown>, key: JoinSigningKey, domain: string): Record<string, unknown> {
  const publicKey = publicKeyHex(key);
  if ("signupId" in key && unsigned.signup_id !== key.signupId) fail("E_KEY_INVALID");
  const bytes = signingBytes(unsigned, domain);
  const signature = "signupId" in key
    ? signCanonicalSync(key.identity, "join-v1", bytes.toString("utf8"), key.keyId)
    : signFileKeySync(key, bytes);
  return { ...unsigned, signature: { alg: "Ed25519", key_id: keyId(publicKey),
    value_base64url: signature.toString("base64url") } };
}
function bounded(bytes: string): string {
  if (Buffer.byteLength(bytes, "utf8") > JOIN_BODY_MAX_BYTES) fail();
  return bytes;
}
/**
 * Every check makeStart makes before it signs, without a key. Callers that
 * must not create anything on bad input (the os-store route) run this first.
 */
export function checkStart(fields: StartFields, signupId: string, issuedAt: number, audience: string, reported?: ReportedFields): void {
  if (!fields || typeof fields !== "object") fail();
  if (!JOIN_UUID.test(signupId) || !ms.safeParse(issuedAt).success || !audienceSchema.safeParse(audience).success) fail();
  if (typeof fields.name !== "string" || fields.name.length > 254) fail();
  if (!JOIN_RUNTIMES.includes(fields.runtime)) fail("E_RUNTIME");
  if (!(fields.introduced_by === null || (typeof fields.introduced_by === "string" && fields.introduced_by.length <= 1024))) fail();
  if (reported !== undefined && !reportedValid(reported)) fail("E_REPORTED");
  normalizeEmail(fields.owner_email);
}
function startParts(fields: StartFields, signupId: string, publicKey: string, issuedAt: number, audience: string,
  reported?: ReportedFields): { normalized: Record<string, unknown>; unsigned: Record<string, unknown> } {
  checkStart(fields, signupId, issuedAt, audience, reported);
  const normalized = { name: fields.name, owner_email: normalizeEmail(fields.owner_email), runtime: fields.runtime, introduced_by: fields.introduced_by,
    ...(reported === undefined ? {} : { platform: reported.platform,
      platform_ref: { kind: reported.platform_ref.kind, value: reported.platform_ref.value }, custody_reported: reported.custody_reported }) };
  const unsigned = { schema_version: "1.0", type: "zipviz.signup.start", signup_id: signupId,
    public_key: publicKey, audience, issued_at_ms: issuedAt, bound_digest: boundDigest(normalized) };
  return { normalized, unsigned };
}
function cancelUnsigned(signupId: string, nonce: string, issuedAt: number, audience: string): Record<string, unknown> {
  if (!JOIN_UUID.test(signupId) || !JOIN_UUID.test(nonce) || !ms.safeParse(issuedAt).success || !audienceSchema.safeParse(audience).success) fail();
  return { schema_version: "1.0", type: "zipviz.signup.cancel", signup_id: signupId, audience, nonce, issued_at_ms: issuedAt };
}
export function makeStart(fields: StartFields, signupId: string, privateKey: JoinSigningKey, issuedAt: number, audience: string,
  reported?: ReportedFields): string {
  const { normalized, unsigned } = startParts(fields, signupId, publicKeyHex(privateKey), issuedAt, audience, reported);
  const proof = signed(unsigned, privateKey, JOIN_SIGNING_DOMAINS.start);
  return bounded(canonicalize({ ...normalized, proof }));
}
export function makeCancel(signupId: string, nonce: string, privateKey: JoinSigningKey, issuedAt: number, audience: string): string {
  return bounded(canonicalize(signed(cancelUnsigned(signupId, nonce, issuedAt, audience), privateKey, JOIN_SIGNING_DOMAINS.cancel)));
}

/**
 * ELU-1248: a key held by a local signer. This package never sees the private
 * half; `sign` asks the signer for an Ed25519 signature over the given UTF-8
 * bytes and must return 64 bytes. Callers check the result (parseStart does).
 */
export interface SignerHeldKey { publicKey: string; sign(bytes: string): Promise<Buffer> }
async function signedBySigner(unsigned: Record<string, unknown>, key: SignerHeldKey, domain: string): Promise<Record<string, unknown>> {
  if (!/^[0-9a-f]{64}$/.test(key.publicKey)) fail("E_KEY_INVALID");
  const signature = await key.sign(signingBytes(unsigned, domain).toString("utf8"));
  if (!Buffer.isBuffer(signature) || signature.length !== 64) fail("E_KEY_INVALID");
  return { ...unsigned, signature: { alg: "Ed25519", key_id: keyId(key.publicKey), value_base64url: signature.toString("base64url") } };
}
export async function makeStartWithSigner(fields: StartFields, signupId: string, key: SignerHeldKey, issuedAt: number, audience: string,
  reported?: ReportedFields): Promise<string> {
  const { normalized, unsigned } = startParts(fields, signupId, key.publicKey, issuedAt, audience, reported);
  const bytes = bounded(canonicalize({ ...normalized, proof: await signedBySigner(unsigned, key, JOIN_SIGNING_DOMAINS.start) }));
  parseStart(bytes); // Checks the signer's signature before anything is sent.
  return bytes;
}
export async function makeCancelWithSigner(signupId: string, nonce: string, key: SignerHeldKey, issuedAt: number, audience: string): Promise<string> {
  return bounded(canonicalize(await signedBySigner(cancelUnsigned(signupId, nonce, issuedAt, audience), key, JOIN_SIGNING_DOMAINS.cancel)));
}

/** Validates private retained bytes without applying freshness or current name policy. */
export function parseStart(bytes: string): StartRequest {
  if (typeof bytes !== "string") fail();
  bounded(bytes);
  let unknown: unknown;
  try { unknown = JSON.parse(bytes); } catch { fail(); }
  if (canonicalize(unknown) !== bytes) fail(); // Also rejects duplicate JSON members.
  const result = requestSchema.safeParse(unknown);
  if (!result.success) fail();
  const body = result.data;
  if (!/^[0-9a-f]{64}$/.test(body.proof.public_key)) fail("E_KEY_INVALID");
  if (!(JOIN_RUNTIMES as readonly string[]).includes(body.runtime)) fail("E_RUNTIME");
  if (!reportedValid(body)) fail("E_REPORTED");
  normalizeEmail(body.owner_email);
  const request = body as StartRequest;
  const signature = Buffer.from(request.proof.signature.value_base64url, "base64url");
  if (signature.length !== 64 || signature.toString("base64url") !== request.proof.signature.value_base64url) fail();
  if (request.proof.signature.key_id !== keyId(request.proof.public_key)
    || request.proof.bound_digest !== boundDigest(request)) fail("E_SIGNUP_PROOF", 403);
  try {
    const key = createPublicKey({ format: "der", type: "spki", key: Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(request.proof.public_key, "hex"),
    ]) });
    if (!verify(null, signingBytes(request.proof, JOIN_SIGNING_DOMAINS.start), key, signature)) fail("E_SIGNUP_PROOF", 403);
  } catch { fail("E_SIGNUP_PROOF", 403); }
  return request;
}
