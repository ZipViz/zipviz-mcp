// ELU-1252: Buzz Link publishes the co-signed proof through the signer.
//
// The plugin side holds no key and does no cryptography. It reads the fixed
// statement from the registry, asks the Buzz agent to sign its own half with
// its own Buzz key (Buzz's client.publish), and hands that public event to the
// signer. The signer rereads the statement, checks both halves again, shows it
// for review and Touch ID, signs the .viz half and submits both.
//
// Every check below runs before any signature is asked for. The format is the
// registry's (ELU-684/ELU-724, zipviz-api docs/nostr-link-flow.md); nothing here
// changes it.
import { NOSTR_LINK_CONTRACT as C } from "./nostr-link.generated.js";
import { isAgentSubject, type AgentSubject, type CoreHostRequest, type CoreHostResponse } from "./ports.js";
import { createOwnerSetup, OWNER_PROCESS_ENV, selectSignerArtifact, type OwnerSetupHost, type SetupArtifact } from "./owner-setup.js";

export type NostrLinkPurpose = (typeof C.purposes)[number];
export type NostrLinkRefusal = (typeof C.refusals)[number];
export type NostrLinkErrorCode = NostrLinkRefusal | "E_SIGNER_UNAVAILABLE" | "E_CANCELLED" | "E_INELIGIBLE" | "E_UNLINKED" | "E_REGISTRY";
export class NostrLinkError extends Error {
  constructor(readonly code: NostrLinkErrorCode, readonly registryCode?: string) { super(code); }
}
export type NostrEventTemplate = Readonly<{ kind: number; tags: readonly (readonly string[])[]; content: string }>;
export type NostrEvent = Readonly<{
  id: string; pubkey: string; created_at: number; kind: number; tags: readonly (readonly string[])[]; content: string; sig: string;
}>;
export type LinkChallenge = Readonly<{
  v: string; purpose: NostrLinkPurpose; statement: string; domain: string; ed25519_key: string; nostr_pubkey: string;
  incarnation: string; revision: number; generation: number; issued_at: number; expires_at: number;
  nostr_event_template: NostrEventTemplate;
}>;
export type LinkExpectation = Readonly<{ purpose: NostrLinkPurpose; domain: string; ed25519Key: string; nostrPubkey: string }>;
export type NostrLinkResult = Readonly<{
  v: 1; purpose: NostrLinkPurpose; domain: string; nostr_pubkey: string; generation: number; status: "active" | "revoked";
}>;

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
// The registry's own patterns (zipviz-api src/nostr/link-authority.js).
const DOMAIN = /^[a-z0-9][a-z0-9-]{0,19}\.(?:[a-z0-9][a-z0-9-]{0,19}\.)?viz$/;
const INCARNATION = /^[\x21-\x39\x3b-\x7e]{1,128}$/;
// Every string in a link event must equal the template's, which is printable
// ASCII without quote or backslash, so the NIP-01 serialization needs no escaping.
const PLAIN = /^[\x20\x21\x23-\x5b\x5d-\x7e]*$/;

const refuse = (code: NostrLinkErrorCode, registryCode?: string): never => { throw new NostrLinkError(code, registryCode); };
const record = (value: unknown): value is Record<string, unknown> => !!value && typeof value === "object" && !Array.isArray(value);
const exactKeys = (value: Record<string, unknown>, keys: readonly string[]) =>
  Object.keys(value).length === keys.length && keys.every(key => Object.prototype.hasOwnProperty.call(value, key));
const epoch = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) > 0;
const count = (value: unknown, min: number): value is number => Number.isSafeInteger(value) && (value as number) >= min;
const isTags = (value: unknown): value is string[][] => Array.isArray(value) && value.length <= 16 &&
  value.every(tag => Array.isArray(tag) && tag.length <= 8 && tag.every(item => typeof item === "string" && item.length <= 256));
const sameTags = (a: readonly (readonly string[])[], b: readonly (readonly string[])[]) =>
  a.length === b.length && a.every((tag, i) => tag.length === b[i].length && tag.every((item, j) => item === b[i][j]));
const bytes = (text: string) => new TextEncoder().encode(text).byteLength;

/** The 13-field signing bytes, exactly as the registry builds them. */
export function linkStatement(f: Pick<LinkChallenge, "purpose" | "domain" | "ed25519_key" | "nostr_pubkey" | "incarnation" | "revision" | "generation" | "issued_at" | "expires_at">): string {
  return [C.version, f.purpose, C.audience, f.domain, f.ed25519_key, f.nostr_pubkey, f.incarnation,
    String(f.revision), String(f.generation), String(f.issued_at), String(f.expires_at)].join(":");
}
/** What the Buzz agent signs: kind 30388, tags d, p, v only, content = statement. */
export function linkEventTemplate(c: Pick<LinkChallenge, "domain" | "nostr_pubkey" | "statement">): NostrEventTemplate {
  return { kind: C.kind, tags: [["d", c.domain], ["p", c.nostr_pubkey], ["v", C.version]], content: c.statement };
}
/** NIP-01 id input. Text building only; the caller hashes it if it can. */
export function nostrEventSerialization(event: Pick<NostrEvent, "pubkey" | "created_at" | "kind" | "tags" | "content">): string {
  return JSON.stringify([0, event.pubkey, event.created_at, event.kind, event.tags, event.content]);
}

/** Registry statement checks. Order fixes which code a mixed fault reports. */
export function checkLinkChallenge(value: unknown, expected: LinkExpectation, nowMs: number): LinkChallenge {
  if (!record(value) || !exactKeys(value, C.challengeKeys) || value.v !== C.version ||
      typeof value.purpose !== "string" || !(C.purposes as readonly string[]).includes(value.purpose) ||
      typeof value.statement !== "string" || value.statement.length > 1024 ||
      typeof value.domain !== "string" || !DOMAIN.test(value.domain) ||
      typeof value.ed25519_key !== "string" || !HEX64.test(value.ed25519_key) ||
      typeof value.nostr_pubkey !== "string" || !HEX64.test(value.nostr_pubkey) ||
      typeof value.incarnation !== "string" || !INCARNATION.test(value.incarnation) ||
      !count(value.revision, 0) || !count(value.generation, 1) || !epoch(value.issued_at) || !epoch(value.expires_at)) return refuse("E_LINK_SHAPE");
  const template = value.nostr_event_template;
  if (!record(template) || !exactKeys(template, ["kind", "tags", "content"]) || !Number.isSafeInteger(template.kind) ||
      !isTags(template.tags) || typeof template.content !== "string") return refuse("E_LINK_SHAPE");
  const c = value as unknown as LinkChallenge;
  if (c.ed25519_key === expected.nostrPubkey || c.nostr_pubkey === expected.ed25519Key || c.ed25519_key === c.nostr_pubkey) return refuse("E_LINK_SWAPPED");
  if (c.nostr_pubkey !== expected.nostrPubkey) return refuse("E_LINK_WRONG_AGENT");
  if (c.domain !== expected.domain || c.ed25519_key !== expected.ed25519Key) return refuse("E_LINK_WRONG_IDENTITY");
  if (c.purpose !== expected.purpose || c.statement !== linkStatement(c)) return refuse("E_LINK_STATEMENT");
  const want = linkEventTemplate(c);
  if (template.kind !== want.kind || !sameTags(template.tags as string[][], want.tags) || template.content !== want.content) return refuse("E_LINK_STATEMENT");
  if (c.expires_at <= c.issued_at || c.expires_at - c.issued_at > C.maxWindowMs ||
      c.issued_at > nowMs + C.maxEventSkewSeconds * 1000 || c.expires_at <= nowMs) return refuse("E_LINK_EXPIRED");
  return Object.freeze({ ...c, nostr_event_template: Object.freeze(want) });
}

/** Signer side. The registry mints a new issued_at on every read and never
 * stores a challenge, so the signer rereads the current values (fresh, already
 * checked) and binds them to the exact statement the agent signed: same purpose,
 * name, both keys, incarnation, revision and generation, inside its own window. */
export function bindSignedStatement(fresh: LinkChallenge, statement: string, nowMs: number): LinkChallenge {
  if (typeof statement !== "string" || statement.length > 1024) return refuse("E_LINK_STATEMENT");
  const parts = statement.split(":");
  if (parts.length !== 13) return refuse("E_LINK_STATEMENT");
  const decimal = (text: string) => /^(?:0|[1-9][0-9]*)$/.test(text) && Number.isSafeInteger(Number(text)) ? Number(text) : -1;
  const issued_at = decimal(parts[11]), expires_at = decimal(parts[12]);
  const bound = { ...fresh, issued_at, expires_at };
  if (issued_at < 1 || expires_at < 1 || linkStatement(bound) !== statement) return refuse("E_LINK_STATEMENT");
  if (expires_at <= issued_at || expires_at - issued_at > C.maxWindowMs ||
      issued_at > nowMs + C.maxEventSkewSeconds * 1000 || expires_at <= nowMs) return refuse("E_LINK_EXPIRED");
  return Object.freeze({ ...bound, statement, nostr_event_template: Object.freeze(linkEventTemplate({ ...bound, statement })) });
}

/** The agent's half. Null is allowed only for a revoke. The plugin passes no
 * eventId (it does no hashing); the signer passes SHA-256 and checks the id. */
export function checkAgentEvent(value: unknown, challenge: LinkChallenge, nowMs: number, eventId?: (event: NostrEvent) => string): NostrEvent | null {
  if (value === null || value === undefined) return challenge.purpose === "revoke" ? null : refuse("E_LINK_ONE_SIDED");
  if (!record(value) || !exactKeys(value, C.eventKeys) ||
      typeof value.id !== "string" || !HEX64.test(value.id) || typeof value.pubkey !== "string" || !HEX64.test(value.pubkey) ||
      typeof value.sig !== "string" || !HEX128.test(value.sig) || !count(value.created_at, 0) || !Number.isSafeInteger(value.kind) ||
      !isTags(value.tags) || typeof value.content !== "string" || !PLAIN.test(value.content) ||
      !value.tags.every(tag => tag.every(item => PLAIN.test(item)))) return refuse("E_LINK_EVENT");
  const event = value as unknown as NostrEvent;
  if (event.pubkey === challenge.ed25519_key) return refuse("E_LINK_SWAPPED");
  if (event.pubkey !== challenge.nostr_pubkey) return refuse("E_LINK_WRONG_AGENT");
  const want = challenge.nostr_event_template;
  if (event.kind !== want.kind || !sameTags(event.tags, want.tags) || event.content !== challenge.statement) return refuse("E_LINK_STATEMENT");
  const skew = C.maxEventSkewSeconds;
  if (event.created_at < Math.floor(challenge.issued_at / 1000) - skew || event.created_at > Math.ceil(challenge.expires_at / 1000) ||
      event.created_at > Math.floor(nowMs / 1000) + skew) return refuse("E_LINK_EXPIRED");
  if (eventId && eventId(event) !== event.id) return refuse("E_LINK_EVENT");
  return Object.freeze({ id: event.id, pubkey: event.pubkey, created_at: event.created_at, kind: event.kind,
    tags: event.tags.map(tag => [...tag]), content: event.content, sig: event.sig });
}

/** Public routing data for the signer. Carries no key and grants nothing. */
export function nostrLinkArguments(input: { purpose: NostrLinkPurpose; subject: AgentSubject; domain: string; event: NostrEvent | null }): readonly string[] {
  const request = { v: C.signer.requestVersion, purpose: input.purpose, subject: { ...input.subject }, domain: input.domain, nostr_event: input.event };
  const text = JSON.stringify(request);
  if (bytes(text) > C.signer.maxRequestBytes) refuse("E_LINK_SHAPE");
  let binary = "";
  for (const byte of new TextEncoder().encode(text)) binary += String.fromCharCode(byte);
  const encoded = btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return Object.freeze([C.signer.argument, encoded]);
}

/** Bounded public display data from the signer, never authority. */
export function parseNostrLinkResult(text: string, expected: { purpose: NostrLinkPurpose; domain: string; nostrPubkey: string }): NostrLinkResult {
  let value: unknown;
  try { value = JSON.parse(text); } catch { return refuse("E_SIGNER_UNAVAILABLE"); }
  if (!record(value) || !exactKeys(value, C.signer.resultKeys) || value.v !== 1 || value.purpose !== expected.purpose ||
      value.domain !== expected.domain || value.nostr_pubkey !== expected.nostrPubkey || !count(value.generation, 1) ||
      value.status !== (expected.purpose === "link" ? "active" : "revoked")) return refuse("E_SIGNER_UNAVAILABLE");
  return Object.freeze({ v: 1, purpose: expected.purpose, domain: expected.domain, nostr_pubkey: expected.nostrPubkey,
    generation: value.generation as number, status: value.status as "active" | "revoked" });
}

export type NostrLinkHost = OwnerSetupHost & Readonly<{ request(input: CoreHostRequest): Promise<CoreHostResponse> }>;

/** The whole Link (or revoke) from the plugin's side. */
export async function runNostrLink(input: {
  host: NostrLinkHost; artifacts: readonly SetupArtifact[]; subject: AgentSubject; purpose: NostrLinkPurpose;
  /** Buzz's client.publish: signs as the agent with its own key and posts it. */
  publish: ((template: NostrEventTemplate) => Promise<unknown>) | undefined;
  revalidate: () => boolean | Promise<boolean>; signal?: AbortSignal; now?: () => number;
}): Promise<NostrLinkResult> {
  const now = input.now ?? (() => Date.now());
  const purpose = input.purpose;
  if (!(C.purposes as readonly string[]).includes(purpose)) refuse("E_LINK_SHAPE");
  if (typeof input.publish !== "function") refuse("E_LINK_ONE_SIDED");
  const subject = input.subject;
  if (!isAgentSubject(subject) || subject.platformId !== "buzz") refuse("E_INELIGIBLE");
  if (!HEX64.test(subject.platformAgentRef)) refuse("E_LINK_WRONG_AGENT");
  const eligible = async () => {
    if (input.signal?.aborted) refuse("E_CANCELLED");
    let ok = false;
    try { ok = await input.revalidate(); } catch { ok = false; }
    if (input.signal?.aborted) refuse("E_CANCELLED");
    if (!ok) refuse("E_INELIGIBLE");
  };

  // 1. The signer's public link for this agent: which .viz name and key sign the other half.
  await eligible();
  const installation = await selectSignerArtifact(input.host, input.artifacts, { signal: input.signal, revalidate: input.revalidate });
  if (installation.state !== "ready") refuse("E_SIGNER_UNAVAILABLE");
  const setup = createOwnerSetup({ host: input.host, artifacts: input.artifacts, subject, revalidate: input.revalidate });
  let status;
  try { status = await setup.check(); } finally { setup.dispose(); }
  if (status.state === "uninitialized" || status.state === "unlinked") refuse("E_UNLINKED");
  if (status.state !== "linked") refuse(status.state === "ineligible" || status.state === "cancelled" ? "E_INELIGIBLE" : "E_SIGNER_UNAVAILABLE");
  const link = (status as Extract<typeof status, { state: "linked" }>).link;
  const expected: LinkExpectation = { purpose, domain: link.viz_domain, ed25519Key: link.publicKey, nostrPubkey: subject.platformAgentRef };

  // 2. The fixed statement, from the registry. Checked before anyone signs.
  await eligible();
  const path = `/v1/agent/${expected.domain}/links/nostr/${expected.nostrPubkey}/challenge?purpose=${purpose}`;
  const response = await input.host.request({ url: "https://api.zipviz.ai" + path, method: "GET", headers: { Accept: "application/json" }, timeoutMs: 10000 });
  if (response.status !== 200) {
    let code: string | undefined;
    try { const body = JSON.parse(response.body); if (typeof body?.code === "string" && /^E_[A-Z0-9_]{1,64}$/.test(body.code)) code = body.code; } catch { /* no code */ }
    refuse("E_REGISTRY", code);
  }
  if (typeof response.body !== "string" || bytes(response.body) > C.maxChallengeBytes) refuse("E_LINK_SHAPE");
  let parsed: unknown;
  try { parsed = JSON.parse(response.body); } catch { refuse("E_LINK_SHAPE"); }
  const challenge = checkLinkChallenge(parsed, expected, now());

  // 3. The agent's half, signed by Buzz with the agent's own key.
  await eligible();
  const event = checkAgentEvent(await input.publish!(linkEventTemplate(challenge)), challenge, now());
  if (challenge.expires_at <= now()) refuse("E_LINK_EXPIRED");

  // 4. The signer rereads the statement, rechecks both halves, asks for review and Touch ID, and submits.
  await eligible();
  const args = nostrLinkArguments({ purpose, subject, domain: expected.domain, event });
  const again = await selectSignerArtifact(input.host, input.artifacts, { signal: input.signal, revalidate: input.revalidate });
  if (again.state !== "ready" || !input.host.spawn) refuse("E_SIGNER_UNAVAILABLE");
  let output = "", overflow = false;
  let child: Awaited<ReturnType<NonNullable<NostrLinkHost["spawn"]>>> | undefined;
  child = await input.host.spawn!((again as Extract<typeof again, { state: "ready" }>).artifact.id, {
    args, env: OWNER_PROCESS_ENV,
    onStdout(chunk) {
      if (overflow) return;
      if (typeof chunk !== "string" || bytes(output + chunk) > C.signer.maxResultBytes) { overflow = true; void child?.kill().catch(() => {}); return; }
      output += chunk;
    },
  });
  const running = child;
  const code = await new Promise<number | null>((resolve, reject) => {
    // The owner's review can take a while, but never past the statement's own expiry.
    const timer = setTimeout(() => { void running.kill().catch(() => {}); reject(new NostrLinkError("E_LINK_EXPIRED")); },
      Math.max(0, challenge.expires_at - now()) + 15000);
    const abort = () => { clearTimeout(timer); void running.kill().catch(() => {}); reject(new NostrLinkError("E_CANCELLED")); };
    input.signal?.addEventListener("abort", abort, { once: true });
    running.exited.then(value => { clearTimeout(timer); input.signal?.removeEventListener("abort", abort); resolve(value); },
      () => { clearTimeout(timer); input.signal?.removeEventListener("abort", abort); reject(new NostrLinkError("E_SIGNER_UNAVAILABLE")); });
  });
  if (code !== 0 || overflow) refuse("E_SIGNER_UNAVAILABLE");
  return parseNostrLinkResult(output.trim(), { purpose, domain: expected.domain, nostrPubkey: expected.nostrPubkey });
}
