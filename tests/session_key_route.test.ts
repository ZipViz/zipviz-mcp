import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createPublicKey, generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";
import { mkdtemp, readdir, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createClientServer } from "../src/server-core.js";
import type { JoinResponse } from "../src/lib/join-client.js";
import { canonicalMessageV1 } from "../src/core/message-v1.js";
import { ONE_SIGN_UP_CONTRACT } from "../src/core/one-sign-up.generated.js";
import { projectVerification } from "../src/core/verification.js";
import {
  grantShape, keyCustodySigningBytes, KEY_CUSTODY_LABELS, liveSessionKeys, possessionBytes, requestSessionKey,
  revokeShape, verifyCustodySignature, type CustodyKey, type SessionKeyRequest,
} from "../src/lib/key-custody.js";
import {
  SESSION_KEYS_FLAG, SESSION_KEY_LABEL, SessionKeyAgent, SessionKeyError, sessionKeysEnabled,
} from "../src/lib/session-key-agent.js";
import {
  approveSessionKeyGrant, checkGrantBytesForSigning, closedGrantOperation, reviewSessionGrant, SessionGrantRefused,
  localSignerGrantSigner, osStoreGrantSigner, signerGrantKey, type OwnerGrantSigner,
} from "../src/lib/session-grant-approval.js";

// Short-lived keys for unattended and hosted agents. The agent makes
// the key locally; only the public request leaves. The owner's signer reviews
// it (agent, uses, end date), asks the owner, and signs the grant with the one
// new closed operation. Everything is off unless ZIPVIZ_SESSION_KEYS=1. A fake
// registry and fake signers stand in; nothing leaves the process.

const DOMAIN = "fixture.z.viz";
const INCARNATION = "0123456789abcdef0123456789abcdef";
const DAY = 86_400_000;
const T0 = 1_793_000_000_000;
const ON = { [SESSION_KEYS_FLAG]: "1" };

const rawPublic = (key: KeyObject) =>
  (createPublicKey(key).export({ type: "spki", format: "der" }) as Buffer).subarray(-32).toString("hex");
const custody = (key: KeyObject): CustodyKey => ({ publicKey: rawPublic(key), sign: (b) => sign(null, Buffer.from(b), key) });

/** A fake registry that follows the registry's key custody rules closely enough for these tests. */
function fakeRegistry(clock: { now: number }) {
  let owner = generateKeyPairSync("ed25519").privateKey;
  let keyEpoch = 3;
  const revision = 7;
  let grants: Array<{ grant: Record<string, unknown>; owner_signature: string; session_signature: string }> = [];
  const requests: Array<{ path: string; method: string; bytes?: string }> = [];
  const card = () => ({ domain: DOMAIN, public_key: rawPublic(owner), incarnation: INCARNATION, revision, key_epoch: keyEpoch,
    session_keys: grants });
  const transport = async (path: string, method: "GET" | "POST", bytes?: string): Promise<JoinResponse> => {
    requests.push({ path, method, bytes });
    if (method === "GET" && path === `/v1/agent/${DOMAIN}`) return { status: 200, body: card() };
    if (method === "POST" && path === `/v1/agent/${DOMAIN}/session-keys`) {
      const body = JSON.parse(bytes ?? "null");
      if (!grantShape(body, DOMAIN)) return { status: 400, body: { code: "E_IDENTITY_SHAPE" } };
      const g = body.grant;
      if (g.key_epoch !== keyEpoch || g.incarnation !== INCARNATION) return { status: 409, body: { code: "E_IDENTITY_CONFLICT" } };
      if (!verifyCustodySignature(rawPublic(owner), body.owner_signature, keyCustodySigningBytes(KEY_CUSTODY_LABELS.grant, g))) {
        return { status: 403, body: { code: "E_IDENTITY_AUTH" } };
      }
      if (!verifyCustodySignature(g.session_public_key, body.session_signature, possessionBytes(g))) {
        return { status: 403, body: { code: "E_IDENTITY_AUTH" } };
      }
      if (clock.now - g.requested_at_ms > DAY) return { status: 401, body: { code: "E_STALE" } };
      grants.push(body);
      return { status: 201, body: { domain: DOMAIN, session_public_key: g.session_public_key, key_epoch: g.key_epoch,
        incarnation: g.incarnation, not_before_ms: g.not_before_ms, expires_at_ms: g.expires_at_ms, request_id: randomUUID() } };
    }
    if (method === "POST" && path === `/v1/agent/${DOMAIN}/session-keys/revoke`) {
      const body = JSON.parse(bytes ?? "null");
      if (!revokeShape(body, DOMAIN)) return { status: 400, body: { code: "E_IDENTITY_SHAPE" } };
      const target = body.request.session_public_key;
      const bytesToCheck = keyCustodySigningBytes(KEY_CUSTODY_LABELS.revoke, body.request);
      if (!verifyCustodySignature(rawPublic(owner), body.signature, bytesToCheck)
        && !verifyCustodySignature(target, body.signature, bytesToCheck)) return { status: 403, body: { code: "E_IDENTITY_AUTH" } };
      grants = grants.filter(e => e.grant.session_public_key !== target);
      return { status: 200, body: { domain: DOMAIN, session_public_key: target, status: "revoked", ended_at_ms: clock.now,
        request_id: randomUUID() } };
    }
    return { status: 404, body: { code: "E_NOT_FOUND" } };
  };
  /** /v1/verify for a message-v1, as the registry answers it (key_kind session; the five 403 codes). */
  const verifyMessage = (message: string, timestamp: string, signature: string): { status: number; body: unknown } => {
    const bytes = Buffer.from(canonicalMessageV1({ from: DOMAIN, message, timestamp }), "utf8");
    const ok = { verified: true, identity: DOMAIN, signing_version: 1, freshness_checked: true, blue_tick: null, reputation: null };
    if (verifyCustodySignature(rawPublic(owner), signature, bytes)) return { status: 200, body: ok };
    for (const key of liveSessionKeys(card(), DOMAIN, clock.now)) {
      if (!verifyCustodySignature(key.publicKey, signature, bytes)) continue;
      if (!key.purposes.includes("message-v1")) return { status: 403, body: { verified: false, error: "x", code: "E_SESSION_KEY_PURPOSE" } };
      return { status: 200, body: { ...ok, key_kind: "session" } };
    }
    return { status: 403, body: { verified: false, error: "session key refused", code: ended } };
  };
  let ended = "E_SESSION_KEY_REVOKED";
  return {
    transport, requests, verifyMessage,
    owner: () => owner,
    ownerKey: () => custody(owner),
    grants: () => grants,
    rotateOwner() { owner = generateKeyPairSync("ed25519").privateKey; keyEpoch += 1; grants = []; ended = "E_SESSION_KEY_EPOCH"; },
    markExpired() { ended = "E_SESSION_KEY_EXPIRED"; },
  };
}

/** A fake owner signer (Mac app or server signer) running the closed grant operation, with a fake Touch ID. */
function fakeOwnerSigner(registry: ReturnType<typeof fakeRegistry>, clock: { now: number }, touchId: () => boolean) {
  const shown: unknown[] = [];
  const signed: Buffer[] = [];
  const messages: string[] = [];
  const operation = closedGrantOperation({
    now: () => clock.now,
    confirm: (review) => { shown.push(review); return touchId(); },
    signBytes: (bytes) => { signed.push(bytes); return sign(null, bytes, registry.owner()); },
  });
  const signer: OwnerGrantSigner = {
    ownerPublicKey: async (domain) => { messages.push(JSON.stringify({ op: "owner-public-key", domain })); return rawPublic(registry.owner()); },
    signSessionGrant: async (op) => {
      messages.push(JSON.stringify({ op: "session-grant", domain: op.domain, bytes: op.bytes.toString("base64"), reviewDigest: op.reviewDigest }));
      return operation(op);
    },
  };
  return { signer, shown, signed, messages };
}

let home: string;
beforeEach(async () => { home = await mkdtemp(join(tmpdir(), "zv-1258-")); });
afterEach(async () => { await rm(home, { recursive: true, force: true }); vi.restoreAllMocks(); });

function setup(opts: { touchId?: () => boolean } = {}) {
  const clock = { now: T0 };
  const registry = fakeRegistry(clock);
  const agent = new SessionKeyAgent({ root: join(home, "session-keys"), transport: registry.transport, now: () => clock.now, env: ON });
  const owner = fakeOwnerSigner(registry, clock, opts.touchId ?? (() => true));
  const approve = (request: SessionKeyRequest) =>
    approveSessionKeyGrant({ domain: DOMAIN, request, signer: owner.signer, transport: registry.transport, now: () => clock.now });
  return { clock, registry, agent, owner, approve };
}

describe("switched off by default", () => {
  it("is off unless the flag is exactly 1", () => {
    expect(sessionKeysEnabled({})).toBe(false);
    expect(sessionKeysEnabled({ [SESSION_KEYS_FLAG]: "true" })).toBe(false);
    expect(sessionKeysEnabled({ [SESSION_KEYS_FLAG]: "1" })).toBe(true);
  });
  it("the agent refuses everything while off and writes nothing", async () => {
    const clock = { now: T0 };
    const registry = fakeRegistry(clock);
    const root = join(home, "session-keys");
    const agent = new SessionKeyAgent({ root, transport: registry.transport, now: () => clock.now, env: {} });
    await expect(agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 7 })).rejects.toMatchObject({ code: "E_SESSION_KEY_OFF" });
    await expect(stat(root)).rejects.toThrow();
    expect(registry.requests).toEqual([]);
  });
  it("the session-key tools are not listed while off, and are listed when on", async () => {
    const names = async (env: Record<string, string>) => {
      const [c, s] = InMemoryTransport.createLinkedPair();
      const client = new Client({ name: "t", version: "0" });
      await Promise.all([createClientServer({ sessionKeys: { env, root: join(home, "sk") } }).connect(s), client.connect(c)]);
      const listed = (await client.listTools()).tools.map(t => t.name);
      await client.close();
      return listed;
    };
    const off = await names({});
    expect(off.filter(n => n.startsWith("zipviz_session_key"))).toEqual([]);
    const on = await names(ON);
    expect(on).toEqual(expect.arrayContaining(["zipviz_session_key_request", "zipviz_session_key_status", "zipviz_session_key_sign"]));
  });
  it("reports the contract's session label, not app-session", () => {
    expect(SESSION_KEY_LABEL).toBe("session");
    const labels = (ONE_SIGN_UP_CONTRACT as unknown as { "x-zipviz": { custody: { labels: Record<string, { maxLifetimeDays?: number; limitedUses?: boolean }> } } })["x-zipviz"].custody.labels;
    expect(labels[SESSION_KEY_LABEL]).toMatchObject({ maxLifetimeDays: 30, limitedUses: true });
  });
});

describe("ask, approve, sign, verify", () => {
  it("verify reports that a short-lived key signed the message", async () => {
    const { agent, approve, registry } = setup();
    const asked = await agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 7 });
    expect(asked.label).toBe("session");
    expect((await agent.status(DOMAIN)).state).toBe("pending");
    await approve(asked.request);
    const status = await agent.status(DOMAIN);
    expect(status).toMatchObject({ state: "active", label: "session", uses: ["message-v1"] });
    expect(status.remaining_ms).toBe(7 * DAY);
    const signed = await agent.signMessage({ domain: DOMAIN, message: "hello", timestamp: "2026-11-01T00:00:00.000Z" });
    const answer = registry.verifyMessage("hello", signed.timestamp, signed.signature);
    expect(projectVerification(DOMAIN, answer.status, answer.body)).toMatchObject({ verified: true, key_kind: "session" });
  });
  it("the key is made locally: only the public request leaves, and the store is owner-only", async () => {
    const { agent, registry } = setup();
    const asked = await agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 1 });
    expect(Object.keys(asked.request).sort()).toEqual(["grant", "session_signature"]);
    expect(registry.requests.every(r => r.method === "GET")).toBe(true);
    const dir = join(home, "session-keys");
    expect((await stat(dir)).mode & 0o777).toBe(0o700);
  });
});

describe("the signer refuses before it signs", () => {
  async function forged(over: { days?: number; purposes?: string[]; requestedAt?: number }) {
    const session = generateKeyPairSync("ed25519").privateKey;
    const at = over.requestedAt ?? T0;
    const request = await requestSessionKey({ domain: DOMAIN, audience: "api.zipviz.ai", incarnation: INCARNATION, keyEpoch: 3,
      purposes: ["message-v1"], notBeforeMs: at, expiresAtMs: at + 7 * DAY, requestedAtMs: at, nonce: randomUUID(),
      session: custody(session) });
    // Edit after signing, then re-sign the possession, as a hostile agent could.
    const g = request.grant as unknown as Record<string, unknown>;
    if (over.days !== undefined) g.expires_at_ms = at + over.days * DAY;
    if (over.purposes !== undefined) g.purposes = over.purposes;
    const session_signature = sign(null, possessionBytes(g), session).toString("base64");
    return { ...request, session_signature } as SessionKeyRequest;
  }
  it.each([
    ["more than 30 days", { days: 31 }, "E_GRANT_TOO_LONG"],
    ["a payment receipt", { purposes: ["payment-v5"] }, "E_GRANT_USES"],
    ["another grant", { purposes: ["session-grant"] }, "E_GRANT_USES"],
    ["a key change", { purposes: ["key-rotate"] }, "E_GRANT_USES"],
  ])("%s is refused and nothing is signed", async (_name, over, code) => {
    const { approve, owner } = setup();
    const request = await forged(over);
    await expect(approve(request)).rejects.toMatchObject({ code });
    expect(owner.signed).toEqual([]);
    expect(owner.shown).toEqual([]);
  });
  it("the signer's own check refuses grant bytes over 30 days even if the client skipped its check", async () => {
    const request = await forged({ days: 31 });
    const bytes = keyCustodySigningBytes(KEY_CUSTODY_LABELS.grant, { ...request.grant, issued_at_ms: T0 });
    expect(() => checkGrantBytesForSigning(bytes, T0, { domain: DOMAIN, reviewDigest: "x" })).toThrow(SessionGrantRefused);
  });
  it("the signer signs grant bytes only: any other label is refused", () => {
    const bytes = Buffer.from(`ZipViz agent-key-rotate v1\0{}`, "utf8");
    expect(() => checkGrantBytesForSigning(bytes, T0, { domain: DOMAIN, reviewDigest: "x" })).toThrow(SessionGrantRefused);
  });
  it("an approval more than 24 hours after the request is refused", async () => {
    const { agent, approve, owner, clock } = setup();
    const asked = await agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 7 });
    clock.now = T0 + DAY + 1;
    await expect(approve(asked.request)).rejects.toMatchObject({ code: "E_GRANT_STALE" });
    expect(owner.signed).toEqual([]);
  });
});

describe("the owner's review (fake Touch ID)", () => {
  it("shows the agent, the uses and the end date before anything is signed", async () => {
    const { agent, approve, owner } = setup();
    const asked = await agent.request({ domain: DOMAIN, uses: ["envelope-v3", "message-v1"], days: 30 });
    await approve(asked.request);
    expect(owner.shown).toHaveLength(1);
    expect(owner.shown[0]).toMatchObject({ agent: DOMAIN, uses: ["envelope-v3", "message-v1"],
      ends_at: new Date(T0 + 30 * DAY).toISOString(), label: "session" });
  });
  it("signs nothing without Touch ID", async () => {
    const { agent, approve, owner, registry } = setup({ touchId: () => false });
    const asked = await agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 7 });
    await expect(approve(asked.request)).rejects.toMatchObject({ code: "E_GRANT_DECLINED" });
    expect(owner.signed).toEqual([]);
    expect(registry.grants()).toEqual([]);
  });
  it("a request changed after the review is refused", async () => {
    const { agent, owner, registry, clock } = setup();
    const asked = await agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 7 });
    const review = reviewSessionGrant(asked.request, clock.now);
    const changed = { ...asked.request, grant: { ...asked.request.grant, expires_at_ms: asked.request.grant.expires_at_ms + DAY } };
    const bytes = keyCustodySigningBytes(KEY_CUSTODY_LABELS.grant, { ...changed.grant, issued_at_ms: clock.now });
    await expect(owner.signer.signSessionGrant({ domain: DOMAIN, bytes, reviewDigest: review.request_digest }))
      .rejects.toMatchObject({ code: "E_GRANT_CHANGED" });
    const key = signerGrantKey({ signer: owner.signer, domain: DOMAIN, publicKey: rawPublic(registry.owner()), reviewDigest: review.request_digest });
    await expect(Promise.resolve().then(() => key.sign(bytes))).rejects.toMatchObject({ code: "E_GRANT_CHANGED" });
    expect(owner.signed).toEqual([]);
  });
});

describe("the short-lived key refuses what it was not given", () => {
  async function active(uses = ["message-v1"], days = 7) {
    const s = setup();
    const asked = await s.agent.request({ domain: DOMAIN, uses, days });
    await s.approve(asked.request);
    return s;
  }
  it.each([
    ["a use it was not given", "envelope-v2"],
    ["a payment receipt", "payment-v5"],
    ["another grant", "session-grant"],
    ["a key change", "key-rotate"],
  ])("%s", async (_name, purpose) => {
    const { agent } = await active();
    await expect(agent.sign(DOMAIN, purpose, "{}")).rejects.toMatchObject({ code: "E_SESSION_KEY_PURPOSE" });
  });
  it("anything dated past its end", async () => {
    const { agent } = await active(["envelope-v2", "message-v1"], 2);
    await expect(agent.sign(DOMAIN, "envelope-v2", "{}", T0 + 3 * DAY)).rejects.toMatchObject({ code: "E_SESSION_KEY_OUTLIVES" });
  });
});

describe("it ends, and never falls back to the owner key", () => {
  const expectEnded = async (s: ReturnType<typeof setup>, code: string) => {
    await expect(s.agent.signMessage({ domain: DOMAIN, message: "m" })).rejects.toMatchObject({ code });
    expect((await s.agent.status(DOMAIN)).state).toBe("ended");
    // A signature made before, checked now, is refused with the same code.
    return code;
  };
  async function signedBefore() {
    const s = setup();
    const asked = await s.agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 7 });
    await s.approve(asked.request);
    const old = await s.agent.signMessage({ domain: DOMAIN, message: "before", timestamp: "2026-11-01T00:00:00.000Z" });
    return { s, old };
  }
  it("after the end time", async () => {
    const { s, old } = await signedBefore();
    s.clock.now = T0 + 7 * DAY;
    s.registry.markExpired();
    await expectEnded(s, "E_SESSION_KEY_EXPIRED");
    const v = s.registry.verifyMessage("before", old.timestamp, old.signature);
    expect(projectVerification(DOMAIN, v.status, v.body)).toEqual({ verified: false, domain: DOMAIN, code: "E_SESSION_KEY_EXPIRED" });
  });
  it("after a revoke", async () => {
    const { s, old } = await signedBefore();
    await s.agent.revoke(DOMAIN);
    await expectEnded(s, "E_SESSION_KEY_REVOKED");
    const v = s.registry.verifyMessage("before", old.timestamp, old.signature);
    expect(projectVerification(DOMAIN, v.status, v.body)).toEqual({ verified: false, domain: DOMAIN, code: "E_SESSION_KEY_REVOKED" });
  });
  it("after an owner key change", async () => {
    const { s, old } = await signedBefore();
    s.registry.rotateOwner();
    await expectEnded(s, "E_SESSION_KEY_EPOCH");
    const v = s.registry.verifyMessage("before", old.timestamp, old.signature);
    expect(projectVerification(DOMAIN, v.status, v.body)).toEqual({ verified: false, domain: DOMAIN, code: "E_SESSION_KEY_EPOCH" });
  });
  it("a registry it cannot read means no signature, not the owner key", async () => {
    const { s } = await signedBefore();
    const broken = new SessionKeyAgent({ root: join(home, "session-keys"), env: ON, now: () => s.clock.now,
      transport: async () => { throw new Error("offline"); } });
    await expect(broken.signMessage({ domain: DOMAIN, message: "m" })).rejects.toMatchObject({ code: "E_SESSION_KEY_UNVERIFIED" });
    expect(s.owner.signed).toHaveLength(1); // the grant only
  });
  it("no renewal: a new key needs the owner again", async () => {
    const { s } = await signedBefore();
    await expect(s.agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 7 })).rejects.toMatchObject({ code: "E_SESSION_KEY_EXISTS" });
    expect(SessionKeyAgent.prototype).not.toHaveProperty("renew");
  });
});

describe("the private half never leaves", () => {
  it("is in no request, signer message, tool output or log", async () => {
    const logs: string[] = [];
    for (const m of ["log", "info", "warn", "error", "debug"] as const) {
      vi.spyOn(console, m).mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(" ")); });
    }
    const stderr = vi.spyOn(process.stderr, "write").mockImplementation((c: unknown) => { logs.push(String(c)); return true; });
    const { agent, approve, owner, registry, clock } = setup();
    const outputs: string[] = [];
    const asked = await agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 7 });
    outputs.push(JSON.stringify(asked));
    await approve(asked.request);
    outputs.push(JSON.stringify(await agent.status(DOMAIN)));
    outputs.push(JSON.stringify(await agent.signMessage({ domain: DOMAIN, message: "m" })));
    try { await agent.sign(DOMAIN, "payment-v5", "{}"); } catch (e) { outputs.push(String(e), JSON.stringify(e)); }
    await agent.revoke(DOMAIN);
    clock.now += 1;
    // The tools too.
    const [c, sv] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "t", version: "0" });
    await Promise.all([createClientServer({ sessionKeys: { env: ON, root: join(home, "session-keys"), transport: registry.transport,
      now: () => clock.now } }).connect(sv), client.connect(c)]);
    for (const [name, args] of [["zipviz_session_key_status", { viz_domain: DOMAIN }],
      ["zipviz_session_key_sign", { viz_domain: DOMAIN, message: "m" }]] as const) {
      outputs.push(JSON.stringify(await client.callTool({ name, arguments: args })));
    }
    await client.close();
    stderr.mockRestore();

    const dir = join(home, "session-keys", "pending");
    const keyFiles = (await readdir(dir)).filter(f => f.endsWith(".key"));
    expect(keyFiles.length).toBeGreaterThan(0);
    const secrets: string[] = [];
    for (const f of keyFiles) {
      const pem = await readFile(join(dir, f), "utf8");
      const der = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64");
      const seed = der.subarray(-32);
      secrets.push(pem.replace(/-----[^-]+-----|\s/g, ""), seed.toString("hex"), seed.toString("base64"),
        seed.toString("base64url"), der.toString("hex"));
    }
    const haystack = [...registry.requests.map(r => r.bytes ?? ""), ...owner.messages, ...outputs, ...logs].join("\n");
    for (const s of secrets) expect(haystack).not.toContain(s);
  });
});

describe("the other owner signers", () => {
  it("OS password store route: the command line approves with the stored key after a typed yes", async () => {
    const { agent, registry, clock } = setup();
    const asked = await agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 3 });
    const signedWith: string[] = [];
    const reviews: unknown[] = [];
    const store = { signSync: (account: string, bytes: Buffer) => { signedWith.push(account); return sign(null, bytes, registry.owner()); } };
    const names = { lookup: async (d: string) => d === DOMAIN ? { signupId: "3c9a7b1e-5d2f-4a6b-8c1d-2e3f4a5b6c7d", publicKey: rawPublic(registry.owner()) } : null };
    const declined = osStoreGrantSigner({ store, names, confirm: () => false, now: () => clock.now });
    await expect(approveSessionKeyGrant({ domain: DOMAIN, request: asked.request, signer: declined, transport: registry.transport,
      now: () => clock.now })).rejects.toMatchObject({ code: "E_GRANT_DECLINED" });
    expect(signedWith).toEqual([]);
    const yes = osStoreGrantSigner({ store, names, confirm: (r) => { reviews.push(r); return true; }, now: () => clock.now });
    await approveSessionKeyGrant({ domain: DOMAIN, request: asked.request, signer: yes, transport: registry.transport, now: () => clock.now });
    expect(signedWith).toEqual(["3c9a7b1e-5d2f-4a6b-8c1d-2e3f4a5b6c7d"]);
    expect(reviews[0]).toMatchObject({ agent: DOMAIN, uses: ["message-v1"], label: "session" });
    expect((await agent.status(DOMAIN)).state).toBe("active");
  });
  it("OS password store route: a name not adopted through the store cannot approve", async () => {
    const { agent, registry, clock } = setup();
    const asked = await agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 3 });
    const signer = osStoreGrantSigner({ store: { signSync: () => { throw new Error("must not sign"); } },
      names: { lookup: async () => null }, confirm: () => true, now: () => clock.now });
    await expect(approveSessionKeyGrant({ domain: DOMAIN, request: asked.request, signer, transport: registry.transport,
      now: () => clock.now })).rejects.toMatchObject({ code: "E_GRANT_NAME" });
  });
  it("an installed signer without the grant operation refuses plainly", async () => {
    const { agent, registry, clock } = setup();
    const asked = await agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 3 });
    const signer = localSignerGrantSigner({ binding: async () => ({ publicKey: rawPublic(registry.owner()) }) });
    await expect(approveSessionKeyGrant({ domain: DOMAIN, request: asked.request, signer, transport: registry.transport,
      now: () => clock.now })).rejects.toMatchObject({ code: "E_GRANT_UNSUPPORTED" });
    expect(registry.grants()).toEqual([]);
  });
});

describe("signed times, review bytes and asking again", () => {
  async function active(days = 7) {
    const s = setup();
    const asked = await s.agent.request({ domain: DOMAIN, uses: ["message-v1"], days });
    await s.approve(asked.request);
    return s;
  }
  it("signMessage refuses a timestamp at or after the key's end", async () => {
    const { agent } = await active(7);
    await expect(agent.signMessage({ domain: DOMAIN, message: "m", timestamp: "2099-01-01T00:00:00.000Z" }))
      .rejects.toMatchObject({ code: "E_SESSION_KEY_OUTLIVES" });
    await expect(agent.signMessage({ domain: DOMAIN, message: "m", timestamp: new Date(T0 + 7 * DAY).toISOString() }))
      .rejects.toMatchObject({ code: "E_SESSION_KEY_OUTLIVES" });
  });
  it("signMessage refuses a timestamp before the key's start", async () => {
    const { agent } = await active();
    await expect(agent.signMessage({ domain: DOMAIN, message: "m", timestamp: new Date(T0 - 1).toISOString() }))
      .rejects.toMatchObject({ code: "E_SESSION_KEY_NOT_YET_VALID" });
  });
  it.each(["yesterday", "2026-11-01", "2026-11-01T00:00:00+10:00", "2026-02-30T00:00:00.000Z", ""])("signMessage refuses the timestamp %j", async (timestamp) => {
    const { agent } = await active();
    await expect(agent.signMessage({ domain: DOMAIN, message: "m", timestamp })).rejects.toMatchObject({ code: "E_SESSION_KEY_INPUT" });
  });
  it("signMessage still signs a timestamp inside the window", async () => {
    const { agent } = await active();
    const t = new Date(T0 + DAY).toISOString();
    await expect(agent.signMessage({ domain: DOMAIN, message: "m", timestamp: t })).resolves.toMatchObject({ timestamp: t });
  });
  it("zipviz_session_key_sign refuses a timestamp past the key's end", async () => {
    const s = await active(2);
    const [c, sv] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "t", version: "0" });
    await Promise.all([createClientServer({ sessionKeys: { env: ON, root: join(home, "session-keys"), transport: s.registry.transport,
      now: () => s.clock.now } }).connect(sv), client.connect(c)]);
    const out = await client.callTool({ name: "zipviz_session_key_sign",
      arguments: { viz_domain: DOMAIN, message: "m", timestamp: "2099-01-01T00:00:00.000Z" } }) as { isError?: boolean; content: Array<{ text: string }> };
    await client.close();
    expect(out.isError).toBe(true);
    expect(JSON.parse(out.content[0].text).code).toBe("E_SESSION_KEY_OUTLIVES");
  });
  it("note: the closed operation signs the bytes it checked, even if the caller's buffer changes during the review", async () => {
    const owner = generateKeyPairSync("ed25519").privateKey;
    const { agent, registry } = setup();
    const asked = await agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 3 });
    const review = reviewSessionGrant(asked.request, T0);
    const bytes = keyCustodySigningBytes(KEY_CUSTODY_LABELS.grant, { ...asked.request.grant, issued_at_ms: T0 });
    const original = Buffer.from(bytes);
    let signedBytes: Buffer | undefined;
    const op = { domain: DOMAIN, bytes, reviewDigest: review.request_digest };
    await closedGrantOperation({ now: () => T0, confirm: () => { op.bytes.fill(0x41); return true; },
      signBytes: (b) => { signedBytes = Buffer.from(b); return sign(null, b, owner); } })(op);
    expect(signedBytes?.equals(original)).toBe(true);
    void registry;
  });
  it("note: after the owner revokes a key, the agent can ask for a new one without waiting 24 hours", async () => {
    const s = await active();
    const live = (await s.agent.status(DOMAIN));
    expect(live.state).toBe("active");
    // The owner revokes from their signer (registry side here).
    const sessionHex = (s.registry.grants()[0].grant.session_public_key as string);
    const revoke = { audience: "api.zipviz.ai", domain: DOMAIN, incarnation: INCARNATION, issued_at_ms: T0, key_epoch: 3,
      nonce: randomUUID(), schema_version: "1.0", session_public_key: sessionHex, type: "zipviz.session_key.revoke" };
    await s.registry.transport(`/v1/agent/${DOMAIN}/session-keys/revoke`, "POST", JSON.stringify({ request: revoke,
      signature: sign(null, keyCustodySigningBytes(KEY_CUSTODY_LABELS.revoke, revoke), s.registry.owner()).toString("base64") }));
    expect(s.registry.grants()).toEqual([]);
    s.clock.now = T0 + 60_000;
    await expect(s.agent.request({ domain: DOMAIN, uses: ["message-v1"], days: 1 })).resolves.toMatchObject({ label: "session" });
  });
});
