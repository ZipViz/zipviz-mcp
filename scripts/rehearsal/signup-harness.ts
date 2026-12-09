// Test-only sign-up rehearsal harness. Never imported by the package or the signer.
//
// scripts/signup-rehearsal.mjs bundles this file into a temporary folder and runs
// one route per child process, with HOME set to a fresh, empty sandbox. Each route
// drives the real MCP join and signing tools (createClientServer) against:
//   - a fake registry, in this process, that checks each signed start and is told
//     when the owner approves (nothing leaves the machine);
//   - a signer stand-in in its own process (scripts/rehearsal/signup-signer-double.mjs),
//     or a fake Linux keyring for the OS password store route.
// The route switches are passed to createClientServer directly. The environment
// switches stay off.
//
// Names: the join tools accept only the registry's sign-up zone (.z.viz), so the
// rehearsal uses synthetic rh-<base>-<random>.z.viz names. They are never registered.
//
// Registry: the fake listens on the loopback address only, and every request goes
// through assertLoopbackRegistry first. Anything else aborts before it is sent.
//
// Output: one JSON line of public data on stdout. The encodings of each private
// key made during the run go to file descriptor 3, for the log search only.
import { spawn, type ChildProcess } from "node:child_process";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { createHash, createPrivateKey, createPublicKey, randomBytes, randomUUID, verify } from "node:crypto";
import { writeSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createClientServer } from "../../src/server-core.js";
import type { JoinResponse } from "../../src/lib/join-client.js";
import { canonicalize, parseStart } from "../../src/lib/join-codec.js";
import { ownerProofFormats } from "../../src/lib/owner-proof-formats.generated.js";
import { canonicalMessageV1 } from "../../src/core/message-v1.js";
import { LINUX_SECRET_TOOL, OsStore, OS_STORE_ROUTE_FLAG, type StoreCall, type ToolResult } from "../../src/os-store.js";
import { SIGNER_ROUTE_FLAG, type LocalSigner, type SignerPurpose } from "../../src/signer/local-signer.js";
import { grantShape, keyCustodySigningBytes, KEY_CUSTODY_LABELS, liveSessionKeys, possessionBytes, verifyCustodySignature } from "../../src/lib/key-custody.js";
import { SESSION_KEYS_FLAG, type SessionKeyAgentOptions } from "../../src/lib/session-key-agent.js";
import { approveSessionKeyGrant, osStoreGrantSigner } from "../../src/lib/session-grant-approval.js";
import { OsStoreNames } from "../../src/lib/os-store-names.js";
import { bindSignedStatement, checkAgentEvent, checkLinkChallenge, linkStatement, nostrEventSerialization, runNostrLink,
  type NostrEvent } from "../../src/core/nostr-link.js";
import { readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import type { SignUpRouteOptions } from "../../src/lib/signup-route.js";
import { assertLoopbackRegistry, loopbackTarget, syntheticName } from "./loopback-guard.js";

export { canonicalMessageV1, liveSessionKeys, nostrEventSerialization };

/** Synthetic owner address. The log search proves it never reaches a record or log. */
export const OWNER_EMAIL = "owner@rehearsal.example";
export const MESSAGE = "Sign-up rehearsal on a test identity.\nExact bytes: café 🧪";
export const SCRIPTED_ROUTES = ["server-signer-mcp", "mac-signer", "os-store-linux", "fresh-start", "no-signer", "short-lived-key", "buzz-link"] as const;
type RouteId = (typeof SCRIPTED_ROUTES)[number];

const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const REGISTRY_ORIGIN = "https://api.zipviz.ai";
const publicFromHex = (hex: string) => createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(hex, "hex")]), format: "der", type: "spki" });
const reportCanary = (values: string[]) => writeSync(3, JSON.stringify({ canary: values }) + "\n");
const DAY = 86_400_000;
/** One clock for the fake registry and the short-lived key tools, so the rehearsal can move past a key's end. */
const clock = { offset: 0, now: () => Date.now() + clock.offset };
const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");
const LINK_V = "zipviz:identity-link:v2";

/** A fake registry with any number of sign-ups. The owner approves by calling approve(). */
function fakeRegistry() {
  type Entry = { publicKey: string; domain: string; incarnation: string; approved: boolean; body: Record<string, unknown>;
    sessionKeys: Array<Record<string, unknown>> };
  // Buzz Link state, following the registry's link rules: both halves to link, generations only go up.
  const consumed = new Map<string, number>();
  const live = new Map<string, { generation: number; status: "active" | "revoked" }>();
  const evidence: string[] = [];
  const held = new Map<string, Entry>();
  const requests: Array<{ path: string; method: string }> = [];
  const subjectOf = (domain: string, incarnation: string) => `sub1_${createHash("sha256").update(Buffer.from(
    `${ownerProofFormats.subjectIDPrefix}\0${canonicalize({ registry_origin: REGISTRY_ORIGIN, domain, incarnation })}`, "utf8"))
    .digest().toString("base64url")}`;
  const byDomain = (domain: string) => [...held.values()].find(e => e.domain === domain && e.approved);
  const handle = (path: string, method: string, bytes?: string): JoinResponse => {
    // Paths and methods only: request bodies carry the owner's address and are never kept in a log.
    requests.push({ path, method });
    const now = clock.now();
    if (method === "POST" && path === "/v1/signup/start") {
      const request = parseStart(bytes!);
      const body = JSON.parse(bytes!) as Record<string, unknown>;
      const id = request.proof.signup_id;
      const domain = `${String((body as { name?: unknown }).name)}.z.viz`;
      held.set(id, { publicKey: request.proof.public_key, domain, incarnation: randomBytes(16).toString("hex"), approved: false, body, sessionKeys: [] });
      return { status: 201, body: { schema_version: "1.0", signup_id: id, state: "pending", proposed_domain: domain, user_code: "BCDF-GHJK",
        approval_url: "https://zipviz.ai/approve/BCDF-GHJK", expires_at_ms: now + 600_000, poll_interval_ms: 5000 } };
    }
    const signup = /^\/v1\/signup\/([0-9a-f-]{36})$/.exec(path);
    if (method === "GET" && signup) {
      const entry = held.get(signup[1]!);
      if (!entry) return { status: 404, body: { code: "E_SIGNUP_NOT_FOUND" } };
      return { status: 200, body: entry.approved
        ? { schema_version: "1.0", signup_id: signup[1], state: "live", domain: entry.domain, public_key: entry.publicKey,
          incarnation: entry.incarnation, subject_agent_id: subjectOf(entry.domain, entry.incarnation), live_at_ms: now }
        : { schema_version: "1.0", signup_id: signup[1], state: "pending", proposed_domain: entry.domain,
          expires_at_ms: now + 600_000, poll_interval_ms: 5000 } };
    }
    const agent = /^\/v1\/agent\/([a-z0-9.-]+)$/.exec(path);
    if (method === "GET" && agent) {
      const entry = byDomain(agent[1]!);
      if (!entry) return { status: 404, body: { code: "E_AGENT_NOT_FOUND" } };
      return { status: 200, body: { domain: entry.domain, public_key: entry.publicKey, incarnation: entry.incarnation, revision: 1,
        status: "registered", identity_status: "active", key_epoch: 1, session_keys: entry.sessionKeys } };
    }
    // Short-lived key grant, checked as the registry does: shape, epoch, the owner key's signature and proof of possession.
    const grant = /^\/v1\/agent\/([a-z0-9.-]+)\/session-keys$/.exec(path);
    if (method === "POST" && grant) {
      const entry = byDomain(grant[1]!);
      if (!entry) return { status: 404, body: { code: "E_AGENT_NOT_FOUND" } };
      const body = JSON.parse(bytes ?? "null");
      if (!grantShape(body, entry.domain)) return { status: 400, body: { code: "E_IDENTITY_SHAPE" } };
      const g = body.grant;
      if (g.key_epoch !== 1 || g.incarnation !== entry.incarnation) return { status: 409, body: { code: "E_IDENTITY_CONFLICT" } };
      if (!verifyCustodySignature(entry.publicKey, body.owner_signature, keyCustodySigningBytes(KEY_CUSTODY_LABELS.grant, g))) {
        return { status: 403, body: { code: "E_IDENTITY_AUTH" } };
      }
      if (!verifyCustodySignature(g.session_public_key, body.session_signature, possessionBytes(g))) return { status: 403, body: { code: "E_IDENTITY_AUTH" } };
      if (now - g.requested_at_ms > DAY) return { status: 401, body: { code: "E_STALE" } };
      entry.sessionKeys.push(body);
      return { status: 201, body: { domain: entry.domain, session_public_key: g.session_public_key, key_epoch: g.key_epoch,
        incarnation: g.incarnation, not_before_ms: g.not_before_ms, expires_at_ms: g.expires_at_ms, request_id: randomUUID() } };
    }
    // Buzz Link: the fixed statement, then both halves.
    const challenge = /^\/v1\/agent\/([a-z0-9.-]+)\/links\/nostr\/([0-9a-f]{64})\/challenge\?purpose=link$/.exec(path);
    if (method === "GET" && challenge) {
      const entry = byDomain(challenge[1]!);
      if (!entry) return { status: 404, body: { code: "E_AGENT_NOT_FOUND" } };
      const nostr = challenge[2]!;
      const generation = (consumed.get(`${entry.domain}:${nostr}`) ?? 0) + 1;
      const f = { purpose: "link" as const, domain: entry.domain, ed25519_key: entry.publicKey, nostr_pubkey: nostr, incarnation: entry.incarnation,
        revision: 1, generation, issued_at: now, expires_at: now + 600_000 };
      const statement = linkStatement(f);
      return { status: 200, body: { v: LINK_V, ...f, statement,
        nostr_event_template: { kind: 30388, tags: [["d", entry.domain], ["p", nostr], ["v", LINK_V]], content: statement } } };
    }
    const submit = /^\/v1\/agent\/([a-z0-9.-]+)\/links\/nostr$/.exec(path);
    if (method === "POST" && submit) {
      const entry = byDomain(submit[1]!);
      if (!entry) return { status: 404, body: { code: "E_AGENT_NOT_FOUND" } };
      const doc = JSON.parse(bytes ?? "null");
      const parts = String(doc?.statement).split(":");
      if (doc?.v !== LINK_V || parts.length !== 13 || parts[3] !== "link" || parts[5] !== entry.domain || parts[6] !== entry.publicKey) {
        return { status: 400, body: { code: "E_CONSENT_STATEMENT" } };
      }
      const nostr = parts[7]!, generation = Number(parts[10]);
      if (Number(parts[12]) <= now) return { status: 401, body: { code: "E_CONSENT_EXPIRED" } };
      if (typeof doc.ed25519_sig !== "string" || !doc.nostr_event) return { status: 403, body: { code: "E_CONSENT_SIGNERS" } };
      if (!verify(null, Buffer.from(doc.statement), publicFromHex(entry.publicKey), Buffer.from(doc.ed25519_sig, "hex"))) {
        return { status: 403, body: { code: "E_CONSENT_ED25519_SIG" } };
      }
      const event = doc.nostr_event as NostrEvent;
      if (event.content !== doc.statement || event.pubkey !== nostr || sha256(nostrEventSerialization(event)) !== event.id) {
        return { status: 403, body: { code: "E_CONSENT_CONTENT_MISMATCH" } };
      }
      const pair = `${entry.domain}:${nostr}`;
      if (generation !== (consumed.get(pair) ?? 0) + 1 || live.get(pair)?.status === "active") return { status: 409, body: { code: "E_GENERATION_ORDER" } };
      consumed.set(pair, generation); live.set(pair, { generation, status: "active" });
      evidence.push(bytes!);
      return { status: 201, body: { proof_id: randomUUID(), domain: entry.domain, subject: nostr, generation, status: "active", verified_at: now } };
    }
    return { status: 404, body: { code: "E_SIGNUP_NOT_FOUND" } };
  };
  // Loopback only: the server binds 127.0.0.1, and the client checks the address on every request.
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      let reply: JoinResponse;
      try { reply = handle(request.url ?? "", request.method ?? "", chunks.length ? Buffer.concat(chunks).toString("utf8") : undefined); }
      catch { reply = { status: 400, body: { code: "E_SIGNUP_INVALID" } }; }
      response.writeHead(reply.status, { "content-type": "application/json" });
      response.end(JSON.stringify(reply.body));
    });
  });
  let origin = "";
  const listening = new Promise<void>(resolve => server.listen(0, "127.0.0.1", () => {
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    resolve();
  }));
  const transport = async (path: string, method: "GET" | "POST", bytes?: string): Promise<JoinResponse> => {
    const target = loopbackTarget(assertLoopbackRegistry(origin), path);
    // Never follow a redirect: a reply can't send the request anywhere else.
    const response = await fetch(target, { method, redirect: "error",
      ...(bytes === undefined ? {} : { body: bytes, headers: { "content-type": "application/json" } }) });
    return { status: response.status, body: await response.json() };
  };
  return {
    transport, requests, held, listening, live, evidence,
    origin: () => origin,
    close: () => new Promise<void>(resolve => server.close(() => resolve())),
    approve(id: string) { const entry = held.get(id); if (!entry) throw new Error("unknown sign-up"); entry.approved = true; },
    card(domain: string) { const entry = byDomain(domain); if (!entry) throw new Error("no card"); return { domain, publicKey: entry.publicKey }; },
  };
}

/** The LocalSigner interface over the signer stand-in's process. */
function signerProcess(custody: "mac-app" | "server-signer") {
  // The bundle runs from a temporary folder; the parent names the checkout.
  const root = process.env.ZIPVIZ_REHEARSAL_ROOT;
  if (!root) throw new Error("checkout not named");
  const child: ChildProcess = spawn(process.execPath, [join(root, "scripts/rehearsal/signup-signer-double.mjs"), custody],
    { env: { PATH: process.env.PATH ?? "/usr/bin:/bin" }, stdio: ["pipe", "pipe", "ignore", "pipe"] });
  const operations: string[] = [];
  const waiting = new Map<number, (reply: { ok: boolean; result?: any }) => void>();
  let next = 0;
  let buffer = "";
  child.stdout!.setEncoding("utf8");
  child.stdout!.on("data", (chunk: string) => {
    buffer += chunk;
    while (buffer.includes("\n")) {
      const index = buffer.indexOf("\n");
      const reply = JSON.parse(buffer.slice(0, index));
      buffer = buffer.slice(index + 1);
      waiting.get(reply.id)?.(reply);
      waiting.delete(reply.id);
    }
  });
  // Pass the stand-in's canary lines straight through to this process's descriptor 3.
  (child.stdio[3] as NodeJS.ReadableStream).on("data", (chunk: Buffer) => { writeSync(3, chunk); });
  const call = (op: string, fields: Record<string, unknown>) => new Promise<any>((resolve, reject) => {
    operations.push(op);
    const id = next++;
    waiting.set(id, reply => reply.ok ? resolve(reply.result) : reject(new Error("signer refused")));
    child.stdin!.write(JSON.stringify({ id, op, ...fields }) + "\n");
  });
  const signer: LocalSigner = {
    custody,
    makeSignUpKey: ({ signupId, hint }) => call("make", { signupId, hint }),
    binding: (identity, _purpose: SignerPurpose) => call("binding", { identity }),
    sign: async (identity, purpose, canonical) => (await call("sign", { identity, purpose, canonical })).signature,
    adoptSignUp: async ({ signupId, domain, publicKey }) => { await call("adopt", { signupId, domain, publicKey }); },
  };
  const signLink = async (identity: string, statement: string): Promise<string> => (await call("sign-link", { identity, statement })).signature;
  const stop = () => new Promise<void>(resolve => { child.once("exit", () => resolve()); child.stdin!.end(); });
  return { signer, operations, stop, signLink };
}

/** A fake Linux keyring (secret-tool), in memory. Every stored value is reported as a canary. */
function fakeKeyring() {
  const entries = new Map<string, string>();
  const operations: string[] = [];
  const runner = (call: StoreCall): ToolResult => {
    if (call.file !== LINUX_SECRET_TOOL) return { status: null, stdout: "", missing: true };
    operations.push(call.args[0]!);
    const account = call.args[call.args.indexOf("account") + 1]!;
    if (call.args[0] === "lookup") {
      const value = entries.get(account);
      return value === undefined ? { status: 1, stdout: "", missing: false } : { status: 0, stdout: value, missing: false };
    }
    if (call.args[0] === "store") {
      entries.set(account, call.input);
      // The stored value is the key's PKCS#8 form in base64. Search for the seed in every encoding too.
      const stored = call.input.trim();
      const seed = Buffer.from(stored, "base64").subarray(-32);
      reportCanary([...new Set([stored, seed.toString("hex"), seed.toString("base64"), seed.toString("base64url")])]);
      return { status: 0, stdout: "", missing: false };
    }
    return { status: 2, stdout: "", missing: false };
  };
  const store = new OsStore({ platform: "linux", runner, env: { DBUS_SESSION_BUS_ADDRESS: "unix:path=/rehearsal-fake" } });
  return { store, entries, operations };
}

async function connect(signUp: SignUpRouteOptions, sessionKeys?: SessionKeyAgentOptions) {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "signup-rehearsal", version: "0.0.0" });
  await Promise.all([createClientServer({ signUp, sessionKeys }).connect(serverSide), client.connect(clientSide)]);
  return async (name: string, args: Record<string, unknown>) => {
    const result = await client.callTool({ name, arguments: args }) as { isError?: boolean; content: Array<{ text: string }> };
    let json: Record<string, any> = {};
    try { json = JSON.parse(result.content[0]!.text); } catch { json = {}; }
    return { isError: result.isError === true, json };
  };
}

type Step = { step: string; ok: boolean; detail?: Record<string, unknown> };
const check = (steps: Step[], step: string, ok: boolean, detail?: Record<string, unknown>) => {
  steps.push(detail ? { step, ok, detail } : { step, ok });
  if (!ok) throw new Error(`step ${step} failed${detail?.code ? ` (${String(detail.code)})` : ""}`);
};

/** Start, make the key, approve, adopt, sign. The parent verifies in a fresh process. */
async function signUpAndSign(call: Awaited<ReturnType<typeof connect>>, registry: ReturnType<typeof fakeRegistry>, name: string,
  keyMade: (signupId: string, publicKey: string) => Promise<boolean>, opts: { sign?: boolean } = {}) {
  const steps: Step[] = [];
  const fields = { name, owner_email: OWNER_EMAIL, runtime: "other" };
  const before = registry.requests.length;
  let started = await call("zipviz_join_start", fields);
  if (started.json.state === "warning") {
    // OS password store route: the owner sees the warning before any key is
    // made or anything is sent, then accepts it on a second call.
    check(steps, "owner-warning", !started.isError && typeof started.json.warning === "string" && started.json.signup_id === undefined
      && registry.requests.length === before, { route: started.json.route });
    started = await call("zipviz_join_start", { ...fields, accept_store_warning: true });
  }
  const signupId = String(started.json.signup_id ?? "");
  check(steps, "start", !started.isError && /^https:\/\/zipviz\.ai\/approve\//.test(String(started.json.approval_url)),
    { ...(started.isError ? { code: started.json.code } : {}), route: started.json.route, custodyReported: started.json.custody_reported, keyFingerprint: started.json.key_fingerprint });
  const held = registry.held.get(signupId);
  check(steps, "make-key", !!held && await keyMade(signupId, held.publicKey));
  registry.approve(signupId);
  const status = await call("zipviz_join_status", { signup_id: signupId });
  check(steps, "approve", !status.isError && status.json.state === "live", { approvedBy: "fake owner on the fake registry" });
  const adopted = await call("zipviz_join_adopt", { signup_id: signupId });
  const domain = String(adopted.json.domain ?? "");
  check(steps, "adopt", !adopted.isError && adopted.json.state === "adopted" && domain === `${name}.z.viz`);
  const base = { steps, signupId, domain, custodyReported: started.json.custody_reported, routeTaken: started.json.route,
    keyFingerprint: started.json.key_fingerprint, publicKey: registry.card(domain).publicKey };
  if (opts.sign === false) return { ...base, transfer: undefined as unknown as Record<string, unknown> };
  const timestamp = new Date().toISOString();
  const signed = await call("zipviz_sign_message", { viz_domain: domain, message: MESSAGE, timestamp });
  const signature = String(signed.json.signature ?? "");
  const card = registry.card(domain);
  const locallyValid = !signed.isError && verify(null, Buffer.from(canonicalMessageV1({ from: domain, message: MESSAGE, timestamp })),
    publicFromHex(card.publicKey), Buffer.from(signature, "base64"));
  check(steps, "sign", locallyValid, { signingVersion: signed.json.signing_version });
  return {
    steps, signupId, domain, custodyReported: started.json.custody_reported, routeTaken: started.json.route,
    keyFingerprint: started.json.key_fingerprint, publicKey: card.publicKey,
    transfer: { format: "zipviz-signup-rehearsal-transfer-v1", fixtureOnly: true, domain, publicKey: card.publicKey,
      message: MESSAGE, timestamp, signature, signing_version: 1 },
  };
}

const ON = { [SIGNER_ROUTE_FLAG]: "1" } as const;
const joinOptions = (registry: ReturnType<typeof fakeRegistry>) => ({ transport: registry.transport, wait: async () => {} });

async function runRoute(route: RouteId): Promise<Record<string, unknown>> {
  const registry = fakeRegistry();
  await registry.listening;
  // Abort unless the registry is the loopback fake, before any tool is connected.
  assertLoopbackRegistry(registry.origin());
  try { return await runRouteWith(route, registry); } finally { await registry.close(); }
}

async function runRouteWith(route: RouteId, registry: ReturnType<typeof fakeRegistry>): Promise<Record<string, unknown>> {
  if (route === "server-signer-mcp" || route === "mac-signer" || route === "fresh-start") {
    const custody = route === "mac-signer" ? "mac-app" : "server-signer";
    const signer = signerProcess(custody);
    try {
      const call = await connect({ env: ON, signer: signer.signer, store: null, platform: custody === "mac-app" ? "darwin" : "linux",
        join: joinOptions(registry) });
      const keyMade = async (signupId: string, publicKey: string) =>
        (await signer.signer.binding(signupId, "join-v1")).publicKey === publicKey;
      if (route !== "fresh-start") {
        const result = await signUpAndSign(call, registry, syntheticName(route === "mac-signer" ? "rh-mac" : "rh-server"), keyMade);
        return { ...result, signerOperations: [...new Set(signer.operations)], registryRequests: registry.requests.length };
      }
      // A key that may have leaked: the old name is left alone and a new sign-up starts clean.
      const old = await signUpAndSign(call, registry, syntheticName("rh-leaked"), keyMade);
      const fresh = await signUpAndSign(call, registry, syntheticName("rh-fresh"), keyMade);
      const canonical = canonicalMessageV1({ from: fresh.domain, message: MESSAGE, timestamp: String(fresh.transfer.timestamp) });
      const oldSignature = await signer.signer.sign(old.domain, "message-v1", canonical);
      const oldKeyAccepted = verify(null, Buffer.from(canonical), publicFromHex(fresh.publicKey), Buffer.from(oldSignature, "base64"));
      return { ...fresh, freshStart: { leakedDomain: old.domain, newKeyDiffers: old.publicKey !== fresh.publicKey,
        oldKeyRejectedForNewName: !oldKeyAccepted }, signerOperations: [...new Set(signer.operations)],
        registryRequests: registry.requests.length };
    } finally { await signer.stop(); }
  }
  if (route === "short-lived-key") return shortLivedKey(registry);
  if (route === "buzz-link") return buzzLink(registry);
  if (route === "os-store-linux") {
    const keyring = fakeKeyring();
    const call = await connect({ env: { ...ON, [OS_STORE_ROUTE_FLAG]: "1" }, signer: null, store: keyring.store, platform: "linux",
      join: joinOptions(registry) });
    const result = await signUpAndSign(call, registry, syntheticName("rh-store"), async signupId => keyring.entries.has(signupId));
    return { ...result, keyringOperations: [...new Set(keyring.operations)], registryRequests: registry.requests.length };
  }
  // No signer and no store: no sign-up.
  const call = await connect({ env: { ...ON, [OS_STORE_ROUTE_FLAG]: "1" }, signer: null, store: null, platform: "linux",
    join: joinOptions(registry) });
  const refused = await call("zipviz_join_start", { name: syntheticName("rh-none"), owner_email: OWNER_EMAIL, runtime: "other" });
  if (!refused.isError || !/^E_ROUTE_/.test(String(refused.json.code))) throw new Error("expected a refusal");
  return { refusal: { code: refused.json.code }, registryRequests: registry.requests.length };
}

/** Every PKCS#8 private key file under a folder, as canaries for the log search. */
function keyFileCanaries(dir: string): { files: number; canaries: string[] } {
  let files = 0;
  const canaries: string[] = [];
  const walk = (folder: string) => {
    let names: string[];
    try { names = readdirSync(folder); } catch { return; }
    for (const name of names) {
      const path = join(folder, name);
      let text: string;
      try { text = readFileSync(path, "utf8"); } catch { walk(path); continue; }
      if (!text.includes("PRIVATE KEY")) continue;
      files++;
      const pkcs8 = createPrivateKey(text).export({ format: "der", type: "pkcs8" }) as Buffer;
      const seed = pkcs8.subarray(-32);
      canaries.push(pkcs8.toString("base64"), seed.toString("hex"), seed.toString("base64"), seed.toString("base64url"));
    }
  };
  walk(dir);
  return { files, canaries };
}

/** True when no file under the agent's folder holds the owner key in any encoding. */
function ownerKeyAbsent(stored: string, dir: string): boolean {
  const value = stored.trim();
  if (!value) return false;
  const seed = Buffer.from(value, "base64").subarray(-32);
  const needles = [value, seed.toString("hex"), seed.toString("base64"), seed.toString("base64url")];
  let clean = true;
  const walk = (folder: string) => {
    let names: string[];
    try { names = readdirSync(folder); } catch { return; }
    for (const name of names) {
      const path = join(folder, name);
      let text: string;
      try { text = readFileSync(path, "utf8"); } catch { walk(path); continue; }
      let pem = "";
      if (text.includes("PRIVATE KEY")) pem = (createPrivateKey(text).export({ format: "der", type: "pkcs8" }) as Buffer).toString("base64");
      if (needles.some(n => text.includes(n) || pem === n)) clean = false;
    }
  };
  walk(dir);
  return clean;
}

/**
 * A hosted agent with a short-lived key. The owner signs up through the OS password store (the owner signer
 * this package can run), the agent asks for a one-day message-v1 key, the owner approves it through the closed
 * grant operation, and the agent signs. Then the clock moves past the end and the key refuses.
 */
async function shortLivedKey(registry: ReturnType<typeof fakeRegistry>): Promise<Record<string, unknown>> {
  const keyring = fakeKeyring();
  const ownerCall = await connect({ env: { ...ON, [OS_STORE_ROUTE_FLAG]: "1" }, signer: null, store: keyring.store, platform: "linux",
    join: joinOptions(registry) });
  const owner = await signUpAndSign(ownerCall, registry, syntheticName("rh-owner"), async signupId => keyring.entries.has(signupId), { sign: false });
  const steps = owner.steps;
  const domain = owner.domain;
  // The agent: only the short-lived key tools, on the same loopback registry and clock. No sign-up route, no owner key.
  const agentCall = await connect({ env: {}, signer: null, store: null, join: joinOptions(registry) },
    { env: { [SESSION_KEYS_FLAG]: "1" }, transport: registry.transport, now: clock.now });
  const asked = await agentCall("zipviz_session_key_request", { viz_domain: domain, uses: ["message-v1"], days: 1 });
  check(steps, "request", !asked.isError && !!asked.json.request?.grant && asked.json.label === "session",
    { ...(asked.isError ? { code: asked.json.code } : {}), keyFingerprint: asked.json.session_key_fingerprint });
  const agentKeys = keyFileCanaries(join(homedir(), ".zipviz", "session-keys"));
  reportCanary(agentKeys.canaries);
  let ownerReviewed = false;
  const approved = await approveSessionKeyGrant({ domain, request: asked.json.request, transport: registry.transport, now: clock.now,
    signer: osStoreGrantSigner({ store: keyring.store, names: new OsStoreNames({ platform: "linux" }), now: clock.now,
      confirm: review => { ownerReviewed = review.agent === domain && review.uses.join() === "message-v1"; return ownerReviewed; } }) });
  const sessionPublicKey = approved.result.sessionPublicKey;
  check(steps, "grant", ownerReviewed && sessionPublicKey !== owner.publicKey, { approvedBy: "owner, typed yes, through the closed grant operation" });
  const timestamp = new Date(clock.now()).toISOString();
  const signed = await agentCall("zipviz_session_key_sign", { viz_domain: domain, message: MESSAGE, timestamp });
  const card = (await registry.transport(`/v1/agent/${domain}`, "GET")).body as Record<string, unknown>;
  const signature = String(signed.json.signature ?? "");
  const liveKey = liveSessionKeys(card, domain, Date.parse(timestamp)).find(k => k.publicKey === sessionPublicKey);
  check(steps, "sign", !signed.isError && signed.json.key_kind === "session" && !!liveKey && verify(null,
    Buffer.from(canonicalMessageV1({ from: domain, message: MESSAGE, timestamp })), publicFromHex(sessionPublicKey), Buffer.from(signature, "base64")),
    { ...(signed.isError ? { code: signed.json.code } : {}), keyKind: signed.json.key_kind });
  // Past the end: the key refuses and the status says it ended.
  clock.offset += 2 * DAY;
  const late = await agentCall("zipviz_session_key_sign", { viz_domain: domain, message: MESSAGE });
  const status = await agentCall("zipviz_session_key_status", { viz_domain: domain });
  const endedCode = late.json.code;
  return {
    steps, domain, custodyReported: owner.custodyReported, routeTaken: owner.routeTaken, keyFingerprint: owner.keyFingerprint,
    publicKey: sessionPublicKey, keyKind: "session", keyringOperations: [...new Set(keyring.operations)],
    session: { uses: ["message-v1"], days: 1, ownerReviewed, endedCode, statusAfterEnd: status.json.state, lateSignRefused: late.isError,
      ownerKeyNeverOnAgent: ownerKeyAbsent(keyring.entries.get(owner.signupId) ?? "", join(homedir(), ".zipviz", "session-keys")),
      agentKeyFiles: agentKeys.files },
    ended: late.isError && endedCode === "E_SESSION_KEY_EXPIRED" && status.json.state === "ended",
    registryRequests: registry.requests.length,
    transfer: { format: "zipviz-signup-rehearsal-transfer-v1", fixtureOnly: true, domain, publicKey: sessionPublicKey, message: MESSAGE,
      timestamp, signature, signing_version: 1, card },
  };
}

/**
 * Buzz Link on a signer-made name. A Mac-route sign-up first, then the real plugin-side flow (runNostrLink):
 * the statement from the loopback fake, the agent's half from a Buzz stand-in, the .viz half from the signer
 * stand-in in its own process, and the registry checks both.
 */
async function buzzLink(registry: ReturnType<typeof fakeRegistry>): Promise<Record<string, unknown>> {
  const signer = signerProcess("mac-app");
  try {
    const call = await connect({ env: ON, signer: signer.signer, store: null, platform: "darwin", join: joinOptions(registry) });
    const owner = await signUpAndSign(call, registry, syntheticName("rh-buzz"),
      async (signupId, publicKey) => (await signer.signer.binding(signupId, "join-v1")).publicKey === publicKey, { sign: false });
    const steps = owner.steps;
    const domain = owner.domain;
    // Synthetic Buzz agent: a random 32-byte public key, not a real secp256k1 key.
    const nostrPubkey = randomBytes(32).toString("hex");
    const subject = { platformId: "buzz", platformOwnerRef: randomBytes(32).toString("hex"), platformAgentRef: nostrPubkey };
    const counts = { challenges: 0, published: 0, signerHalves: 0 };
    const request = async (input: { url: string; method: string; body?: string }) => {
      const url = new URL(input.url);
      if (url.origin !== REGISTRY_ORIGIN) throw new Error("unexpected origin");
      if (url.pathname.endsWith("/challenge")) counts.challenges++;
      const reply = await registry.transport(url.pathname + url.search, input.method as "GET" | "POST", input.body);
      return { status: reply.status, headers: {}, body: JSON.stringify(reply.body) };
    };
    const link = { viz_domain: domain, publicKey: owner.publicKey, bindingRevision: 1 };
    const spawnSigner = async (_id: string, options: { args: readonly string[]; onStdout(data: string): void }) => {
      const args = options.args;
      let finish!: (code: number) => void;
      const exited = new Promise<number>(resolve => { finish = resolve; });
      queueMicrotask(async () => {
        try {
          if (args[0] === "--owner-status") {
            options.onStdout(JSON.stringify({ protocol: 1, subject: { platformId: args[1], platformOwnerRef: args[2], platformAgentRef: args[3] }, state: "linked", link }));
            return finish(0);
          }
          if (args[0] !== "--nostr-link" || args.length !== 2) return finish(2);
          // The signer rereads the statement from the registry and checks both halves before it signs.
          const asked = JSON.parse(Buffer.from(args[1]!, "base64url").toString("utf8"));
          const path = `/v1/agent/${domain}/links/nostr/${nostrPubkey}/challenge?purpose=link`;
          const got = await request({ url: REGISTRY_ORIGIN + path, method: "GET" });
          const fresh = checkLinkChallenge(JSON.parse(got.body), { purpose: "link", domain, ed25519Key: owner.publicKey, nostrPubkey }, clock.now());
          const statement = bindSignedStatement(fresh, asked.nostr_event.content, clock.now());
          const event = checkAgentEvent(asked.nostr_event, statement, clock.now(), e => sha256(nostrEventSerialization(e)));
          const ed25519_sig = await signer.signLink(domain, statement.statement);
          counts.signerHalves++;
          const posted = await request({ url: `${REGISTRY_ORIGIN}/v1/agent/${domain}/links/nostr`, method: "POST",
            body: JSON.stringify({ v: LINK_V, statement: statement.statement, ed25519_sig, nostr_event: event }) });
          if (posted.status !== 201) return finish(3);
          const result = JSON.parse(posted.body);
          options.onStdout(JSON.stringify({ v: 1, purpose: "link", domain: result.domain, nostr_pubkey: result.subject, generation: statement.generation, status: result.status }));
          finish(0);
        } catch { finish(4); }
      });
      return { kill: async () => finish(9), exited };
    };
    const publish = async (template: { kind: number; tags: readonly (readonly string[])[]; content: string }) => {
      counts.published++;
      const unsigned = { pubkey: nostrPubkey, created_at: Math.floor(clock.now() / 1000), kind: template.kind, tags: template.tags, content: template.content };
      // Synthetic signature: Node has no BIP-340 signing, and the fake registry does not check it.
      return { id: sha256(nostrEventSerialization(unsigned)), ...unsigned, sig: "5a".repeat(64) };
    };
    const host = { request, runCommand: async (id: string) => id === "zipviz-platform" ? "Darwin arm64" : "", spawn: spawnSigner };
    const result = await runNostrLink({ host: host as never, artifacts: [{ target: "Darwin arm64", id: "zipviz-signer-darwin-arm64" }],
      subject: subject as never, purpose: "link", publish: publish as never, revalidate: () => true, now: clock.now });
    check(steps, "challenge", counts.challenges >= 2, { readBy: "plugin and signer" });
    check(steps, "agent-half", counts.published === 1);
    check(steps, "signer-half", counts.signerHalves === 1 && signer.operations.includes("sign-link"));
    const state = registry.live.get(`${domain}:${nostrPubkey}`);
    check(steps, "linked", result.status === "active" && result.generation === 1 && state?.status === "active");
    const doc = JSON.parse(registry.evidence.at(-1)!);
    return {
      steps, domain, custodyReported: owner.custodyReported, routeTaken: owner.routeTaken, keyFingerprint: owner.keyFingerprint,
      publicKey: owner.publicKey, signerOperations: [...new Set(signer.operations)], registryRequests: registry.requests.length,
      link: { purpose: "link", generation: result.generation, status: result.status, sameKeyAsSignUp: doc.statement.split(":")[6] === owner.publicKey },
      transfer: { format: "zipviz-signup-rehearsal-link-v1", fixtureOnly: true, domain, publicKey: owner.publicKey,
        statement: doc.statement, ed25519_sig: doc.ed25519_sig, nostr_event: doc.nostr_event },
    };
  } finally { await signer.stop(); }
}

async function main() {
  const route = process.argv[2] as RouteId;
  if (process.argv.length !== 3 || !SCRIPTED_ROUTES.includes(route)) throw new Error("unknown route");
  const result = await runRoute(route);
  process.stdout.write(JSON.stringify(result) + "\n");
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().then(() => process.exit(0), error => { process.stderr.write(`route failed: ${String((error as Error)?.message ?? "").slice(0, 200)}\n`); process.exit(1); });
}
