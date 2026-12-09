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
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";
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
import type { SignUpRouteOptions } from "../../src/lib/signup-route.js";
import { assertLoopbackRegistry, loopbackTarget, syntheticName } from "./loopback-guard.js";

export { canonicalMessageV1 };

/** Synthetic owner address. The log search proves it never reaches a record or log. */
export const OWNER_EMAIL = "owner@rehearsal.example";
export const MESSAGE = "Sign-up rehearsal on a test identity.\nExact bytes: café 🧪";
export const SCRIPTED_ROUTES = ["server-signer-mcp", "mac-signer", "os-store-linux", "fresh-start", "no-signer"] as const;
type RouteId = (typeof SCRIPTED_ROUTES)[number];

const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const REGISTRY_ORIGIN = "https://api.zipviz.ai";
const publicFromHex = (hex: string) => createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(hex, "hex")]), format: "der", type: "spki" });
const reportCanary = (values: string[]) => writeSync(3, JSON.stringify({ canary: values }) + "\n");

/** A fake registry with any number of sign-ups. The owner approves by calling approve(). */
function fakeRegistry() {
  type Entry = { publicKey: string; domain: string; incarnation: string; approved: boolean; body: Record<string, unknown> };
  const held = new Map<string, Entry>();
  const requests: Array<{ path: string; method: string }> = [];
  const subjectOf = (domain: string, incarnation: string) => `sub1_${createHash("sha256").update(Buffer.from(
    `${ownerProofFormats.subjectIDPrefix}\0${canonicalize({ registry_origin: REGISTRY_ORIGIN, domain, incarnation })}`, "utf8"))
    .digest().toString("base64url")}`;
  const byDomain = (domain: string) => [...held.values()].find(e => e.domain === domain && e.approved);
  const handle = (path: string, method: string, bytes?: string): JoinResponse => {
    // Paths and methods only: request bodies carry the owner's address and are never kept in a log.
    requests.push({ path, method });
    const now = Date.now();
    if (method === "POST" && path === "/v1/signup/start") {
      const request = parseStart(bytes!);
      const body = JSON.parse(bytes!) as Record<string, unknown>;
      const id = request.proof.signup_id;
      const domain = `${String((body as { name?: unknown }).name)}.z.viz`;
      held.set(id, { publicKey: request.proof.public_key, domain, incarnation: randomBytes(16).toString("hex"), approved: false, body });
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
        status: "registered", identity_status: "active" } };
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
    transport, requests, held, listening,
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
  const stop = () => new Promise<void>(resolve => { child.once("exit", () => resolve()); child.stdin!.end(); });
  return { signer, operations, stop };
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

async function connect(signUp: SignUpRouteOptions) {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "signup-rehearsal", version: "0.0.0" });
  await Promise.all([createClientServer({ signUp }).connect(serverSide), client.connect(clientSide)]);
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
  keyMade: (signupId: string, publicKey: string) => Promise<boolean>) {
  const steps: Step[] = [];
  const started = await call("zipviz_join_start", { name, owner_email: OWNER_EMAIL, runtime: "other" });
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
      const canonical = canonicalMessageV1({ from: fresh.domain, message: MESSAGE, timestamp: fresh.transfer.timestamp });
      const oldSignature = await signer.signer.sign(old.domain, "message-v1", canonical);
      const oldKeyAccepted = verify(null, Buffer.from(canonical), publicFromHex(fresh.publicKey), Buffer.from(oldSignature, "base64"));
      return { ...fresh, freshStart: { leakedDomain: old.domain, newKeyDiffers: old.publicKey !== fresh.publicKey,
        oldKeyRejectedForNewName: !oldKeyAccepted }, signerOperations: [...new Set(signer.operations)],
        registryRequests: registry.requests.length };
    } finally { await signer.stop(); }
  }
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

async function main() {
  const route = process.argv[2] as RouteId;
  if (process.argv.length !== 3 || !SCRIPTED_ROUTES.includes(route)) throw new Error("unknown route");
  const result = await runRoute(route);
  process.stdout.write(JSON.stringify(result) + "\n");
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().then(() => process.exit(0), error => { process.stderr.write(`route failed: ${String((error as Error)?.message ?? "").slice(0, 200)}\n`); process.exit(1); });
}
