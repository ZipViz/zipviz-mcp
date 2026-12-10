import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from "node:crypto";
import { chmod, mkdtemp, mkdir, readdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createClientServer } from "../src/server-core.js";
import type { JoinResponse } from "../src/lib/join-client.js";
import { canonicalize, parseStart } from "../src/lib/join-codec.js";
import { ownerProofFormats } from "../src/lib/owner-proof-formats.generated.js";
import { parseStartHint } from "../src/core/one-sign-up.js";
import { canonicalMessageV1 } from "../src/core/message-v1.js";
import { canonicalEnvelopeV2 } from "../src/core/envelope.js";
import { signEnvelopeV2 } from "../src/tools/sign_message.js";
import {
  LINUX_SECRET_TOOL, OsStore, OS_STORE_ROUTE_FLAG, OS_STORE_SERVICE, OS_STORE_WARNING, windowsPowerShellPath, type StoreCall, type ToolResult,
} from "../src/os-store.js";
import {
  KEY_FILE_MODE_FLAG, KEY_FILE_TEST_ONLY, SIGNER_ROUTE_FLAG, signingRouteFor, type LocalSigner, type SignerPurpose,
} from "../src/signer/local-signer.js";

// The join and signing tools go through the local signer (the Mac app
// or the server signer). With no signer, Windows and Linux use the OS password
// store route; otherwise the tool says which route fits and writes
// nothing. Key files are test-only. All of it is off unless
// ZIPVIZ_LOCAL_SIGNER_ROUTE=1. A fake signer, a fake store and a synthetic
// registry stand in; nothing leaves the process.

const HERE = dirname(fileURLToPath(import.meta.url));
const SIGNUP_ID = "3c9a7b1e-5d2f-4a6b-8c1d-2e3f4a5b6c7d";
const NOW = 1_793_000_000_000;
const DOMAIN = "fixture.z.viz";
const INCARNATION = "0123456789abcdef0123456789abcdef";
const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const NEW_SIGNUP = { name: "fixture", owner_email: "owner@example.test", runtime: "other" };
/** The OS password store route needs the owner to have seen the warning first. */
const STORE_SIGNUP = { ...NEW_SIGNUP, accept_store_warning: true };

const rawPublic = (key: KeyObject) => (createPublicKey(key).export({ type: "spki", format: "der" }) as Buffer).subarray(-32).toString("hex");
const publicFromHex = (hex: string) => createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(hex, "hex")]), format: "der", type: "spki" });
const keyIdOf = (hex: string) => `sha256:${createHash("sha256").update(Buffer.from(hex, "hex")).digest("hex")}`;

/** A fake local signer: it makes and holds every key, and records every call. */
function fakeSigner(custody: "mac-app" | "server-signer" = "server-signer") {
  const keys = new Map<string, KeyObject>();
  const calls: Array<{ op: string; identity?: string; purpose?: SignerPurpose; hint?: unknown }> = [];
  const signer: LocalSigner = {
    custody,
    async makeSignUpKey({ signupId, hint }) {
      const parsed = parseStartHint(hint);
      calls.push({ op: "make", identity: signupId, hint: parsed });
      if (!parsed.ok) throw new Error("hint refused");
      if (keys.has(signupId)) throw new Error("exists");
      const { privateKey } = generateKeyPairSync("ed25519");
      keys.set(signupId, privateKey);
      return { publicKey: rawPublic(privateKey), platformRef: { kind: "signer-label", value: `sl1_${randomBytes(16).toString("base64url")}` } };
    },
    async binding(identity, purpose) {
      calls.push({ op: "binding", identity, purpose });
      const key = keys.get(identity);
      if (!key) throw new Error("unknown identity");
      return { keyId: keyIdOf(rawPublic(key)), publicKey: rawPublic(key) };
    },
    async sign(identity, purpose, canonical) {
      calls.push({ op: "sign", identity, purpose });
      const key = keys.get(identity);
      if (!key) throw new Error("unknown identity");
      return sign(null, Buffer.from(canonical, "utf8"), key).toString("base64");
    },
    async adoptSignUp({ signupId, domain, publicKey }) {
      calls.push({ op: "adopt", identity: signupId });
      const key = keys.get(signupId);
      if (!key || rawPublic(key) !== publicKey) throw new Error("mismatch");
      keys.set(domain, key);
    },
  };
  return { signer, keys, calls };
}

/** A fake Linux secret-tool, keyed by account. */
function fakeStore(platform: "linux" | "win32" = "linux") {
  const entries = new Map<string, string>();
  const calls: StoreCall[] = [];
  const winTool = windowsPowerShellPath({ SystemRoot: "C:\\Windows" });
  const runner = (call: StoreCall): ToolResult => {
    calls.push(call);
    if (call.file === winTool) {
      const i = call.args.indexOf("-EncodedCommand");
      const script = i < 0 ? "" : Buffer.from(call.args[i + 1]!, "base64").toString("utf16le");
      const op = /^\$op = '([a-z]+)'$/m.exec(script)?.[1];
      const account = (/^\$target = '([^']+)'$/m.exec(script)?.[1] ?? "").slice(`${OS_STORE_SERVICE}/`.length);
      if (op === "read") {
        const secret = entries.get(account);
        return secret === undefined ? { status: 1, stdout: "", missing: false } : { status: 0, stdout: secret, missing: false };
      }
      if (op === "write") { entries.set(account, call.input.replace(/\r?\n$/, "")); return { status: 0, stdout: "", missing: false }; }
      return { status: 2, stdout: "", missing: false };
    }
    if (call.file !== LINUX_SECRET_TOOL) return { status: null, stdout: "", missing: true };
    const account = call.args[call.args.indexOf("account") + 1];
    if (call.args[0] === "lookup") {
      const secret = entries.get(account);
      return secret === undefined ? { status: 1, stdout: "", missing: false } : { status: 0, stdout: secret, missing: false };
    }
    if (call.args[0] === "store") { entries.set(account, call.input); return { status: 0, stdout: "", missing: false }; }
    return { status: 2, stdout: "", missing: false };
  };
  const store = new OsStore({ platform, runner, env: { SystemRoot: "C:\\Windows", DBUS_SESSION_BUS_ADDRESS: "unix:path=/fake" } });
  return { store, entries, calls };
}

/** A synthetic registry that checks each signed start and can be told to approve. */
function fakeRegistry() {
  const held = new Map<string, { publicKey: string; body: Record<string, unknown> }>();
  const requests: Array<{ path: string; method: string; bytes?: string }> = [];
  let approved = false;
  const subject = `sub1_${Buffer.from(createHash("sha256").update(Buffer.from(`${ownerProofFormats.subjectIDPrefix}\0${canonicalize({
    registry_origin: "https://api.zipviz.ai", domain: DOMAIN, incarnation: INCARNATION })}`, "utf8")).digest("hex"), "hex").toString("base64url")}`;
  const transport = async (path: string, method: "GET" | "POST", bytes?: string): Promise<JoinResponse> => {
    requests.push({ path, method, bytes });
    if (method === "POST" && path === "/v1/signup/start") {
      const request = parseStart(bytes!);
      held.set(request.proof.signup_id, { publicKey: request.proof.public_key, body: JSON.parse(bytes!) });
      return { status: 201, body: { schema_version: "1.0", signup_id: request.proof.signup_id, state: "pending",
        proposed_domain: DOMAIN, user_code: "BCDF-GHJK", approval_url: "https://zipviz.ai/approve/BCDF-GHJK",
        expires_at_ms: NOW + 600_000, poll_interval_ms: 5000 } };
    }
    if (method === "GET" && path === `/v1/signup/${SIGNUP_ID}`) {
      const entry = held.get(SIGNUP_ID);
      if (!entry) return { status: 404, body: { code: "E_SIGNUP_NOT_FOUND" } };
      return { status: 200, body: approved
        ? { schema_version: "1.0", signup_id: SIGNUP_ID, state: "live", domain: DOMAIN, public_key: entry.publicKey,
          incarnation: INCARNATION, subject_agent_id: subject, live_at_ms: NOW }
        : { schema_version: "1.0", signup_id: SIGNUP_ID, state: "pending", proposed_domain: DOMAIN,
          expires_at_ms: NOW + 600_000, poll_interval_ms: 5000 } };
    }
    if (method === "GET" && path === `/v1/agent/${DOMAIN}`) {
      const entry = held.get(SIGNUP_ID)!;
      return { status: 200, body: { domain: DOMAIN, public_key: entry.publicKey, incarnation: INCARNATION, revision: 1,
        status: "registered", identity_status: "active" } };
    }
    if (method === "POST" && path === `/v1/signup/${SIGNUP_ID}/cancel`) return { status: 200, body: { state: "cancelled" } };
    return { status: 404, body: { code: "E_SIGNUP_NOT_FOUND" } };
  };
  return { transport, requests, held, approve: () => { approved = true; } };
}

/** Every file under a directory, relative. */
async function filesUnder(root: string): Promise<string[]> {
  const out: string[] = [];
  const walk = async (dir: string, prefix: string) => {
    let names: string[];
    try { names = await readdir(dir); } catch { return; }
    for (const name of names) {
      const path = join(dir, name);
      try { await walk(path, `${prefix}${name}/`); await readdir(path); } catch { out.push(`${prefix}${name}`); }
    }
  };
  await walk(root, "");
  return out.sort();
}

type Route = Parameters<typeof createClientServer>[0] extends infer O ? O extends { signUp?: infer S } ? S : never : never;

async function connect(signUp?: Route) {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "local-signer-route-test", version: "0.0.0" });
  await Promise.all([createClientServer(signUp === undefined ? undefined : { signUp }).connect(serverSide), client.connect(clientSide)]);
  const call = async (name: string, args: Record<string, unknown>) => {
    const result = await client.callTool({ name, arguments: args }) as { isError?: boolean; content: Array<{ text: string }> };
    const text = result.content[0]!.text;
    let json: Record<string, unknown> | undefined;
    try { json = JSON.parse(text); } catch { json = undefined; }
    return { isError: result.isError === true, text, json };
  };
  return { client, call };
}

let home: string;
let savedHome: string | undefined;
beforeEach(async () => {
  home = await mkdtemp(join(tmpdir(), "elu1248-home-"));
  savedHome = process.env.HOME;
  process.env.HOME = home;
});
afterEach(async () => {
  if (savedHome === undefined) delete process.env.HOME; else process.env.HOME = savedHome;
  await rm(home, { recursive: true, force: true });
});

const on = { [SIGNER_ROUTE_FLAG]: "1" };
const joinOptions = (registry: ReturnType<typeof fakeRegistry>) =>
  ({ transport: registry.transport, now: () => NOW, uuid: () => SIGNUP_ID, wait: async () => {} });

describe("join start with a local signer", () => {
  it("creates no file under ~/.zipviz/keys and returns the approval link, the code and the key fingerprint", async () => {
    const registry = fakeRegistry();
    const fake = fakeSigner();
    const { call } = await connect({ env: on, signer: fake.signer, store: null, platform: "linux", join: joinOptions(registry) });
    const result = await call("zipviz_join_start", NEW_SIGNUP);
    expect(result.isError, result.text).toBe(false);
    expect(result.json).toMatchObject({ signup_id: SIGNUP_ID, approval_url: "https://zipviz.ai/approve/BCDF-GHJK",
      user_code: "BCDF-GHJK", route: "signer", custody_reported: "server-signer" });
    const publicKey = registry.held.get(SIGNUP_ID)!.publicKey;
    expect(publicKey).toBe(rawPublic(fake.keys.get(SIGNUP_ID)!));
    expect(result.json!.key_fingerprint).toBe(keyIdOf(publicKey).slice(7, 23).match(/.{4}/g)!.join(" "));
    expect(await filesUnder(home)).toEqual([]);
  });

  it("hands the signer a contract start hint for an mcp agent, and the request reports the signer's custody", async () => {
    const registry = fakeRegistry();
    const fake = fakeSigner("mac-app");
    const { call } = await connect({ env: on, signer: fake.signer, store: null, platform: "darwin", join: joinOptions(registry) });
    await call("zipviz_join_start", NEW_SIGNUP);
    const make = fake.calls.find(c => c.op === "make")!;
    expect(make.hint).toEqual({ ok: true, hint: { v: 1, type: "zipviz.signup.hint", platform: "mcp", action: "register", wanted_name: "fixture" } });
    const body = registry.held.get(SIGNUP_ID)!.body;
    expect(body).toMatchObject({ platform: "mcp", custody_reported: "mac-app", platform_ref: { kind: "signer-label" } });
    // The proof is signed by the signer's key, through the signer, for join-v1 only.
    expect(fake.calls.filter(c => c.op === "sign").every(c => c.purpose === "join-v1" && c.identity === SIGNUP_ID)).toBe(true);
  });

  it("does not offer the store route when a signer is present", async () => {
    const registry = fakeRegistry();
    const fake = fakeSigner();
    const store = fakeStore();
    const { call } = await connect({ env: { ...on, [OS_STORE_ROUTE_FLAG]: "1" }, signer: fake.signer, store: store.store,
      platform: "linux", join: joinOptions(registry) });
    const result = await call("zipviz_join_start", NEW_SIGNUP);
    expect(result.json).toMatchObject({ route: "signer" });
    expect(store.calls).toEqual([]);
    expect(store.entries.size).toBe(0);
  });

  it("cancels and adopts through the signer, never through a key file", async () => {
    const registry = fakeRegistry();
    const fake = fakeSigner();
    const { call } = await connect({ env: on, signer: fake.signer, store: null, platform: "linux", join: joinOptions(registry) });
    await call("zipviz_join_start", NEW_SIGNUP);
    registry.approve();
    const adopted = await call("zipviz_join_adopt", { signup_id: SIGNUP_ID });
    expect(adopted.isError, adopted.text).toBe(false);
    expect(adopted.json).toMatchObject({ signup_id: SIGNUP_ID, state: "adopted", domain: DOMAIN });
    expect(fake.calls.some(c => c.op === "adopt" && c.identity === SIGNUP_ID)).toBe(true);
    expect(await filesUnder(home)).toEqual([]);
  });
});

describe("no signer", () => {
  it("with a fake store present, signs up through the store, reports os-store, and writes no private key to a file", async () => {
    const registry = fakeRegistry();
    const store = fakeStore();
    const { call } = await connect({ env: { ...on, [OS_STORE_ROUTE_FLAG]: "1" }, signer: null, store: store.store,
      platform: "linux", join: joinOptions(registry) });
    const result = await call("zipviz_join_start", STORE_SIGNUP);
    expect(result.isError, result.text).toBe(false);
    expect(result.json).toMatchObject({ route: "os-store", custody_reported: "os-store", approval_url: "https://zipviz.ai/approve/BCDF-GHJK" });
    // Plain words: this is the weaker route, and the stronger ones are named.
    expect(String(result.json!.route_note)).toMatch(/weaker/i);
    expect(String(result.json!.route_note)).toMatch(/Mac app/);
    expect(String(result.json!.route_note)).toMatch(/server signer/);
    expect(registry.held.get(SIGNUP_ID)!.body).toMatchObject({ custody_reported: "os-store", platform: "mcp" });
    expect(store.entries.has(SIGNUP_ID)).toBe(true);
    expect(await filesUnder(home)).toEqual([]);
  });

  it("returns the owner warning first, and makes no key and sends nothing until the warning is accepted", async () => {
    const registry = fakeRegistry();
    const store = fakeStore();
    const { call } = await connect({ env: { ...on, [OS_STORE_ROUTE_FLAG]: "1" }, signer: null, store: store.store,
      platform: "linux", join: joinOptions(registry) });
    const first = await call("zipviz_join_start", NEW_SIGNUP);
    expect(first.isError, first.text).toBe(false);
    expect(first.json).toMatchObject({ state: "warning", route: "os-store", warning: OS_STORE_WARNING });
    expect(String(first.json!.route_note)).toMatch(/weaker/i);
    expect(String(first.json!.next_step)).toMatch(/accept_store_warning/);
    expect(first.json).not.toHaveProperty("signup_id");
    expect(store.calls).toEqual([]);
    expect(store.entries.size).toBe(0);
    expect(registry.requests).toEqual([]);

    const accepted = await call("zipviz_join_start", STORE_SIGNUP);
    expect(accepted.isError, accepted.text).toBe(false);
    expect(accepted.json).toMatchObject({ route: "os-store", signup_id: SIGNUP_ID, warning: OS_STORE_WARNING });
    expect(store.entries.has(SIGNUP_ID)).toBe(true);
    // The acceptance flag is not part of the signed request.
    expect(registry.held.get(SIGNUP_ID)!.body).not.toHaveProperty("accept_store_warning");
  });

  it("the acceptance flag must be exactly true", async () => {
    const registry = fakeRegistry();
    const store = fakeStore();
    const { call } = await connect({ env: { ...on, [OS_STORE_ROUTE_FLAG]: "1" }, signer: null, store: store.store,
      platform: "linux", join: joinOptions(registry) });
    for (const value of [false, "yes", 1]) {
      const result = await call("zipviz_join_start", { ...NEW_SIGNUP, accept_store_warning: value });
      expect(result.json?.state === "warning" || result.isError, result.text).toBe(true);
    }
    expect(store.calls).toEqual([]);
    expect(registry.requests).toEqual([]);
  });

  it("with no store, returns the plain message, makes no key and writes nothing to disk", async () => {
    const registry = fakeRegistry();
    const { call } = await connect({ env: { ...on, [OS_STORE_ROUTE_FLAG]: "1" }, signer: null, store: null,
      platform: "linux", join: joinOptions(registry) });
    const result = await call("zipviz_join_start", NEW_SIGNUP);
    expect(result.isError).toBe(true);
    expect(result.json).toMatchObject({ code: "E_ROUTE_NO_KEYRING" });
    expect(String(result.json!.error)).toMatch(/server signer/);
    expect(String(result.json!.error)).toMatch(/Nothing was saved/);
    expect(registry.requests).toEqual([]);
    expect(await filesUnder(home)).toEqual([]);
  });

  it("with the store route switched off, says so and writes nothing", async () => {
    const registry = fakeRegistry();
    const store = fakeStore();
    const { call } = await connect({ env: on, signer: null, store: store.store, platform: "win32", join: joinOptions(registry) });
    const result = await call("zipviz_join_start", NEW_SIGNUP);
    expect(result.json).toMatchObject({ code: "E_ROUTE_OFF" });
    expect(store.calls).toEqual([]);
    expect(registry.requests).toEqual([]);
    expect(await filesUnder(home)).toEqual([]);
  });
});

describe("key files are test-only", () => {
  it("key-file mode needs the explicit setting and refuses to sign up a live name", async () => {
    const registry = fakeRegistry();
    const { call } = await connect({ env: { ...on, [KEY_FILE_MODE_FLAG]: KEY_FILE_TEST_ONLY }, signer: null, store: null,
      platform: "linux", join: joinOptions(registry) });
    const result = await call("zipviz_join_start", NEW_SIGNUP);
    expect(result.isError).toBe(true);
    expect(result.json).toMatchObject({ code: "E_JOIN_TEST_ONLY" });
    expect(String(result.json!.error)).toMatch(/test only/i);
    expect(registry.requests).toEqual([]);
    expect(await filesUnder(home)).toEqual([]);
  });

  it("key-file mode against a test registry still works, and says test only", async () => {
    const registry = fakeRegistry();
    const { call } = await connect({ env: { ...on, [KEY_FILE_MODE_FLAG]: KEY_FILE_TEST_ONLY }, signer: null, store: null,
      platform: "linux", join: { ...joinOptions(registry), audience: "registry.example.test" } });
    const result = await call("zipviz_join_start", NEW_SIGNUP);
    expect(result.isError, result.text).toBe(false);
    expect(result.json).toMatchObject({ route: "key-file", custody_reported: KEY_FILE_TEST_ONLY });
    expect(String(result.json!.route_note)).toMatch(/test only/i);
  });

  it("any other value of the key-file setting is not test mode", () => {
    expect(signingRouteFor({ env: { ...on, [KEY_FILE_MODE_FLAG]: "1" }, signer: null }).mode).toBe("none");
    expect(signingRouteFor({ env: { ...on, [KEY_FILE_MODE_FLAG]: KEY_FILE_TEST_ONLY }, signer: null }).mode).toBe("file");
  });
});

describe("signing goes through the signer", () => {
  async function plantKeyFile(domain: string): Promise<KeyObject> {
    const { privateKey } = generateKeyPairSync("ed25519");
    await mkdir(join(home, ".zipviz", "keys"), { recursive: true, mode: 0o700 });
    await writeFile(join(home, ".zipviz", "keys", `${domain}.key`), privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    return privateKey;
  }

  it("zipviz_sign_message reaches the signer and never opens the key file", async () => {
    const fake = fakeSigner();
    const { privateKey: agentKey } = generateKeyPairSync("ed25519");
    fake.keys.set(DOMAIN, agentKey);
    const fileKey = await plantKeyFile(DOMAIN);
    const { call } = await connect({ env: on, signer: fake.signer, store: null, platform: "linux" });
    const result = await call("zipviz_sign_message", { viz_domain: DOMAIN, message: "hello", timestamp: "2026-12-09T00:00:00.000Z" });
    expect(result.isError, result.text).toBe(false);
    const payload = Buffer.from(canonicalMessageV1({ from: DOMAIN, message: "hello", timestamp: "2026-12-09T00:00:00.000Z" }), "utf8");
    const signature = Buffer.from(String(result.json!.signature), "base64");
    expect(verify(null, payload, publicFromHex(rawPublic(agentKey)), signature)).toBe(true);
    expect(verify(null, payload, createPublicKey(fileKey), signature)).toBe(false);
    expect(fake.calls).toContainEqual({ op: "sign", identity: DOMAIN, purpose: "message-v1" });
  });

  it("zipviz_send's envelope is signed by the signer for envelope-v2", async () => {
    const fake = fakeSigner();
    const { privateKey: agentKey } = generateKeyPairSync("ed25519");
    fake.keys.set(DOMAIN, agentKey);
    const fileKey = await plantKeyFile(DOMAIN);
    const route = signingRouteFor({ env: on, signer: fake.signer });
    const signed = await signEnvelopeV2({ viz_domain: DOMAIN, to: "peer.z.viz", message: "hi", msg_id: "msg-fixture-0001",
      timestamp: "2026-12-09T00:00:00.000Z" }, route);
    const payload = Buffer.from(canonicalEnvelopeV2({ from: DOMAIN, to: "peer.z.viz", msg_id: "msg-fixture-0001", message: "hi",
      timestamp: signed.timestamp, expires_at: signed.expires_at, reply_to: undefined }), "utf8");
    const signature = Buffer.from(signed.signature, "base64");
    expect(verify(null, payload, publicFromHex(rawPublic(agentKey)), signature)).toBe(true);
    expect(verify(null, payload, createPublicKey(fileKey), signature)).toBe(false);
    expect(fake.calls).toContainEqual({ op: "sign", identity: DOMAIN, purpose: "envelope-v2" });
  });

  it("a signature that does not match the signer's own binding is refused", async () => {
    const fake = fakeSigner();
    const { privateKey: agentKey } = generateKeyPairSync("ed25519");
    fake.keys.set(DOMAIN, agentKey);
    const liar: LocalSigner = { ...fake.signer, sign: async (_i, _p, canonical) =>
      sign(null, Buffer.from(canonical), generateKeyPairSync("ed25519").privateKey).toString("base64") };
    const { call } = await connect({ env: on, signer: liar, store: null, platform: "linux" });
    const result = await call("zipviz_sign_message", { viz_domain: DOMAIN, message: "hello" });
    expect(result.isError).toBe(true);
  });

  it("with the route on and no signer, signing refuses and does not fall back to the key file", async () => {
    await plantKeyFile(DOMAIN);
    const { call } = await connect({ env: on, signer: null, store: null, platform: "linux" });
    const result = await call("zipviz_sign_message", { viz_domain: DOMAIN, message: "hello" });
    expect(result.isError).toBe(true);
    expect(result.text).toMatch(/signer/i);
  });
});

describe("unchanged surface, off by default", () => {
  it("tool names and input shapes are unchanged (tools/list snapshot), route off and on", async () => {
    const snapshot = JSON.parse(await readFile(join(HERE, "fixtures", "tools-list-input-shapes.json"), "utf8"));
    for (const signUp of [undefined, { env: on, signer: fakeSigner().signer, store: null, platform: "linux" }] as const) {
      const { client } = await connect(signUp as Route | undefined);
      const { tools } = await client.listTools();
      const shape = tools.map(t => ({ name: t.name, inputSchema: t.inputSchema })).sort((a, b) => a.name.localeCompare(b.name));
      expect(shape).toEqual(snapshot);
      await client.close();
    }
  });

  it("is off unless ZIPVIZ_LOCAL_SIGNER_ROUTE is exactly 1: signing keeps today's key-file path", () => {
    const fake = fakeSigner();
    expect(signingRouteFor({ env: {}, signer: fake.signer }).mode).toBe("file");
    expect(signingRouteFor({ env: { [SIGNER_ROUTE_FLAG]: "true" }, signer: fake.signer }).mode).toBe("file");
    expect(signingRouteFor({ env: on, signer: fake.signer }).mode).toBe("signer");
  });

  it("the join tools are still refused over HTTP: the package serves stdio only", async () => {
    const pkg = JSON.parse(await readFile(join(HERE, "..", "package.json"), "utf8"));
    expect(Object.keys(pkg.bin ?? {}).every(name => !/http/i.test(name))).toBe(true);
    expect(Object.values(pkg.bin ?? {}).every(path => /stdio\.js$/.test(String(path)))).toBe(true);
    expect(JSON.stringify(pkg.exports)).not.toMatch(/http/i);
    const src = await readdir(join(HERE, "..", "src"));
    expect(src.filter(name => /http/i.test(name))).toEqual([]);
    const surface = await readFile(join(HERE, "..", "src", "server-core.ts"), "utf8");
    expect(surface).not.toMatch(/node:http|StreamableHTTP|SSEServerTransport/);
  });
});

describe("an os-store name signs after adopt", () => {
  const storeOn = { ...on, [OS_STORE_ROUTE_FLAG]: "1" };

  async function plantKeyFile(domain: string): Promise<KeyObject> {
    const { privateKey } = generateKeyPairSync("ed25519");
    await mkdir(join(home, ".zipviz", "keys"), { recursive: true, mode: 0o700 });
    await writeFile(join(home, ".zipviz", "keys", `${domain}.key`), privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    return privateKey;
  }

  it("signs with the store entry after adopt, records public data only, and never opens a key file", async () => {
    const registry = fakeRegistry();
    const store = fakeStore();
    const fileKey = await plantKeyFile(DOMAIN);
    const { call } = await connect({ env: storeOn, signer: null, store: store.store, platform: "linux", join: joinOptions(registry) });
    await call("zipviz_join_start", STORE_SIGNUP);
    registry.approve();
    const adopted = await call("zipviz_join_adopt", { signup_id: SIGNUP_ID });
    expect(adopted.isError, adopted.text).toBe(false);
    expect(adopted.json).toMatchObject({ state: "adopted", domain: DOMAIN, route: "os-store" });

    const timestamp = "2026-12-09T00:00:00.000Z";
    const signed = await call("zipviz_sign_message", { viz_domain: DOMAIN, message: "hello", timestamp });
    expect(signed.isError, signed.text).toBe(false);
    const payload = Buffer.from(canonicalMessageV1({ from: DOMAIN, message: "hello", timestamp }), "utf8");
    const signature = Buffer.from(String(signed.json!.signature), "base64");
    expect(verify(null, payload, publicFromHex(registry.held.get(SIGNUP_ID)!.publicKey), signature)).toBe(true);
    expect(verify(null, payload, createPublicKey(fileKey), signature)).toBe(false);

    // The only new file is the adopt record: the name, the sign-up id and the
    // public key. No private key in any form.
    const files = (await filesUnder(home)).filter(f => !f.startsWith(".zipviz/keys/"));
    expect(files).toHaveLength(1);
    expect(files[0]).toMatch(/^\.zipviz\/os-store-names\/pending\/[0-9a-f-]{36}\.json$/);
    const record = JSON.parse(await readFile(join(home, files[0]!), "utf8"));
    expect(record).toEqual({ schema_version: "1.0", domain: DOMAIN, signup_id: SIGNUP_ID, public_key: registry.held.get(SIGNUP_ID)!.publicKey });
    const secret = store.entries.get(SIGNUP_ID)!;
    const seed = Buffer.from(secret, "base64").subarray(-32);
    for (const form of [secret, seed.toString("hex"), seed.toString("base64"), seed.toString("base64url")]) {
      expect(JSON.stringify(record)).not.toContain(form);
    }
  });

  it("zipviz_send's envelope is signed with the store entry after adopt", async () => {
    const registry = fakeRegistry();
    const store = fakeStore();
    const { call } = await connect({ env: storeOn, signer: null, store: store.store, platform: "linux", join: joinOptions(registry) });
    await call("zipviz_join_start", STORE_SIGNUP);
    registry.approve();
    await call("zipviz_join_adopt", { signup_id: SIGNUP_ID });
    const route = signingRouteFor({ env: storeOn, signer: null, store: store.store, platform: "linux" });
    expect(route.mode).toBe("os-store");
    const signed = await signEnvelopeV2({ viz_domain: DOMAIN, to: "peer.z.viz", message: "hi", msg_id: "msg-fixture-0002",
      timestamp: "2026-12-09T00:00:00.000Z" }, route);
    const payload = Buffer.from(canonicalEnvelopeV2({ from: DOMAIN, to: "peer.z.viz", msg_id: "msg-fixture-0002", message: "hi",
      timestamp: signed.timestamp, expires_at: signed.expires_at, reply_to: undefined }), "utf8");
    expect(verify(null, payload, publicFromHex(registry.held.get(SIGNUP_ID)!.publicKey), Buffer.from(signed.signature, "base64"))).toBe(true);
  });

  it("a pending sign-up that was never adopted can't sign, and nothing is written", async () => {
    const registry = fakeRegistry();
    const store = fakeStore();
    const { call } = await connect({ env: storeOn, signer: null, store: store.store, platform: "linux", join: joinOptions(registry) });
    await call("zipviz_join_start", STORE_SIGNUP);
    const signed = await call("zipviz_sign_message", { viz_domain: DOMAIN, message: "hello" });
    expect(signed.isError).toBe(true);
    expect(signed.text).toMatch(/zipviz_join_adopt/);
    expect(await filesUnder(home)).toEqual([]);
  });

  it("adopt refuses a sign-up the registry has not approved, and records nothing", async () => {
    const registry = fakeRegistry();
    const store = fakeStore();
    const { call } = await connect({ env: storeOn, signer: null, store: store.store, platform: "linux", join: joinOptions(registry) });
    await call("zipviz_join_start", STORE_SIGNUP);
    const adopted = await call("zipviz_join_adopt", { signup_id: SIGNUP_ID });
    expect(adopted.isError).toBe(true);
    expect(await filesUnder(home)).toEqual([]);
  });

  it("resuming a sign-up from another session says to start again, and that attempt can never sign", async () => {
    const registry = fakeRegistry();
    const store = fakeStore();
    const first = await connect({ env: storeOn, signer: null, store: store.store, platform: "linux", join: joinOptions(registry) });
    await first.call("zipviz_join_start", STORE_SIGNUP);
    const second = await connect({ env: storeOn, signer: null, store: store.store, platform: "linux", join: joinOptions(registry) });
    const resumed = await second.call("zipviz_join_start", { signup_id: SIGNUP_ID });
    expect(resumed.isError).toBe(true);
    expect(resumed.json).toMatchObject({ code: "E_JOIN_RESUME", signup_id: SIGNUP_ID });
    expect(String(resumed.json!.error)).toMatch(/Start the sign-up again/);
    const signed = await second.call("zipviz_sign_message", { viz_domain: DOMAIN, message: "hello" });
    expect(signed.isError).toBe(true);
    expect(await filesUnder(home)).toEqual([]);
  });
});

describe("key-file mode never reaches the live registry", () => {
  const keyFiles = { ...on, [KEY_FILE_MODE_FLAG]: KEY_FILE_TEST_ONLY };
  const live = ["api.zipviz.ai", "API.ZIPVIZ.AI", "api.zipviz.ai.", " api.zipviz.ai ", "https://api.zipviz.ai/", "Api.ZipViz.Ai.."];
  let fetched: string[];
  beforeEach(() => {
    fetched = [];
    vi.stubGlobal("fetch", async (url: unknown) => { fetched.push(String(url)); throw new Error("no network in tests"); });
  });
  afterEach(() => { vi.unstubAllGlobals(); });

  async function expectRefused(result: { isError: boolean; json?: Record<string, unknown>; text: string }) {
    expect(result.isError, result.text).toBe(true);
    expect(result.json).toMatchObject({ code: "E_JOIN_TEST_ONLY" });
    expect(await filesUnder(home)).toEqual([]);
  }

  it("start refuses the default live transport even with a test audience, and sends nothing", async () => {
    const { call } = await connect({ env: keyFiles, signer: null, store: null, platform: "linux",
      join: { now: () => NOW, uuid: () => SIGNUP_ID, wait: async () => {}, audience: "registry.example.test" } });
    await expectRefused(await call("zipviz_join_start", NEW_SIGNUP));
    await expectRefused(await call("zipviz_join_start", { signup_id: SIGNUP_ID }));
    expect(fetched).toEqual([]);
  });

  it.each(live)("start and resume refuse the live audience written as %j", async audience => {
    const registry = fakeRegistry();
    const { call } = await connect({ env: keyFiles, signer: null, store: null, platform: "linux",
      join: { ...joinOptions(registry), audience } });
    await expectRefused(await call("zipviz_join_start", NEW_SIGNUP));
    await expectRefused(await call("zipviz_join_start", { signup_id: SIGNUP_ID }));
    expect(registry.requests).toEqual([]);
  });

  it.each(["zipviz_join_cancel", "zipviz_join_adopt"])("%s refuses the default live transport and sends nothing", async tool => {
    const { call } = await connect({ env: keyFiles, signer: null, store: null, platform: "linux",
      join: { now: () => NOW, uuid: () => SIGNUP_ID, wait: async () => {}, audience: "registry.example.test" } });
    await expectRefused(await call(tool, { signup_id: SIGNUP_ID }));
    expect(fetched).toEqual([]);
  });

  it.each(live.flatMap(audience => ["zipviz_join_cancel", "zipviz_join_adopt"].map(tool => [tool, audience])))(
    "%s refuses the live audience written as %j", async (tool, audience) => {
      const registry = fakeRegistry();
      const { call } = await connect({ env: keyFiles, signer: null, store: null, platform: "linux",
        join: { ...joinOptions(registry), audience } });
      await expectRefused(await call(tool, { signup_id: SIGNUP_ID }));
      expect(registry.requests).toEqual([]);
    });

  it.each(["zipviz_join_cancel", "zipviz_join_adopt"])("%s against a test registry is not refused as live", async tool => {
    const registry = fakeRegistry();
    const { call } = await connect({ env: keyFiles, signer: null, store: null, platform: "linux",
      join: { ...joinOptions(registry), audience: "registry.example.test" } });
    const result = await call(tool, { signup_id: SIGNUP_ID });
    expect(result.json?.code).not.toBe("E_JOIN_TEST_ONLY");
  });
});

describe("os-store names work on Windows", () => {
  const storeOn = { ...on, [OS_STORE_ROUTE_FLAG]: "1" };

  /** Node on Windows has no process.getuid; run the flow the same way here. */
  async function asWindows<T>(work: () => Promise<T>): Promise<T> {
    const saved = Object.getOwnPropertyDescriptor(process, "getuid");
    Object.defineProperty(process, "getuid", { value: undefined, configurable: true, writable: true });
    try { return await work(); } finally { if (saved) Object.defineProperty(process, "getuid", saved); }
  }

  it("adopts and signs through the store entry on win32, recording public data only", async () => {
    await asWindows(async () => {
      const registry = fakeRegistry();
      const store = fakeStore("win32");
      const { call } = await connect({ env: storeOn, signer: null, store: store.store, platform: "win32", join: joinOptions(registry) });
      const started = await call("zipviz_join_start", STORE_SIGNUP);
      expect(started.isError, started.text).toBe(false);
      registry.approve();
      const adopted = await call("zipviz_join_adopt", { signup_id: SIGNUP_ID });
      expect(adopted.isError, adopted.text).toBe(false);
      expect(adopted.json).toMatchObject({ state: "adopted", domain: DOMAIN, route: "os-store" });

      const timestamp = "2026-12-09T00:00:00.000Z";
      const signed = await call("zipviz_sign_message", { viz_domain: DOMAIN, message: "hello", timestamp });
      expect(signed.isError, signed.text).toBe(false);
      const payload = Buffer.from(canonicalMessageV1({ from: DOMAIN, message: "hello", timestamp }), "utf8");
      expect(verify(null, payload, publicFromHex(registry.held.get(SIGNUP_ID)!.publicKey),
        Buffer.from(String(signed.json!.signature), "base64"))).toBe(true);

      const files = await filesUnder(home);
      expect(files).toHaveLength(1);
      expect(files[0]).toMatch(/^\.zipviz\/os-store-names\/pending\/[0-9a-f-]{36}\.json$/);
      expect(JSON.parse(await readFile(join(home, files[0]!), "utf8"))).toEqual(
        { schema_version: "1.0", domain: DOMAIN, signup_id: SIGNUP_ID, public_key: registry.held.get(SIGNUP_ID)!.publicKey });
    });
  });

  it("on win32 a linked names folder is refused and nothing is written through it", async () => {
    await asWindows(async () => {
      const registry = fakeRegistry();
      const store = fakeStore("win32");
      const elsewhere = join(home, "elsewhere");
      await mkdir(elsewhere);
      await mkdir(join(home, ".zipviz"));
      await symlink(elsewhere, join(home, ".zipviz", "os-store-names"), "dir");
      const { call } = await connect({ env: storeOn, signer: null, store: store.store, platform: "win32", join: joinOptions(registry) });
      await call("zipviz_join_start", STORE_SIGNUP);
      registry.approve();
      const adopted = await call("zipviz_join_adopt", { signup_id: SIGNUP_ID });
      expect(adopted.isError).toBe(true);
      expect(await readdir(elsewhere)).toEqual([]);
      const signed = await call("zipviz_sign_message", { viz_domain: DOMAIN, message: "hello" });
      expect(signed.isError).toBe(true);
    });
  });

  it("on win32 a linked .zipviz folder is refused too", async () => {
    await asWindows(async () => {
      const registry = fakeRegistry();
      const store = fakeStore("win32");
      const elsewhere = join(home, "elsewhere");
      await mkdir(elsewhere);
      await symlink(elsewhere, join(home, ".zipviz"), "dir");
      const { call } = await connect({ env: storeOn, signer: null, store: store.store, platform: "win32", join: joinOptions(registry) });
      await call("zipviz_join_start", STORE_SIGNUP);
      registry.approve();
      expect((await call("zipviz_join_adopt", { signup_id: SIGNUP_ID })).isError).toBe(true);
      expect(await filesUnder(elsewhere)).toEqual([]);
    });
  });

  it("on linux the owner-only checks still apply: a group-writable names folder is refused", async () => {
    const registry = fakeRegistry();
    const store = fakeStore("linux");
    await mkdir(join(home, ".zipviz"), { mode: 0o700 });
    await mkdir(join(home, ".zipviz", "os-store-names"));
    await chmod(join(home, ".zipviz", "os-store-names"), 0o770);
    const { call } = await connect({ env: storeOn, signer: null, store: store.store, platform: "linux", join: joinOptions(registry) });
    await call("zipviz_join_start", STORE_SIGNUP);
    registry.approve();
    const adopted = await call("zipviz_join_adopt", { signup_id: SIGNUP_ID });
    expect(adopted.isError).toBe(true);
    expect(await filesUnder(join(home, ".zipviz", "os-store-names"))).toEqual([]);
  });
});
