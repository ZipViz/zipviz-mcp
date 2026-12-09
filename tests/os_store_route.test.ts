// ELU-1259: the OS password store route for Windows and Linux without admin.
// Fake stores only: no real keyring, Credential Manager or registry is touched.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import * as route from "../src/os-store.js";
import {
  OS_STORE_ROUTE_FLAG, OS_STORE_WARNING, OsStore, OsStoreError, chooseSignUpRoute, osStoreAdopt,
  osStoreRouteEnabled, osStoreSignUp, probeOsStore, ROUTE_MESSAGES, LINUX_SECRET_TOOL, OS_STORE_SERVICE,
  windowsPowerShellPath, type StoreCall, type ToolResult,
} from "../src/os-store.js";
import { boundDigest, canonicalize, makeStart, parseStart, type StartFields } from "../src/lib/join-codec.js";
import { generateKeyPairSync } from "node:crypto";
import { createClientServer } from "../src/server-core.js";

/** Every relative import reachable from `entry` (same rule as client_surface.test.ts). */
function importClosure(entry: string): Set<string> {
  const pattern =
    /(?:import|export)\s[^'"]*?from\s*['"]([^'"]+)['"]|import\s*\(\s*['"]([^'"]+)['"]\s*\)|import\s+['"]([^'"]+)['"]/g;
  const seen = new Set<string>();
  const todo = [resolve(entry)];
  while (todo.length > 0) {
    const file = todo.pop()!;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const match of readFileSync(file, "utf8").matchAll(pattern)) {
      const spec = match[1] ?? match[2] ?? match[3];
      if (spec.startsWith(".")) todo.push(resolve(dirname(file), spec.replace(/\.js$/, ".ts")));
    }
  }
  return seen;
}

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const vectors = JSON.parse(readFileSync(join(ROOT, "test-vectors/os-store-route-v1.json"), "utf8"));

const SIGNUP_ID = "7d1e2c3b-4a5f-4e6d-8c7b-9a8f7e6d5c4b";
const FIELDS: StartFields = { name: "fixture", owner_email: "owner@example.test", runtime: "other", introduced_by: null };
const REF = { kind: "signer-label", value: "sl1_AAAAAAAAAAAAAAAAAAAAAA" } as const;
const AUDIENCE = "https://registry.example.test";
const WIN_TOOL = windowsPowerShellPath({ SystemRoot: "C:\\Windows" });

type Mode = { refuseRead?: boolean; refuseWrite?: boolean; badSecret?: boolean; missing?: boolean; unavailable?: boolean };

/** A fake secret-tool / PowerShell pair. Records every call. Keyed by account. */
function fakeStore(mode: Mode = {}) {
  const entries = new Map<string, string>();
  const calls: StoreCall[] = [];
  const decode = (args: readonly string[]) => {
    const i = args.indexOf("-EncodedCommand");
    return i < 0 ? "" : Buffer.from(args[i + 1], "base64").toString("utf16le");
  };
  const runner = (call: StoreCall): ToolResult => {
    calls.push(call);
    if (mode.missing) return { status: null, stdout: "", missing: true };
    if (call.file === LINUX_SECRET_TOOL) {
      const account = call.args[call.args.indexOf("account") + 1];
      if (call.args[0] === "lookup") {
        if (mode.refuseRead) return { status: 1, stdout: "", missing: false };
        const secret = entries.get(account);
        if (secret === undefined) return { status: 1, stdout: "", missing: false };
        return { status: 0, stdout: mode.badSecret ? "not a key\n" : secret, missing: false };
      }
      if (call.args[0] === "store") {
        if (mode.refuseWrite) return { status: 1, stdout: "", missing: false };
        entries.set(account, call.input);
        return { status: 0, stdout: "", missing: false };
      }
      return { status: 2, stdout: "", missing: false };
    }
    if (call.file === WIN_TOOL) {
      const script = decode(call.args);
      if (mode.unavailable) return { status: 3, stdout: "", missing: false };
      const op = /^\$op = '([a-z]+)'$/m.exec(script)?.[1];
      const target = /^\$target = '([^']+)'$/m.exec(script)?.[1] ?? "";
      const account = target.slice(`${OS_STORE_SERVICE}/`.length);
      if (op === "read") {
        if (mode.refuseRead) return { status: 2, stdout: "", missing: false };
        const secret = entries.get(account);
        if (secret === undefined) return { status: 1, stdout: "", missing: false };
        return { status: 0, stdout: mode.badSecret ? "not a key" : secret, missing: false };
      }
      if (op === "write") {
        if (mode.refuseWrite) return { status: 2, stdout: "", missing: false };
        entries.set(account, call.input.replace(/\r?\n$/, ""));
        return { status: 0, stdout: "", missing: false };
      }
      return { status: 2, stdout: "", missing: false };
    }
    return { status: null, stdout: "", missing: true };
  };
  return { entries, calls, runner, decode };
}

/** A fake registry: checks the signed start, holds it, and lets the test approve it. */
function fakeRegistry() {
  const held = new Map<string, { public_key: string; body: Record<string, unknown> }>();
  const sent: string[] = [];
  return {
    sent,
    async send(bytes: string) {
      sent.push(bytes);
      const request = parseStart(bytes);
      held.set(request.proof.signup_id, { public_key: request.proof.public_key, body: JSON.parse(bytes) });
      return { status: 202 };
    },
    body: (id: string) => held.get(id)?.body,
    approve(id: string) {
      const entry = held.get(id)!;
      return { signup_id: id, state: "approved", viz_domain: "fixture.example.viz", public_key: entry.public_key };
    },
  };
}

function storeFor(platform: "linux" | "win32", fake: ReturnType<typeof fakeStore>, expected?: Record<string, string>) {
  return new OsStore({ platform, runner: fake.runner, env: { SystemRoot: "C:\\Windows", DBUS_SESSION_BUS_ADDRESS: "unix:path=/fake" }, expected });
}

/** Every encoding of the private key a leak could take. */
function secretForms(pkcs8Base64: string): string[] {
  const der = Buffer.from(pkcs8Base64, "base64");
  const seed = der.subarray(-32);
  return [pkcs8Base64, der.toString("hex"), seed.toString("hex"), seed.toString("base64"), seed.toString("base64url"),
    der.toString("base64url")];
}

let logged: string[] = [];
beforeEach(() => {
  logged = [];
  const capture = (...parts: unknown[]) => { logged.push(parts.map(String).join(" ")); };
  for (const level of ["log", "info", "warn", "error", "debug"] as const) vi.spyOn(console, level).mockImplementation(capture);
  vi.spyOn(process.stdout, "write").mockImplementation((chunk: unknown) => { logged.push(String(chunk)); return true; });
  vi.spyOn(process.stderr, "write").mockImplementation((chunk: unknown) => { logged.push(String(chunk)); return true; });
});
afterEach(() => { vi.restoreAllMocks(); });

async function signUpOn(platform: "linux" | "win32") {
  const fake = fakeStore();
  const registry = fakeRegistry();
  const shown: string[] = [];
  const envBefore = JSON.stringify(process.env);
  const result = await osStoreSignUp({
    store: storeFor(platform, fake), show: text => { shown.push(text); },
    fields: FIELDS, platform: "mcp", platformRef: REF, signupId: SIGNUP_ID, issuedAt: 1_765_000_000_000,
    audience: AUDIENCE, send: registry.send,
  });
  return { fake, registry, shown, result, envBefore };
}

describe("ELU-1259 shared route vectors", () => {
  it("are synthetic and test-only", () => {
    expect(vectors.test_only).toBe(true);
    expect(vectors.custody_reported).toBe("os-store");
    expect(vectors.flag).toBe(OS_STORE_ROUTE_FLAG);
  });

  for (const vector of vectors.route) {
    it(`route: ${vector.name}`, () => {
      const choice = chooseSignUpRoute({
        platform: vector.input.platform, signerInstalled: vector.input.signer_installed,
        storeAvailable: vector.input.store_available, enabled: vector.input.enabled,
      });
      expect(choice.route).toBe(vector.expect.route);
      if (vector.expect.code) {
        expect(choice).toMatchObject({ code: vector.expect.code });
        expect((choice as { message: string }).message).toBe(ROUTE_MESSAGES[vector.expect.code as keyof typeof ROUTE_MESSAGES]);
      }
      if (choice.route === "os-store") expect(choice.warning).toBe(OS_STORE_WARNING);
    });
  }

  it("never offers a key file, whatever the input", () => {
    for (const platform of ["linux", "win32", "darwin", "freebsd"]) {
      for (const signerInstalled of [true, false]) for (const storeAvailable of [true, false]) for (const enabled of [true, false]) {
        const choice = chooseSignUpRoute({ platform, signerInstalled, storeAvailable, enabled });
        expect(["signer", "os-store", "none"]).toContain(choice.route);
      }
    }
  });

  it("points a Linux machine with no keyring to the server signer", () => {
    expect(ROUTE_MESSAGES.E_ROUTE_NO_KEYRING).toMatch(/server signer/);
    expect(ROUTE_MESSAGES.E_ROUTE_NO_KEYRING).not.toMatch(/key file/i);
  });
});

describe("ELU-1259 switched off by default", () => {
  it("is off unless the flag is exactly 1", () => {
    expect(osStoreRouteEnabled({})).toBe(false);
    expect(osStoreRouteEnabled({ [OS_STORE_ROUTE_FLAG]: "0" })).toBe(false);
    expect(osStoreRouteEnabled({ [OS_STORE_ROUTE_FLAG]: "true" })).toBe(false);
    expect(osStoreRouteEnabled({ [OS_STORE_ROUTE_FLAG]: "1" })).toBe(true);
  });
});

describe("ELU-1259 store probe", () => {
  it("finds a Linux keyring only with secret-tool and a session bus", () => {
    const has = (path: string) => path === LINUX_SECRET_TOOL;
    expect(probeOsStore("linux", { DBUS_SESSION_BUS_ADDRESS: "unix:path=/fake" }, has)).toBe(true);
    expect(probeOsStore("linux", {}, has)).toBe(false);
    expect(probeOsStore("linux", { DBUS_SESSION_BUS_ADDRESS: "unix:path=/fake" }, () => false)).toBe(false);
  });

  it("finds Windows Credential Manager through the in-box PowerShell", () => {
    expect(probeOsStore("win32", { SystemRoot: "C:\\Windows" }, path => path === WIN_TOOL)).toBe(true);
    expect(probeOsStore("win32", { SystemRoot: "C:\\Windows" }, () => false)).toBe(false);
  });

  it("never reports a store on a Mac", () => {
    expect(probeOsStore("darwin", {}, () => true)).toBe(false);
  });
});

describe.each(["linux", "win32"] as const)("ELU-1259 sign-up with no signer on %s", platform => {
  it("is live against the fake registry, and the private key is nowhere but the store's standard input", async () => {
    const { fake, registry, shown, result, envBefore } = await signUpOn(platform);
    const adopt = await osStoreAdopt(storeFor(platform, fake), SIGNUP_ID, registry.approve(SIGNUP_ID));
    expect(adopt).toEqual({ decision: "adopt", viz_domain: "fixture.example.viz" });
    expect(shown).toEqual([OS_STORE_WARNING]);

    const writes = fake.calls.filter(call => call.input.length > 0);
    expect(writes).toHaveLength(1);
    const stored = [...fake.entries.values()][0];
    const forms = secretForms(stored);
    const elsewhere = [
      ...fake.calls.flatMap(call => [call.file, ...call.args, fake.decode(call.args), JSON.stringify(call.env)]),
      ...registry.sent, JSON.stringify(result), ...logged, ...shown, JSON.stringify(process.env), envBefore,
    ].join("\n");
    for (const form of forms) expect(elsewhere).not.toContain(form);
    expect(result.publicKey).toBe(registry.approve(SIGNUP_ID).public_key);
  });

  it("signs the sign-up request with custody os-store, bound into the proof", async () => {
    const { registry } = await signUpOn(platform);
    const body = registry.body(SIGNUP_ID)!;
    expect(body.custody_reported).toBe("os-store");
    expect(body.platform).toBe("mcp");
    expect(body.platform_ref).toEqual(REF);
    const tampered = registry.sent[0].replace('"custody_reported":"os-store"', '"custody_reported":"mac-app"');
    expect(() => parseStart(tampered)).toThrow(expect.objectContaining({ code: "E_SIGNUP_PROOF" }));
  });

  it("shows the warning exactly, before anything touches the store", async () => {
    const fake = fakeStore();
    const order: string[] = [];
    const store = new OsStore({ platform, env: { SystemRoot: "C:\\Windows", DBUS_SESSION_BUS_ADDRESS: "unix:path=/fake" },
      runner: call => { order.push("store"); return fake.runner(call); } });
    await osStoreSignUp({ store, show: text => { order.push(`show:${text}`); }, fields: FIELDS, platform: "mcp",
      platformRef: REF, signupId: SIGNUP_ID, issuedAt: 1, audience: AUDIENCE, send: fakeRegistry().send });
    expect(order[0]).toBe(`show:${OS_STORE_WARNING}`);
    expect(order.filter(step => step.startsWith("show:"))).toHaveLength(1);
  });

  it("stops with E_STORE_UNAVAILABLE when there is no store, and writes and sends nothing", async () => {
    const fake = fakeStore({ missing: true });
    const registry = fakeRegistry();
    await expect(osStoreSignUp({ store: storeFor(platform, fake), show: () => {}, fields: FIELDS, platform: "mcp",
      platformRef: REF, signupId: SIGNUP_ID, issuedAt: 1, audience: AUDIENCE, send: registry.send }))
      .rejects.toMatchObject({ code: "E_STORE_UNAVAILABLE" });
    expect(fake.calls.filter(call => call.input.length > 0)).toHaveLength(0);
    expect(registry.sent).toHaveLength(0);
  });

  it("stops with E_STORE_REFUSED when the store refuses the write, and sends nothing", async () => {
    const fake = fakeStore({ refuseWrite: true });
    const registry = fakeRegistry();
    await expect(osStoreSignUp({ store: storeFor(platform, fake), show: () => {}, fields: FIELDS, platform: "mcp",
      platformRef: REF, signupId: SIGNUP_ID, issuedAt: 1, audience: AUDIENCE, send: registry.send }))
      .rejects.toMatchObject({ code: "E_STORE_REFUSED" });
    expect(registry.sent).toHaveLength(0);
  });

  it("signing stops with E_STORE_REFUSED when the store is locked", async () => {
    const { fake } = await signUpOn(platform);
    const locked = fakeStore({ refuseRead: true });
    for (const [k, v] of fake.entries) locked.entries.set(k, v);
    expect(() => storeFor(platform, locked).signSync(SIGNUP_ID, Buffer.from("x"))).toThrow(
      expect.objectContaining({ code: "E_STORE_REFUSED" }));
  });

  it("refuses a stored value that is not a key", async () => {
    const { fake } = await signUpOn(platform);
    const bad = fakeStore({ badSecret: true });
    for (const [k, v] of fake.entries) bad.entries.set(k, v);
    expect(() => storeFor(platform, bad).signSync(SIGNUP_ID, Buffer.from("x"))).toThrow(
      expect.objectContaining({ code: "E_STORE_KEY_INVALID" }));
  });

  it("refuses when the stored key does not match the registry", async () => {
    const { fake, registry } = await signUpOn(platform);
    const other = "ab".repeat(32);
    const approval = { ...registry.approve(SIGNUP_ID), public_key: other };
    expect(await osStoreAdopt(storeFor(platform, fake), SIGNUP_ID, approval))
      .toEqual({ decision: "refuse", code: "E_ADOPT_KEY_MISMATCH" });
    expect(() => storeFor(platform, fake, { [SIGNUP_ID]: other }).signSync(SIGNUP_ID, Buffer.from("x"))).toThrow(
      expect.objectContaining({ code: "E_STORE_KEY_MISMATCH" }));
  });

  it("never overwrites an existing entry", async () => {
    const { fake } = await signUpOn(platform);
    await expect(osStoreSignUp({ store: storeFor(platform, fake), show: () => {}, fields: FIELDS, platform: "mcp",
      platformRef: REF, signupId: SIGNUP_ID, issuedAt: 1, audience: AUDIENCE, send: fakeRegistry().send }))
      .rejects.toMatchObject({ code: "E_STORE_EXISTS" });
    expect(fake.calls.filter(call => call.input.length > 0)).toHaveLength(1);
  });

  it("errors carry fixed messages only", async () => {
    const error = new OsStoreError("E_STORE_REFUSED");
    expect(error.message).not.toMatch(/[A-Za-z0-9+/]{40,}/);
  });
});

describe("ELU-1259 store tool calls", () => {
  it("calls secret-tool by absolute path, with a minimal environment", async () => {
    const { fake } = await signUpOn("linux");
    for (const call of fake.calls) {
      expect(call.file).toBe(LINUX_SECRET_TOOL);
      expect(Object.keys(call.env).sort()).toEqual(expect.arrayContaining(["PATH"]));
      expect(call.env.PATH).toBe("/usr/bin:/bin");
    }
  });

  it("calls the in-box Windows PowerShell by absolute path, with no profile and a fixed script", async () => {
    const { fake } = await signUpOn("win32");
    for (const call of fake.calls) {
      expect(call.file).toBe("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
      expect(call.args.slice(0, 6)).toEqual(["-NoProfile", "-NonInteractive", "-NoLogo", "-ExecutionPolicy", "Bypass", "-EncodedCommand"]);
      const script = fake.decode(call.args);
      expect(script).toMatch(/CredReadW|CredWriteW/);
      expect(script).toMatch(/CRED_PERSIST_LOCAL_MACHINE|Persist = 2/);
    }
  });

  it("refuses a SystemRoot that is not a plain drive path", () => {
    expect(() => windowsPowerShellPath({ SystemRoot: "\\\\server\\share" })).toThrow(expect.objectContaining({ code: "E_STORE_UNAVAILABLE" }));
    expect(() => windowsPowerShellPath({ SystemRoot: "C:\\Win\"dows" })).toThrow(expect.objectContaining({ code: "E_STORE_UNAVAILABLE" }));
    expect(windowsPowerShellPath({})).toBe("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  });

  it("is not switched on for macOS", () => {
    expect(() => new OsStore({ platform: "darwin", runner: fakeStore().runner }).signSync(SIGNUP_ID, Buffer.from("x")))
      .toThrow(expect.objectContaining({ code: "E_STORE_UNAVAILABLE" }));
  });

  it("refuses an account that is not a sign-up id", () => {
    const store = storeFor("linux", fakeStore());
    expect(() => store.signSync("../etc", Buffer.from("x"))).toThrow(expect.objectContaining({ code: "E_STORE_IDENTITY" }));
  });
});

describe("ELU-1259 no import, migrate or export", () => {
  const banned = new RegExp(vectors.forbidden_commands.join("|"), "i");

  it("the route entry exports none", () => {
    for (const name of Object.keys(route)) expect(name).not.toMatch(banned);
    for (const name of Object.getOwnPropertyNames(OsStore.prototype)) expect(name).not.toMatch(banned);
  });

  it("the MCP tool list has none", async () => {
    const server = createClientServer();
    const client = new Client({ name: "test", version: "0" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(a), client.connect(b)]);
    const { tools } = await client.listTools();
    for (const tool of tools) expect(tool.name).not.toMatch(banned);
    await client.close();
  });

  it("the route code writes no files", () => {
    for (const file of importClosure(join(ROOT, "src/os-store.ts"))) {
      if (relative(ROOT, file) === "src/lib/join-store.ts") continue;
      expect(readFileSync(file, "utf8"), relative(ROOT, file)).not.toMatch(/node:sqlite|appendFile|writeFile|createWriteStream|mkdir/);
    }
  });
});

describe("ELU-1259 reported fields in the signed sign-up request", () => {
  const { privateKey } = generateKeyPairSync("ed25519");
  const reported = { platform: "mcp", platform_ref: REF, custody_reported: "os-store" } as const;

  it("keeps today's bytes when no field is reported", () => {
    expect(makeStart(FIELDS, SIGNUP_ID, privateKey, 1, AUDIENCE)).not.toMatch(/custody_reported|platform/);
  });

  it("binds all three into the proof, and the registry digest rule matches", () => {
    const bytes = makeStart(FIELDS, SIGNUP_ID, privateKey, 1, AUDIENCE, reported);
    const request = parseStart(bytes);
    expect(request.custody_reported).toBe("os-store");
    expect(request.proof.bound_digest).toBe(boundDigest({ ...FIELDS, ...reported }));
    expect(request.proof.bound_digest).not.toBe(boundDigest(FIELDS));
  });

  it("refuses a partial or invalid report", () => {
    for (const bad of [
      { ...reported, custody_reported: "usb-stick" },
      { ...reported, platform: "nowhere" },
      { ...reported, platform_ref: { kind: "signer-label", value: "not-a-label" } },
      { ...reported, platform_ref: { kind: "platform-id", value: "/home/someone" } },
    ]) expect(() => makeStart(FIELDS, SIGNUP_ID, privateKey, 1, AUDIENCE, bad as never)).toThrow(expect.objectContaining({ code: "E_REPORTED" }));
    const bytes = makeStart(FIELDS, SIGNUP_ID, privateKey, 1, AUDIENCE, reported);
    const partial = JSON.parse(bytes);
    delete partial.custody_reported;
    expect(() => parseStart(canonicalize(partial))).toThrow(expect.objectContaining({ code: "E_REPORTED" }));
  });
});

describe("ELU-1259 G review fixes (CHANGES REQUIRED on d8e3ffa..1e3cac7)", () => {
  const { privateKey } = generateKeyPairSync("ed25519");
  const reported = { platform: "mcp", platform_ref: REF, custody_reported: "os-store" } as const;
  const PROTOTYPE_KINDS = ["toString", "constructor", "__proto__", "hasOwnProperty", "valueOf"];

  it("a platform_ref kind that names an Object prototype key is refused with E_REPORTED, not a TypeError", () => {
    for (const kind of PROTOTYPE_KINDS) {
      const bad = { ...reported, platform_ref: { kind, value: "fixture" } };
      expect(() => makeStart(FIELDS, SIGNUP_ID, privateKey, 1, AUDIENCE, bad as never), kind)
        .toThrow(expect.objectContaining({ code: "E_REPORTED" }));
    }
    const good = JSON.parse(makeStart(FIELDS, SIGNUP_ID, privateKey, 1, AUDIENCE, reported));
    for (const kind of PROTOTYPE_KINDS) {
      const bytes = canonicalize({ ...good, platform_ref: { kind, value: "fixture" } });
      expect(() => parseStart(bytes), kind).toThrow(expect.objectContaining({ code: "E_REPORTED" }));
    }
  });

  describe.each(["linux", "win32"] as const)("osStoreSignUp validates before touching the store on %s", platform => {
    const base = { show: () => {}, fields: FIELDS, platform: "mcp", platformRef: REF, signupId: SIGNUP_ID, issuedAt: 1, audience: AUDIENCE };
    const cases: Array<[string, Record<string, unknown>]> = [
      ["ans is link only", { platform: "ans", platformRef: { kind: "platform-id", value: "fixture.ans.example" } }],
      ["unknown platform", { platform: "nowhere" }],
      ["prototype ref kind", { platformRef: { kind: "toString", value: "fixture" } }],
      ["bad signer label", { platformRef: { kind: "signer-label", value: "not-a-label" } }],
      ["bad owner email", { fields: { ...FIELDS, owner_email: "not an email" } }],
      ["bad runtime", { fields: { ...FIELDS, runtime: "nope" } }],
      ["name too long", { fields: { ...FIELDS, name: "x".repeat(255) } }],
      ["bad introduced_by", { fields: { ...FIELDS, introduced_by: 7 } }],
      ["bad sign-up id", { signupId: "not-a-uuid" }],
      ["bad issued time", { issuedAt: -1 }],
      ["empty audience", { audience: "" }],
    ];
    it.each(cases)("%s: refused, with no store call, no warning shown and nothing sent", async (_name, change) => {
      const fake = fakeStore();
      const registry = fakeRegistry();
      const shown: string[] = [];
      await expect(osStoreSignUp({ ...base, ...change, show: (t: string) => { shown.push(t); }, store: storeFor(platform, fake),
        send: registry.send } as never)).rejects.toBeTruthy();
      expect(fake.calls).toHaveLength(0);
      expect(fake.entries.size).toBe(0);
      expect(shown).toHaveLength(0);
      expect(registry.sent).toHaveLength(0);
    });
  });

  it("the Windows root refuses a folder made only of dots", () => {
    for (const root of ["C:\\..", "C:\\.", "C:\\...", "D:\\.."]) {
      expect(() => windowsPowerShellPath({ SystemRoot: root }), root).toThrow(expect.objectContaining({ code: "E_STORE_UNAVAILABLE" }));
    }
    expect(windowsPowerShellPath({ SystemRoot: "C:\\Windows" })).toBe("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  });
});
