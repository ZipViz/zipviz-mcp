import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { assertLoopbackRegistry, loopbackTarget, syntheticName } from "../scripts/rehearsal/loopback-guard.js";

// Acceptance tests for the sign-up rehearsal on test identities. Everything runs
// against a fake registry on the loopback address; nothing leaves the machine.

const exec = promisify(execFile);
const script = "scripts/signup-rehearsal.mjs";
const run = (...args: string[]) => exec(process.execPath, [script, ...args], { timeout: 120_000, maxBuffer: 1024 * 1024 });

const RUNNABLE = ["server-signer-mcp", "mac-signer", "os-store-linux", "fresh-start", "no-signer", "short-lived-key", "buzz-link"];
const PRIVATE = ["server-signer-real"];
const PENDING = ["mac-native-core", "server-band-langchain", "os-store-windows", "hand-over", "ans-link", "zipviz-join"];

let scratch: string;
let summary: any;
const out = () => join(scratch, "run");

beforeAll(async () => {
  scratch = await mkdtemp(join(tmpdir(), "zipviz-signup-rehearsal-test-"));
  await run("dry-run", "--out", out());
  summary = JSON.parse(await readFile(join(out(), "summary.json"), "utf8"));
}, 120_000);
afterAll(async () => { if (scratch) await rm(scratch, { recursive: true, force: true }); });

async function allFiles(dir: string): Promise<string[]> {
  const found: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...await allFiles(path)); else found.push(path);
  }
  return found;
}

describe("sign-up rehearsal against the fake registry", () => {
  it("lists every route, and says which are scripted and which are still pending", async () => {
    const { stdout } = await run("list");
    const routes = JSON.parse(stdout).routes as Array<{ id: string; status: string; reason?: string }>;
    expect(routes.map(r => r.id).sort()).toEqual([...RUNNABLE, ...PRIVATE, ...PENDING].sort());
    for (const route of routes) {
      expect(["scripted", "pending", "private"]).toContain(route.status);
      if (route.status !== "scripted") expect(route.reason).toMatch(/\S/);
    }
  });

  it("writes one recorded dry-run file per scripted route, and the summary lists what is unproven", async () => {
    expect(summary).toMatchObject({ result: "passed", fixtureOnly: true, registry: "loopback-fake", registryAddress: "127.0.0.1", physicalMachines: 1 });
    expect(summary.names).toMatch(/Synthetic.*Never registered/);
    expect(summary.routes.filter((r: any) => r.status === "passed").map((r: any) => r.route).sort()).toEqual([...RUNNABLE].sort());
    expect(summary.routes.filter((r: any) => r.status === "not-run").map((r: any) => r.route).sort()).toEqual([...PENDING].sort());
    expect(summary.unproven.join("\n")).toMatch(/Keychain/);
    expect(summary.unproven.join("\n")).toMatch(/signed/i);
    for (const route of RUNNABLE) {
      const record = JSON.parse(await readFile(join(out(), route, "record.json"), "utf8"));
      expect(record).toMatchObject({ format: "zipviz-signup-rehearsal-v1", fixtureOnly: true, route, result: "passed",
        registry: "loopback-fake", registryAddress: "127.0.0.1" });
      expect(record.names).toMatch(/Synthetic.*Never registered/);
      expect(record.unproven.length).toBeGreaterThan(0);
    }
  });

  it("each signing route goes start, make key, approve, adopt, sign, verify in a fresh process, and a tampered message fails", async () => {
    for (const route of ["server-signer-mcp", "mac-signer", "os-store-linux", "fresh-start"]) {
      const record = JSON.parse(await readFile(join(out(), route, "record.json"), "utf8"));
      const warned = route === "os-store-linux" ? ["owner-warning"] : [];
      expect(record.steps.map((s: any) => s.step)).toEqual([...warned, "start", "make-key", "approve", "adopt", "sign", "verify", "tampered"]);
      expect(record.steps.every((s: any) => s.ok === true)).toBe(true);
      expect(record.verify).toMatchObject({ verified: true, tamperedRejected: true, freshProcess: true });
      expect(record.domain).toMatch(/^rh-[a-z]{1,6}-[a-z0-9]{5}\.z\.viz$/);
    }
    const custody = async (route: string) => JSON.parse(await readFile(join(out(), route, "record.json"), "utf8")).custodyReported;
    expect(await custody("server-signer-mcp")).toBe("server-signer");
    expect(await custody("mac-signer")).toBe("mac-app");
    expect(await custody("os-store-linux")).toBe("os-store");
  });

  it("a hosted agent signs with a short-lived key the owner granted, a fresh process verifies it from the card, and it ends", async () => {
    const record = JSON.parse(await readFile(join(out(), "short-lived-key", "record.json"), "utf8"));
    expect(record.steps.map((s: any) => s.step)).toEqual(
      ["owner-warning", "start", "make-key", "approve", "adopt", "request", "grant", "sign", "verify", "tampered", "ended"]);
    expect(record.steps.every((s: any) => s.ok === true)).toBe(true);
    expect(record).toMatchObject({ custodyReported: "os-store", keyKind: "session" });
    expect(record.session).toMatchObject({ uses: ["message-v1"], days: 1, ownerReviewed: true, endedCode: "E_SESSION_KEY_EXPIRED",
      statusAfterEnd: "ended", ownerKeyNeverOnAgent: true });
    expect(record.session.agentKeyFiles).toBeGreaterThan(0);
    expect(record.verify).toMatchObject({ verified: true, tamperedRejected: true, freshProcess: true, checkedAgainst: "card grant" });
    const transfer = JSON.parse(await readFile(join(out(), "short-lived-key", "transfer.json"), "utf8"));
    const { stdout } = await run("verify", "--input", join(out(), "short-lived-key", "transfer.json"));
    expect(JSON.parse(stdout)).toMatchObject({ result: "passed", verified: true, tamperedRejected: true });
    // The owner key and the short-lived key are different keys.
    expect(transfer.card.public_key).not.toBe(transfer.publicKey);
  });

  it("Buzz Link adds a co-signed Nostr proof to the signer-made name, and a fresh process checks both halves", async () => {
    const record = JSON.parse(await readFile(join(out(), "buzz-link", "record.json"), "utf8"));
    expect(record.steps.map((s: any) => s.step)).toEqual(
      ["start", "make-key", "approve", "adopt", "challenge", "agent-half", "signer-half", "linked", "verify", "tampered"]);
    expect(record.steps.every((s: any) => s.ok === true)).toBe(true);
    expect(record).toMatchObject({ custodyReported: "mac-app" });
    expect(record.link).toMatchObject({ purpose: "link", generation: 1, status: "active", sameKeyAsSignUp: true });
    expect(record.unproven.join("\n")).toMatch(/BIP-340/);
    const { stdout } = await run("verify", "--input", join(out(), "buzz-link", "transfer.json"));
    expect(JSON.parse(stdout)).toMatchObject({ result: "passed", verified: true, tamperedRejected: true });
  });

  it("a fresh start for a leaked key gets a new key, and the old key's signature does not verify as the new name", async () => {
    const record = JSON.parse(await readFile(join(out(), "fresh-start", "record.json"), "utf8"));
    expect(record.freshStart).toMatchObject({ newKeyDiffers: true, oldKeyRejectedForNewName: true });
  });

  it("no signer means no sign-up: nothing is made, sent or written", async () => {
    const record = JSON.parse(await readFile(join(out(), "no-signer", "record.json"), "utf8"));
    expect(record.refusal.code).toMatch(/^E_ROUTE_/);
    expect(record).toMatchObject({ registryRequests: 0, filesWritten: 0 });
  });

  it("leaves zero key files under ~/.zipviz/keys after every run", async () => {
    for (const route of RUNNABLE) {
      const record = JSON.parse(await readFile(join(out(), route, "record.json"), "utf8"));
      expect(record.keyFilesUnderZipvizKeys).toBe(0);
    }
  });

  it("a search across every log finds no private key bytes and no owner email, and the search is proven to trip", async () => {
    expect(summary.leakScan).toMatchObject({ privateKeyMatches: 0, ownerEmailMatches: 0, selfTestTripped: true });
    expect(summary.leakScan.scannedFiles).toBeGreaterThanOrEqual(RUNNABLE.length * 2);
    // The short-lived key on the agent's side is searched for too.
    expect(summary.leakScan.keysSearched).toBeGreaterThanOrEqual(28);
    for (const file of await allFiles(out())) {
      const text = await readFile(file, "utf8");
      expect(text).not.toMatch(/PRIVATE KEY|@rehearsal\.example|secret-tool store/);
    }
  });

  it("verifies a transfer file in a fresh process and fails closed on a changed one", async () => {
    const path = join(out(), "server-signer-mcp", "transfer.json");
    const { stdout } = await run("verify", "--input", path);
    expect(JSON.parse(stdout)).toMatchObject({ result: "passed", verified: true, tamperedRejected: true });
    const transfer = JSON.parse(await readFile(path, "utf8"));
    for (const [field, value] of [["message", "changed"], ["publicKey", "00".repeat(32)], ["domain", "live.viz"], ["key_path", "/x"]]) {
      const bad = join(scratch, `bad-${field}.json`);
      await writeFile(bad, JSON.stringify({ ...transfer, [field]: value }));
      await expect(run("verify", "--input", bad)).rejects.toMatchObject({ code: 1 });
    }
  });

  it("lists the real server signer as rehearsed privately: result and private ref only", async () => {
    const real = summary.routes.find((r: any) => r.route === "server-signer-real");
    expect(real).toMatchObject({ status: "private", result: "passed", privateRef: "f56f19ba" });
    expect(JSON.stringify(real)).not.toMatch(/github|Elusor|http/i);
  });

  it("dry-run --route no-signer passes on its own: the search self-test does not need a key from the run", async () => {
    const { stdout } = await run("dry-run", "--out", join(scratch, "no-signer-only"), "--route", "no-signer");
    expect(JSON.parse(stdout)).toMatchObject({ result: "passed", leakScan: { selfTestTripped: true, privateKeyMatches: 0, ownerEmailMatches: 0 } });
  }, 60_000);

  it("searches for every encoding of an OS store key, not just the stored value", async () => {
    const { stdout } = await run("dry-run", "--out", join(scratch, "store-only"), "--route", "os-store-linux");
    // The stored value (PKCS#8 base64) plus the seed as hex, base64 and base64url.
    expect(JSON.parse(stdout).leakScan.keysSearched).toBe(4);
  }, 60_000);

  it("every request stays on the registry's own origin: no other host, no scheme-relative path", () => {
    const origin = assertLoopbackRegistry("http://127.0.0.1:43210");
    expect(loopbackTarget(origin, "/v1/signup/start").href).toBe("http://127.0.0.1:43210/v1/signup/start");
    for (const bad of ["//api.zipviz.ai/v1/signup/start", "https://api.zipviz.ai/v1", "http://127.0.0.1:43211/v1", "v1/no-slash", "/\\evil.example/x"]) {
      expect(() => loopbackTarget(origin, bad), bad).toThrow(/loopback/);
    }
  });

  it("aborts unless the registry is the loopback fake", () => {
    expect(assertLoopbackRegistry("http://127.0.0.1:43210").hostname).toBe("127.0.0.1");
    expect(assertLoopbackRegistry("http://[::1]:43210").port).toBe("43210");
    for (const bad of ["https://api.zipviz.ai", "http://api.zipviz.ai:8080", "http://localhost:43210", "http://127.0.0.2:43210",
      "https://127.0.0.1:43210", "http://127.0.0.1", "http://user:pw@127.0.0.1:43210", "http://127.0.0.1.example:43210", "not a url"]) {
      expect(() => assertLoopbackRegistry(bad), bad).toThrow(/loopback/);
    }
  });

  it("gives each test name a random suffix that fits the sign-up zone", () => {
    const names = new Set(Array.from({ length: 50 }, () => syntheticName("rh-server")));
    expect(names.size).toBe(50);
    for (const name of names) expect(name).toMatch(/^rh-server-[a-z0-9]{5}$/);
    expect(() => syntheticName("live")).toThrow();
  });

  it("has no live mode: any registry, live or unknown option is refused, and output folders are never reused", async () => {
    await expect(run("dry-run", "--out", join(scratch, "x1"), "--live")).rejects.toMatchObject({ code: 1 });
    await expect(run("dry-run", "--out", join(scratch, "x2"), "--registry", "https://api.zipviz.ai")).rejects.toMatchObject({ code: 1 });
    await expect(run("dry-run", "--out", join(scratch, "x3"), "--route", "hand-over")).rejects.toMatchObject({ code: 1 });
    await expect(run("dry-run", "--out", out())).rejects.toMatchObject({ code: 1 });
  });

  it("the checked-in recorded dry runs are public data only and match the scripted routes", async () => {
    const dir = "docs/rehearsal/signup";
    const names = (await readdir(dir)).sort();
    expect(names).toEqual([...RUNNABLE.map(r => `${r}.json`), "summary.json"].sort());
    for (const name of names) {
      const text = await readFile(join(dir, name), "utf8");
      expect(text).not.toMatch(/PRIVATE KEY|@|\/home\/|\/Users\/|secret/i);
      expect(JSON.parse(text)).toMatchObject({ fixtureOnly: true, registry: "loopback-fake", registryAddress: "127.0.0.1" });
      expect(JSON.parse(text).names).toMatch(/Never registered/);
    }
  });
});
