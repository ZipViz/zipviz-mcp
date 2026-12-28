import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
// @ts-expect-error plain .mjs module shared with the generator
import { checkOneSignUpContract } from "../scripts/one-sign-up-guard.mjs";
import { adoptDecision, isCustodyLabel, isSignerLabel, parseStartHint } from "../src/core/one-sign-up.js";
import { OWNER_SETUP_CONTRACT } from "../src/core/owner-contract.generated.js";

const contract = JSON.parse(readFileSync("contracts/one-sign-up.json", "utf8"));
const vectors = JSON.parse(readFileSync("test-vectors/one-sign-up-v1.json", "utf8"));
const doc = readFileSync("docs/one-sign-up.md", "utf8");
const meta = contract["x-zipviz"];
const copy = () => JSON.parse(JSON.stringify(contract));
const A = "a".repeat(64);
const hint = (extra: Record<string, unknown> = {}) => JSON.stringify({
  v: 1, type: "zipviz.signup.hint", platform: "buzz", action: "register",
  agent_ref: { kind: "platform-key", value: A }, ...extra,
});

describe("one sign-up contract (ELU-1244)", () => {
  it("passes every existing and new generator check", () => {
    for (const script of ["generate-signer-contracts", "generate-owner-setup-contracts", "generate-owner-proof-contracts", "generate-one-sign-up-contracts"]) {
      execFileSync(process.execPath, ["scripts/" + script + ".mjs", "--check"]);
    }
    expect(checkOneSignUpContract(contract)).toEqual([]);
  });

  it("states the five steps in order, each with its message type", () => {
    expect(meta.steps.map((s: { id: string }) => s.id)).toEqual(["start", "make-key", "ask", "approve", "adopt"]);
    for (const step of meta.steps) expect(contract.$defs[step.message]).toBeDefined();
  });

  describe("no message type can carry a private key, a seed or a file path", () => {
    it("has none today", () => {
      const forbidden = new RegExp(meta.privateMaterial.forbiddenFieldPattern, "i");
      const names: string[] = [];
      const walk = (node: any) => {
        for (const [name, child] of Object.entries<any>(node?.properties ?? {})) { names.push(name); walk(child); }
      };
      for (const def of Object.values(contract.$defs)) walk(def);
      expect(names.length).toBeGreaterThan(10);
      expect(names.filter(n => forbidden.test(n))).toEqual([]);
    });
    it.each([
      ["StartHint", "seed", { type: "string", pattern: "^[0-9a-f]{64}$" }],
      ["KeyMade", "private_key", { type: "string", pattern: "^[0-9a-f]{64}$" }],
      ["AskFields", "key_path", { type: "string", pattern: "^[a-z]+$" }],
      ["PlatformRef", "keyFile", { type: "string", pattern: "^[a-z]+$" }],
      ["ApprovalState", "secret", { type: "string", pattern: "^[a-z]+$" }],
      ["AdoptResult", "mnemonic", { type: "string", pattern: "^[a-z ]+$" }],
    ])("fails when %s gains %s", (def, name, schema) => {
      const broken = copy();
      broken.$defs[def].properties[name] = schema;
      expect(checkOneSignUpContract(broken).join("\n")).toMatch(/private material or a file path/);
      expect(checkOneSignUpContract(contract)).toEqual([]);
    });
    it("fails when an innocently named field would accept a file path", () => {
      const broken = copy();
      broken.$defs.KeyMade.properties.location = { type: "string", pattern: "^.+$" };
      expect(checkOneSignUpContract(broken).join("\n")).toMatch(/accepts a file path/);
      const loose = copy();
      loose.$defs.PlatformRef.properties.value.pattern = "^[A-Za-z0-9/._:-]+$";
      expect(checkOneSignUpContract(loose).join("\n")).toMatch(/accepts a file path/);
    });
    it("fails when a field is open-ended or unpatterned", () => {
      const open = copy();
      open.$defs.StartHint.additionalProperties = true;
      expect(checkOneSignUpContract(open).join("\n")).toMatch(/not closed/);
      const free = copy();
      free.$defs.AskFields.properties.note = { type: "string" };
      expect(checkOneSignUpContract(free).join("\n")).toMatch(/without a pattern/);
    });
  });

  describe("start hints carry public data only and grant nothing", () => {
    it("accepts a plain hint and returns only hint fields", () => {
      const result = parseStartHint(hint({ wanted_name: "fixture" }));
      expect(result).toEqual({ ok: true, hint: JSON.parse(hint({ wanted_name: "fixture" })) });
    });
    it("refuses an unknown field", () => {
      expect(parseStartHint(hint({ colour: "blue" }))).toEqual({ ok: false, code: "E_HINT_UNKNOWN_FIELD" });
      expect(parseStartHint(hint({ agent_ref: { kind: "platform-key", value: A, note: "x" } })))
        .toEqual({ ok: false, code: "E_HINT_UNKNOWN_FIELD" });
    });
    it.each(meta.hint.authorityFields as string[])("refuses a hint that sets %s, at the top level and inside a ref", field => {
      expect(parseStartHint(hint({ [field]: true }))).toEqual({ ok: false, code: "E_HINT_AUTHORITY" });
      expect(parseStartHint(hint({ agent_ref: { kind: "platform-key", value: A, [field]: true } })))
        .toEqual({ ok: false, code: "E_HINT_AUTHORITY" });
    });
    it("refuses a signer-label set from outside, on every platform and on both refs", () => {
      for (const platform of Object.keys(meta.platforms)) {
        for (const ref of ["agent_ref", "owner_ref"]) {
          const text = JSON.stringify({ v: 1, type: "zipviz.signup.hint", platform, action: "link",
            [ref]: { kind: "signer-label", value: "sl1_AbCdEfGhIjKlMnOpQrStUv" } });
          expect(parseStartHint(text)).toEqual({ ok: false, code: "E_HINT_AUTHORITY" });
        }
      }
    });
    it("never lets a platform rule allow a hint to write a signer-label", () => {
      const broken = copy();
      broken["x-zipviz"].platforms.mcp.agentRefKinds = ["signer-label"];
      broken["x-zipviz"].platforms.mcp.agentRef = "optional";
      expect(checkOneSignUpContract(broken).join("\n")).toMatch(/lets a hint set a signer-label/);
    });
  });

  describe("shared public vectors", () => {
    it("are synthetic, test-only and carry no private material", () => {
      expect(vectors.test_only).toBe(true);
      const text = JSON.stringify(vectors);
      expect(text).not.toMatch(/"(?:seed|private_key|secret|test_only_seed_hex)"\s*:/);
      expect(text).not.toMatch(/@(?!example\.invalid)[a-z0-9-]+\.[a-z]/i);
    });
    it.each(vectors.vectors.map((v: any) => [v.id, v]))("%s gives the shared answer", (_id, v: any) => {
      if (v.kind === "hint") {
        const result = parseStartHint(v.input);
        expect(result.ok ? { ok: true } : { code: (result as { code: string }).code }).toEqual(v.expected);
      } else if (v.kind === "adopt") {
        expect(adoptDecision(v.signer, v.approval)).toEqual(v.expected);
      } else if (v.kind === "signer-label") {
        expect({ ok: isSignerLabel(v.input) }).toEqual(v.expected);
      } else if (v.kind === "custody") {
        expect({ ok: isCustodyLabel(v.input) }).toEqual(v.expected);
      } else throw new Error("unknown vector kind " + v.kind);
    });
    it("cover every platform with an accepted and a refused hint, and every refusal code", () => {
      const hints = vectors.vectors.filter((v: any) => v.kind === "hint");
      for (const platform of Object.keys(meta.platforms)) {
        const mine = hints.filter((v: any) => { try { return JSON.parse(v.input).platform === platform; } catch { return false; } });
        expect(mine.some((v: any) => v.expected.ok), platform).toBe(true);
        expect(mine.some((v: any) => v.expected.code), platform).toBe(true);
      }
      const codes = new Set(hints.map((v: any) => v.expected.code).filter(Boolean));
      expect([...codes].sort()).toEqual([...contract.$defs.HintRefusal.properties.code.enum].sort());
      const adopt = new Set(vectors.vectors.filter((v: any) => v.kind === "adopt").map((v: any) => v.expected.code ?? v.expected.decision));
      for (const code of contract.$defs.AdoptResult.properties.code.enum) expect(adopt.has(code), code).toBe(true);
    });
    it("are the exact fixture the Mac host library tests run", () => {
      expect(readFileSync("native/SignerContracts/Tests/SignerContractsTests/Fixtures/one-sign-up-v1.json", "utf8"))
        .toBe(readFileSync("test-vectors/one-sign-up-v1.json", "utf8"));
    });
  });

  describe("platforms, custody labels and Stu's decisions", () => {
    it("lists the platforms and the custody labels", () => {
      expect(Object.keys(meta.platforms)).toEqual(["buzz", "mcp", "band", "langchain", "ans", "cli"]);
      expect(Object.keys(meta.custody.labels)).toEqual(["mac-app", "server-signer", "os-store", "session", "app-session", "file-legacy"]);
      for (const rule of Object.values<any>(meta.custody.labels)) expect(rule.card).toMatch(/\(reported\)$/);
    });
    it("states who makes the key: the signer, or the client straight into the OS store", () => {
      expect(meta.keyMaker).toMatch(/Only the signer/);
      expect(meta.custody.labels["os-store"]).toMatchObject({ ticket: "ELU-1259", keyMadeBy: expect.stringMatching(/client/) });
      expect(doc).toMatch(/Who makes the key/);
    });
    it("names the two owner operations and defines nothing more for them", () => {
      expect(meta.ownerOperations).toEqual([
        { id: "hand-over-new-half", what: "sign the new key half of a hand-over", ticket: "ELU-1251" },
        { id: "session-grant", what: "sign a short-lived key grant", ticket: "ELU-1258" },
      ]);
      const defNames = Object.keys(contract.$defs).join(" ").toLowerCase();
      expect(defNames).not.toMatch(/hand|grant|session/);
      for (const op of meta.ownerOperations) expect(doc).toContain(op.id);
    });
    it("keeps the agent-side session key and the app-held app-session key apart (ELU-1260)", () => {
      expect(meta.custody.labels.session.where).toMatch(/agent-side/);
      expect(meta.custody.labels["app-session"]).toMatchObject({ ticket: "ELU-1260", keyMadeBy: "the Mac app" });
      expect(meta.custody.labels["app-session"].card).not.toBe(meta.custody.labels.session.card);
    });
    it("uses the same actions as the Mac app owner setup", () => {
      expect(contract.$defs.StartHint.properties.action.enum).toEqual([...OWNER_SETUP_CONTRACT.actions]);
    });
    it("keeps ANS link only (decision 7)", () => {
      expect(meta.platforms.ans.actions).toEqual(["link"]);
      const broken = copy();
      broken["x-zipviz"].platforms.ans.actions = ["link", "register"];
      expect(checkOneSignUpContract(broken).join("\n")).toMatch(/ANS is link only/);
    });
    it("records decisions 1 to 7 as decided, each with its source", () => {
      expect(meta.decisions.map((d: any) => d.id)).toEqual([1, 2, 3, 4, 5, 6, 7]);
      for (const d of meta.decisions) { expect(d.status).toBe("decided"); expect(d.source).toMatch(/ELU-1238 comment [0-9a-f]{8}/); }
      expect(meta.openDecisions).toBeUndefined();
      expect(meta.custody.labels.session.maxLifetimeDays).toBe(30);
    });
  });

  it("adds platform as a new field: the registry runtime list has no band or langchain", () => {
    const runtime = meta.registryRuntime;
    expect(runtime.values).toEqual(["claude", "codex", "buzz", "openclaw", "hermes", "grok", "other"]);
    expect(runtime.values).not.toContain("band");
    expect(runtime.values).not.toContain("langchain");
    expect(runtime.platformIsNewField).toBe(true);
    expect(runtime.runtimeUnchanged).toBe(true);
    expect(contract.$defs.AskFields.properties).toHaveProperty("platform");
    expect(contract.$defs.AskFields.properties).not.toHaveProperty("runtime");
    expect(doc).toMatch(/`platform` is a new field/);
  });

  it("documents every step, platform and label in plain house style", () => {
    for (const word of ["Start", "Make the key", "Ask", "Approve", "Adopt", ...Object.keys(meta.platforms), ...Object.keys(meta.custody.labels), "signer-label"]) {
      expect(doc).toContain(word);
    }
    expect(doc).not.toMatch(/\u2014/);
    expect(doc).not.toMatch(/mailbox|blue tick/i);
  });
});
