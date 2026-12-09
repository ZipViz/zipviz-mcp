#!/usr/bin/env node
// ELU-1259 hand-run: the OS password store route on a real Linux keyring or a
// real Windows Credential Manager, against an in-process fake registry. Test
// identity only (fixture.example.viz). Nothing is sent over the network.
//
// Run on a test machine only, after `npm run build`:
//   ZIPVIZ_OS_STORE_HAND_RUN=1 node scripts/os-store-hand-run.mjs
//
// It makes one new key under a fresh random sign-up id, checks the route end
// to end, then deletes that one entry. It prints pass/fail lines only: never
// the key, never the store tool's output.
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import {
  OS_STORE_SERVICE, OS_STORE_WARNING, OsStore, LINUX_SECRET_TOOL, chooseSignUpRoute, osStoreAdopt, osStoreSignUp,
  probeOsStore, windowsPowerShellPath,
} from "../dist/os-store.js";
import { parseStart } from "../dist/lib/join-codec.js";

if (process.env.ZIPVIZ_OS_STORE_HAND_RUN !== "1") {
  console.error("Refusing: set ZIPVIZ_OS_STORE_HAND_RUN=1 on a test machine.");
  process.exit(2);
}

const results = [];
const check = (name, ok) => { results.push(ok); console.log(`${ok ? "PASS" : "FAIL"} ${name}`); };
const platform = process.platform;
const available = probeOsStore(platform, process.env, existsSync);
check(`store found on ${platform}`, available);
const choice = chooseSignUpRoute({ platform, signerInstalled: false, storeAvailable: available, enabled: true });
check("route is os-store", choice.route === "os-store");
if (choice.route !== "os-store") process.exit(1);

const signupId = randomUUID();
const store = new OsStore();
const sent = [];
const shown = [];
let cleaned = false;
function cleanup() {
  if (cleaned) return;
  cleaned = true;
  const target = `${OS_STORE_SERVICE}/${signupId}`;
  const result = platform === "linux"
    ? spawnSync(LINUX_SECRET_TOOL, ["clear", "service", OS_STORE_SERVICE, "account", signupId], { stdio: "ignore" })
    : spawnSync(`${windowsPowerShellPath().replace(/WindowsPowerShell\\v1\.0\\powershell\.exe$/, "cmdkey.exe")}`, [`/delete:${target}`], { stdio: "ignore" });
  check("test entry deleted", result.status === 0);
}

try {
  const { publicKey } = await osStoreSignUp({
    store, show: text => { shown.push(text); },
    fields: { name: "fixture", owner_email: "owner@example.test", runtime: "other", introduced_by: null },
    platform: "mcp", platformRef: { kind: "signer-label", value: "sl1_AAAAAAAAAAAAAAAAAAAAAA" },
    signupId, issuedAt: Date.now(), audience: "https://registry.example.test",
    send: async bytes => { sent.push(bytes); parseStart(bytes); return { status: 202 }; },
  });
  check("warning shown exactly once", shown.length === 1 && shown[0] === OS_STORE_WARNING);
  const request = parseStart(sent[0]);
  check("signed request carries os-store", request.custody_reported === "os-store");
  const approval = { signup_id: signupId, state: "approved", viz_domain: "fixture.example.viz", public_key: publicKey };
  const adopt = await osStoreAdopt(store, signupId, approval);
  check("live against the fake registry", adopt.decision === "adopt");
  const mismatch = await osStoreAdopt(store, signupId, { ...approval, public_key: "ab".repeat(32) });
  check("mismatched registry key refused", mismatch.decision === "refuse");
  let exists = "none";
  try { store.createSync(signupId, (await import("node:crypto")).generateKeyPairSync("ed25519").privateKey); }
  catch (error) { exists = error.code; }
  check("existing entry not replaced", exists === "E_STORE_EXISTS");
  const der = store.loadPrivateKeySync(signupId).export({ type: "pkcs8", format: "der" });
  const forms = [der.toString("base64"), der.toString("hex"), der.subarray(-32).toString("hex"), der.subarray(-32).toString("base64")];
  const visible = [...sent, JSON.stringify(process.env), process.argv.join(" ")].join("\n");
  check("private key not in the request, environment or arguments", forms.every(form => !visible.includes(form)));
} catch (error) {
  check(`route ran without error (${error?.code ?? "unexpected"})`, false);
} finally {
  cleanup();
}
const failed = results.filter(ok => !ok).length;
console.log(`${results.length - failed}/${results.length} passed`);
process.exit(failed === 0 ? 0 : 1);
