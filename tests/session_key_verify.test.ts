// What POST /v1/verify may answer for a message signed by a session key.
//
// Success: today's body plus `key_kind: "session"`. Refusal: 403 with one of
// five codes, exactly {verified:false, error, code}.
import { describe, it, expect } from "vitest";
import { validateRemoteFailure, validateRemoteSuccess, VERIFY_FAILURE_CODES_BY_STATUS } from "../src/lib/verify-contract.js";
import { projectVerification, explainVerification } from "../src/core/verification.js";

const D = "alice.acme.viz";
const SESSION_CODES = ["E_SESSION_KEY_REVOKED", "E_SESSION_KEY_EPOCH", "E_SESSION_KEY_EXPIRED",
  "E_SESSION_KEY_NOT_YET_VALID", "E_SESSION_KEY_PURPOSE"];
const success = (over: Record<string, unknown> = {}) => ({ verified: true, identity: D, signing_version: 1,
  freshness_checked: true, blue_tick: null, reputation: null, ...over });
const refused = (code: string) => ({ verified: false, error: "session key refused", code });

describe("session key refusals", () => {
  it("lists exactly the five codes under 403", () => {
    expect([...(VERIFY_FAILURE_CODES_BY_STATUS[403] ?? [])].sort()).toEqual([...SESSION_CODES].sort());
  });
  it.each(SESSION_CODES)("403 %s is a verdict", (code) => {
    expect(validateRemoteFailure(403, refused(code))).toEqual({ ok: true, code });
    expect(projectVerification(D, 403, refused(code))).toEqual({ verified: false, domain: D, code });
  });
  it.each(SESSION_CODES)("%s under another status is not a verdict", (code) => {
    expect(validateRemoteFailure(200, refused(code))).toEqual({ ok: false });
    expect(validateRemoteFailure(400, refused(code))).toEqual({ ok: false });
  });
  it("403 with any other code is not a verdict", () => {
    expect(validateRemoteFailure(403, refused("E_SIG_MISMATCH"))).toEqual({ ok: false });
    expect(validateRemoteFailure(403, refused("E_SESSION_KEY_OTHER"))).toEqual({ ok: false });
  });
  it("a 403 refusal carrying success fields is not a verdict", () => {
    expect(validateRemoteFailure(403, { ...refused("E_SESSION_KEY_EXPIRED"), identity: D })).toEqual({ ok: false });
  });
  it.each(SESSION_CODES)("%s has its own plain sentence", (code) => {
    const text = explainVerification({ verified: false, domain: D, code });
    expect(text).not.toMatch(/not one this version recognises/);
    expect(text).toContain(D);
  });
  it("the sentences say the key was real but not allowed, not that the message was forged", () => {
    for (const code of SESSION_CODES) {
      const text = explainVerification({ verified: false, domain: D, code });
      expect(text).not.toMatch(/not signed by/);
      expect(text).toMatch(/Do not trust/);
    }
  });
});

describe("session key success", () => {
  it("projects key_kind session", () => {
    const contract = validateRemoteSuccess(success({ key_kind: "session" }));
    expect(contract).toMatchObject({ ok: true, identity: D, keyKind: "session" });
    expect(projectVerification(D, 200, success({ key_kind: "session" }))).toMatchObject({ verified: true, key_kind: "session" });
  });
  it("an owner-signed success has no key_kind and stays unchanged", () => {
    const projected = projectVerification(D, 200, success());
    expect(projected).toEqual({ verified: true, domain: D, signing_version: 1 });
  });
  it.each([["owner"], [""], [null], [1], ["SESSION"]])("key_kind %j is off contract", (kind) => {
    expect(validateRemoteSuccess(success({ key_kind: kind }))).toEqual({ ok: false });
  });
  it("the explanation says a session key signed it", () => {
    const text = explainVerification(projectVerification(D, 200, success({ key_kind: "session" })));
    expect(text).toMatch(/session key/);
  });
});
