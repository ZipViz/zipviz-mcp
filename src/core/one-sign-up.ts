// One sign-up contract (ELU-1244). Portable: no filesystem, key loader or Node
// runtime. Everything here is public routing data. A valid hint approves
// nothing, picks no key and names no custody; only the signer makes keys and
// only the owner, signed in on zipviz.ai, approves.
import { ONE_SIGN_UP_CONTRACT as contract } from "./one-sign-up.generated.js";

const defs = contract.$defs;
const meta = contract["x-zipviz"];

export type SignUpPlatform = (typeof defs.StartHint.properties.platform.enum)[number];
export type SignUpAction = (typeof defs.StartHint.properties.action.enum)[number];
export type CustodyLabel = (typeof defs.KeyMade.properties.custody.enum)[number];
export type RefKind = (typeof defs.PlatformRef.properties.kind.enum)[number];
export type HintRefusalCode = (typeof defs.HintRefusal.properties.code.enum)[number];
export type AdoptRefusalCode = (typeof defs.AdoptResult.properties.code.enum)[number];
export type PlatformRef = Readonly<{ kind: RefKind; value: string }>;
export type StartHint = Readonly<{
  v: 1; type: "zipviz.signup.hint"; platform: SignUpPlatform; action: SignUpAction;
  agent_ref?: PlatformRef; owner_ref?: PlatformRef; wanted_name?: string;
}>;
export type HintResult = Readonly<{ ok: true; hint: StartHint }> | Readonly<{ ok: false; code: HintRefusalCode }>;
export type AdoptResult =
  | Readonly<{ decision: "adopt"; viz_domain: string }>
  | Readonly<{ decision: "wait" }>
  | Readonly<{ decision: "refuse"; code: AdoptRefusalCode }>;

export const SIGN_UP_PLATFORMS = defs.StartHint.properties.platform.enum;
export const SIGN_UP_CUSTODY_LABELS = defs.KeyMade.properties.custody.enum;

class Refusal extends Error {
  constructor(readonly code: HintRefusalCode) { super(code); }
}
const record = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === "object" && !Array.isArray(value);
const full = (pattern: string, value: unknown): value is string =>
  typeof value === "string" && new RegExp(pattern).exec(value)?.[0] === value;
const utf8Length = (value: string) => new TextEncoder().encode(value).byteLength;
const authority = new Set<string>(meta.hint.authorityFields);

/** Refuses duplicate object keys, which JSON.parse would silently collapse. */
function hasDuplicateKeys(text: string): boolean {
  const stack: Array<Set<string> | null> = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "{") { stack.push(new Set()); expectKey = true; }
    else if (c === "[") { stack.push(null); expectKey = false; }
    else if (c === "}" || c === "]") { stack.pop(); expectKey = false; }
    else if (c === ",") { expectKey = stack[stack.length - 1] instanceof Set; }
    else if (c === "\"") {
      let j = i + 1;
      while (j < text.length && text[j] !== "\"") j += text[j] === "\\" ? 2 : 1;
      if (expectKey) {
        let key: string;
        try { key = JSON.parse(text.slice(i, j + 1)) as string; } catch { return true; }
        const keys = stack[stack.length - 1] as Set<string>;
        if (keys.has(key)) return true;
        keys.add(key);
        expectKey = false;
      }
      i = j;
    }
  }
  return false;
}

function checkKeys(value: Record<string, unknown>, allowed: readonly string[]): void {
  const keys = Object.keys(value);
  if (keys.some(key => authority.has(key))) throw new Refusal("E_HINT_AUTHORITY");
  if (keys.some(key => !allowed.includes(key))) throw new Refusal("E_HINT_UNKNOWN_FIELD");
}

function checkRef(value: unknown, kinds: readonly string[]): PlatformRef {
  if (!record(value)) throw new Refusal("E_HINT_INVALID");
  checkKeys(value, Object.keys(defs.PlatformRef.properties));
  if (typeof value.kind !== "string" || !(defs.PlatformRef.properties.kind.enum as readonly string[]).includes(value.kind) ||
      typeof value.value !== "string") throw new Refusal("E_HINT_INVALID");
  if (value.kind === "signer-label") throw new Refusal("E_HINT_AUTHORITY");
  if (!kinds.includes(value.kind) || !full(meta.refKinds[value.kind as RefKind].pattern, value.value))
    throw new Refusal("E_HINT_REF");
  return Object.freeze({ kind: value.kind as RefKind, value: value.value });
}

function checkHint(text: string): StartHint {
  if (typeof text !== "string" || utf8Length(text) > meta.hint.maxBytes) throw new Refusal("E_HINT_INVALID");
  let value: unknown;
  try { value = JSON.parse(text); } catch { throw new Refusal("E_HINT_INVALID"); }
  if (!record(value) || hasDuplicateKeys(text)) throw new Refusal("E_HINT_INVALID");
  // Authority anywhere wins over every other refusal, so it is checked first,
  // including inside refs, before any shape check can stop early.
  for (const ref of [value.agent_ref, value.owner_ref]) {
    if (record(ref) && Object.keys(ref).some(key => authority.has(key))) throw new Refusal("E_HINT_AUTHORITY");
  }
  checkKeys(value, Object.keys(defs.StartHint.properties));
  if (value.v !== 1 || value.type !== defs.StartHint.properties.type.const ||
      defs.StartHint.required.some(key => !(key in value))) throw new Refusal("E_HINT_INVALID");
  if (typeof value.platform !== "string" || !(SIGN_UP_PLATFORMS as readonly string[]).includes(value.platform))
    throw new Refusal("E_HINT_PLATFORM");
  const platform = meta.platforms[value.platform as SignUpPlatform];
  if (typeof value.action !== "string" || !(defs.StartHint.properties.action.enum as readonly string[]).includes(value.action) ||
      !(platform.actions as readonly string[]).includes(value.action)) throw new Refusal("E_HINT_INVALID");
  for (const ref of [value.agent_ref, value.owner_ref]) {
    if (record(ref) && ref.kind === "signer-label") throw new Refusal("E_HINT_AUTHORITY");
  }
  const hint: { -readonly [K in keyof StartHint]: StartHint[K] } = {
    v: 1, type: "zipviz.signup.hint", platform: value.platform as SignUpPlatform, action: value.action as SignUpAction,
  };
  if ("agent_ref" in value) {
    if (platform.agentRef === "none") throw new Refusal("E_HINT_REF");
    hint.agent_ref = checkRef(value.agent_ref, platform.agentRefKinds);
  } else if (platform.agentRef === "required") throw new Refusal("E_HINT_REF");
  if ("owner_ref" in value) hint.owner_ref = checkRef(value.owner_ref, platform.ownerRefKinds);
  if ("wanted_name" in value) {
    if (!full(defs.StartHint.properties.wanted_name.pattern, value.wanted_name)) throw new Refusal("E_HINT_INVALID");
    hint.wanted_name = value.wanted_name as string;
  }
  return Object.freeze(hint);
}

/** Step 1. Parses a start hint from its exact JSON text. Public data only. */
export function parseStartHint(text: string): HintResult {
  try { return { ok: true, hint: checkHint(text) }; }
  catch (error) { return { ok: false, code: error instanceof Refusal ? error.code : "E_HINT_INVALID" }; }
}

/** A signer-label is opaque, random and written only by the signer. */
/** True when the contract lets this platform take this action (ANS is link only). */
export function platformAllows(platform: unknown, action: SignUpAction): boolean {
  if (typeof platform !== "string" || !Object.hasOwn(meta.platforms, platform)) return false;
  return (meta.platforms[platform as SignUpPlatform].actions as readonly string[]).includes(action);
}

export function isSignerLabel(value: unknown): value is string {
  return full(meta.refKinds["signer-label"].pattern, value);
}

export function isCustodyLabel(value: unknown): value is CustodyLabel {
  return typeof value === "string" && (SIGN_UP_CUSTODY_LABELS as readonly string[]).includes(value);
}

/** Step 5. Adopt only our own sign-up, approved, showing our own key. */
export function adoptDecision(signer: unknown, approval: unknown): AdoptResult {
  const approvalProps = defs.ApprovalState.properties;
  if (!record(signer) || Object.keys(signer).length !== 2 ||
      !full(approvalProps.signup_id.pattern, signer.signup_id) || !full(approvalProps.public_key.pattern, signer.public_key) ||
      !record(approval) || Object.keys(approval).some(key => !(key in approvalProps)) ||
      defs.ApprovalState.required.some(key => !(key in approval)) ||
      !full(approvalProps.signup_id.pattern, approval.signup_id) || !full(approvalProps.public_key.pattern, approval.public_key) ||
      typeof approval.state !== "string" || !(approvalProps.state.enum as readonly string[]).includes(approval.state) ||
      ("viz_domain" in approval && !full(approvalProps.viz_domain.pattern, approval.viz_domain)))
    return { decision: "refuse", code: "E_ADOPT_INVALID" };
  if (approval.signup_id !== signer.signup_id) return { decision: "refuse", code: "E_ADOPT_SIGNUP_MISMATCH" };
  if (approval.state === "pending") return { decision: "wait" };
  if (approval.state !== "approved") return { decision: "refuse", code: "E_ADOPT_NOT_APPROVED" };
  if (approval.public_key !== signer.public_key) return { decision: "refuse", code: "E_ADOPT_KEY_MISMATCH" };
  if (typeof approval.viz_domain !== "string") return { decision: "refuse", code: "E_ADOPT_INVALID" };
  return { decision: "adopt", viz_domain: approval.viz_domain };
}
