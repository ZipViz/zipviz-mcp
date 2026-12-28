/** Safe codes only: malformed private pending data must never reach an error. */
export class JoinCodecError extends Error {
  constructor(readonly code: string, readonly status = 400) {
    super(code);
    this.name = "JoinCodecError";
  }
}
function fail(code = "E_SIGNUP_SHAPE", status = 400): never { throw new JoinCodecError(code, status); }
function wellFormed(value: string): void {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(++i);
      if (!(next >= 0xdc00 && next <= 0xdfff)) fail();
    } else if (code >= 0xdc00 && code <= 0xdfff) fail();
  }
}

/** RFC 8785 spelling for the small closed join objects; no coercion or toJSON. */
export function canonicalize(value: unknown): string {
  const seen = new Set<object>();
  function encode(item: unknown, depth: number): string {
    if (depth > 32) fail();
    if (item === null) return "null";
    if (typeof item === "string") { wellFormed(item); return JSON.stringify(item); }
    if (typeof item === "boolean") return JSON.stringify(item);
    if (typeof item === "number" && Number.isFinite(item)) return JSON.stringify(item);
    if (typeof item !== "object" || item === null || seen.has(item)
      || Object.getOwnPropertySymbols(item).length > 0) fail();
    seen.add(item);
    try {
      if (Array.isArray(item)) {
        if (Object.keys(item).length !== item.length
          || Object.keys(item).some((key, index) => key !== String(index))) fail();
        return `[${item.map(child => encode(child, depth + 1)).join(",")}]`;
      }
      if (Object.getPrototypeOf(item) !== Object.prototype && Object.getPrototypeOf(item) !== null) fail();
      return `{${Object.keys(item).sort().map(key => {
        wellFormed(key);
        return `${JSON.stringify(key)}:${encode((item as Record<string, unknown>)[key], depth + 1)}`;
      }).join(",")}}`;
    } finally { seen.delete(item); }
  }
  return encode(value, 0);
}


export { ownerProofFormats } from "./owner-proof-formats.generated.js";
import { ownerProofFormats } from "./owner-proof-formats.generated.js";
export type OwnerProofKind = keyof typeof ownerProofFormats.prefixes;

/** Existing native-owner formats only. This codec neither signs nor holds keys. */
export function ownerProofBytes(kind: OwnerProofKind, fields: Record<string, unknown>): Uint8Array {
  const descriptor = ownerProofFormats.fields[kind];
  if (!descriptor || Object.keys(fields).length !== descriptor.length ||
      !descriptor.every(k => Object.hasOwn(fields,k))) fail();
  if (fields.schema_version !== "1.0" || fields.type !== ownerProofFormats.types[kind] ||
      fields.audience !== ownerProofFormats.audience) fail();
  const clock = kind === "check" ? fields.signed_at_ms : fields.issued_at_ms;
  if (!Number.isSafeInteger(clock) || (clock as number) < 0) fail();
  if (kind === "check") {
    if (typeof fields.domain !== "string" || fields.domain.length > 253 ||
        !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+viz$/.test(fields.domain) ||
        typeof fields.challenge !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(fields.challenge)) fail();
  } else {
    const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
    if(typeof fields.signup_id!=="string" || !uuid.test(fields.signup_id)) fail();
    if(kind==="cancel") {
      if(typeof fields.nonce!=="string" || !uuid.test(fields.nonce)) fail();
    } else if(typeof fields.public_key!=="string" || !/^[0-9a-f]{64}$/.test(fields.public_key) ||
              typeof fields.bound_digest!=="string" || !/^[0-9a-f]{64}$/.test(fields.bound_digest)) fail();
  }
  return new TextEncoder().encode(ownerProofFormats.prefixes[kind]+"\0"+canonicalize(fields));
}
