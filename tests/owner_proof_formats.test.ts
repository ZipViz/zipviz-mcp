import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { canonicalize as joinCanonicalize, signingBytes } from "../src/lib/join-codec.js";
import { canonicalize, ownerProofBytes, ownerProofFormats } from "../src/lib/owner-proof-formats.js";

describe("shared native owner proof codecs", () => {
  it("reuses the existing join serializer rather than a second JS implementation", () => {
    expect(canonicalize).toBe(joinCanonicalize);
    expect(canonicalize({z: "é\u2028🦊", a: "slash/\n\t", nested: {b: null,a: 42}}))
      .toBe('{"a":"slash/\\n\\t","nested":{"a":42,"b":null},"z":"é\u2028🦊"}');
  });
  it("keeps all three pre-existing domain separators byte-for-byte", () => {
    expect(ownerProofFormats.prefixes).toEqual({
      check: "ZipViz check v1", start: "ZipViz signup-start v1", cancel: "ZipViz signup-cancel v1",
    });
    const fields = {schema_version:"1.0",type:"zipviz.check.response",domain:"peer.example.viz",
      challenge:"A".repeat(43),audience:"api.zipviz.ai",signed_at_ms:1700000000000};
    expect(Buffer.from(ownerProofBytes("check",fields))).toEqual(signingBytes(fields, "ZipViz check v1"));
    expect(() => ownerProofBytes("start", fields)).toThrow();
  });
  it("agrees with the public native vectors for check, signup, cancellation and escaping", () => {
    const vectors = JSON.parse(readFileSync(new URL("../contracts/owner-proof-vectors.json", import.meta.url),"utf8"));
    for (const vector of vectors) {
      expect(Buffer.from(ownerProofBytes(vector.kind,vector.fields)).toString("hex")).toBe(vector.canonicalHex);
    }
  });
  it("does not admit signatures, extra fields, unsafe clocks or alternate audiences to the unsigned format", () => {
    const f={schema_version:"1.0",type:"zipviz.check.response",domain:"peer.example.viz",
      challenge:"A".repeat(43),audience:"api.zipviz.ai",signed_at_ms:1700000000000};
    for(const invalid of [{...f,signature:{}},{...f,other:1},{...f,signed_at_ms:NaN},
      {...f,signed_at_ms:Number.MAX_SAFE_INTEGER+1},{...f,audience:"attacker.example"},{...f,challenge:f.challenge+"\n"},{...f,domain:f.domain+"\n"}])
      expect(()=>ownerProofBytes("check",invalid)).toThrow();
  });
});
