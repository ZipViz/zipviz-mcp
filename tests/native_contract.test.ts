import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createPublicKey, verify } from "node:crypto";

describe("single-source native signer contract", () => {
  it("keeps generated Swift and TS boundary artifacts exact", () => {
    execFileSync(process.execPath, ["scripts/generate-signer-contracts.mjs", "--check"]);
  });
  it("has a closed agent-plane handshake with no management or key fields", () => {
    const schema = JSON.parse(readFileSync("contracts/signer-v1.json", "utf8"));
    const defs = schema.$defs;
    expect(Object.keys(defs.Prepare.properties).sort()).toEqual(["protocol","id","op","subject","message","timestamp","expectedDomain"].sort());
    expect(defs.Prepare.properties.op.const).toBe("prepare-message");
    expect(defs.Commit.properties.op.const).toBe("commit-message");
    expect(defs.Cancel.properties.op.const).toBe("cancel-message");
    for (const item of Object.values(defs) as Record<string, unknown>[]) {
      if (item.type === "object") expect(item.additionalProperties).toBe(false);
    }
    expect(schema["x-zipviz"].maxClockSkewMs).toBe(300000);
    expect(schema["x-zipviz"].maxPending).toBe(8);
    expect(schema["x-zipviz"].canonicalMessageV1Order).toEqual(["v", "from", "message", "timestamp"]);
    expect(schema["x-zipviz"].custody.publicReadRequiresUserPresence).toBe(false);
    expect(schema["x-zipviz"].custody.seedRequiresUserPresence).toBe(true);
    expect(schema["x-zipviz"].custody.mutationRequiresReviewAndLAContext).toBe(true);
  });
  it("retains byte-exact existing v1 envelope and Ed25519 vectors without private material", () => {
    const vectors = JSON.parse(readFileSync("contracts/message-v1-vectors.json", "utf8"));
    for (const v of vectors) {
      expect(v.canonical).toBe(JSON.stringify({v:1,from:v.domain,message:v.message,timestamp:v.timestamp}));
      const key = createPublicKey({key:Buffer.from("302a300506032b6570032100"+v.publicKey,"hex"),format:"der",type:"spki"});
      expect(verify(null,Buffer.from(v.canonical),key,Buffer.from(v.signature,"base64"))).toBe(true);
      expect(verify(null,Buffer.from(v.canonical+" "),key,Buffer.from(v.signature,"base64"))).toBe(false);
      expect(Object.keys(v).some(k=>/seed|private|secret/i.test(k))).toBe(false);
    }
  });
});
