import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { isAgentSubject } from "../src/core/ports.js";

const forbidden = [...Array.from({length:32},(_,i)=>i),...Array.from({length:33},(_,i)=>i+0x7f),0x061c,0x200e,0x200f,...Array.from({length:7},(_,i)=>i+0x2028),...Array.from({length:4},(_,i)=>i+0x2066)];
const subject = {platformId:"buzz",platformOwnerRef:"owner",platformAgentRef:"agent"};

describe("shared subject reference bounds", () => {
  it.each(forbidden)("rejects U+%s in either routing reference in TS and native schema", scalar => {
    const schema=JSON.parse(readFileSync("contracts/signer-v1.json","utf8"));
    for(const field of ["platformOwnerRef","platformAgentRef"] as const) {
      for (const value of [String.fromCodePoint(scalar)+"name","name"+String.fromCodePoint(scalar)+"suffix","name"+String.fromCodePoint(scalar)]) {
      expect(isAgentSubject({...subject,[field]:value})).toBe(false);
      const pattern=schema.$defs.AgentSubject.properties[field].pattern;
      expect(typeof pattern).toBe("string");
      expect(new RegExp(pattern,"u").test(value)).toBe(false);
      }
    }
  });
  it("retains printable Unicode and shared scalar-count bounds", () => {
    expect(isAgentSubject({...subject,platformOwnerRef:"café😀",platformAgentRef:"agent/example"})).toBe(true);
    expect(isAgentSubject({...subject,platformOwnerRef:"😀".repeat(512)})).toBe(true);
    expect(isAgentSubject({...subject,platformOwnerRef:"😀".repeat(513)})).toBe(false);
    expect(isAgentSubject({...subject,platformAgentRef:""})).toBe(false);
  });
});
