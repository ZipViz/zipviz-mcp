import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";

// The Mac signer's runtime self-check must hold itself to the same code
// requirement as the install check in the owner-setup contract, Team ID
// included. A copy signed by another Developer ID team must fail it.
const contract = JSON.parse(readFileSync("contracts/owner-setup.json", "utf8"));
const swift = readFileSync("native/SignerHost/Sources/SignerHostMac/MacRuntimeGuard.swift", "utf8");

describe("Mac runtime self-check", () => {
  it("pins the Team ID in its code requirement, matching the owner-setup contract", () => {
    const teamId: string = contract.macOS.teamId;
    expect(teamId).toMatch(/^[A-Z0-9]{10}$/);
    const signature = contract.macOS.commands.find((c: { id: string }) => c.id === "zipviz-signer-signature");
    const expected = String(signature.args.find((a: string) => a.startsWith("-R="))).slice(3);
    const requirements = [...swift.matchAll(/#"(anchor apple generic[^\n]*?)"#/g)].map(m => m[1]);
    expect(requirements).toHaveLength(1);
    expect(requirements[0]).toContain(`certificate leaf[subject.OU] = "${teamId}"`);
    expect(requirements[0]).toBe(expected);
  });
});
