import { describe, expect, it } from "vitest";
// @ts-expect-error Packaging is dependency-free Node ESM.
import { main } from "../scripts/macos-signer/package.mjs";

// Invalid parser-only calls have no complete production operands. No action can
// reach a signing, Keychain or notarization command even if a rejection regresses.
describe("packaging CLI rejects unsupported options before dispatch", () => {
  it.each(["--password", "--apple-id", "--key-id", "--keychain", "--unknown"])("rejects credential or unknown flag %s", async flag => {
    for (const command of ["build", "verify", "sign", "notarize"]) {
      await expect(main([command, flag, "synthetic-value"])).rejects.toThrow(/unknown|duplicate packaging option/i);
    }
  });
  it.each(["build", "verify", "sign", "notarize"])("rejects duplicate options for %s", async command => {
    await expect(main([command, "--team-id", "BAD", "--team-id", "BAD"])).rejects.toThrow(/unknown|duplicate packaging option/i);
  });
  it("rejects duplicate boolean flags", async () => {
    await expect(main(["build", "--fixture", "--fixture"])).rejects.toThrow(/unknown|duplicate packaging option/i);
  });
  it.each(["sign", "notarize"])("rejects --fixture for %s", async command => {
    await expect(main([command, "--fixture"])).rejects.toThrow(/option is not valid/i);
  });
  it("rejects a missing value before dispatch", async () => {
    await expect(main(["sign", "--identity"])).rejects.toThrow(/missing packaging option value/i);
  });
});
