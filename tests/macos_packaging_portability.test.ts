import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
// @ts-expect-error Packaging is dependency-free Node ESM.
import { buildBundle, signBundle } from "../scripts/macos-signer/package.mjs";

const teamId = "ABCDE12345";
const certificate = Buffer.from("public synthetic portability certificate");
const identity = createHash("sha1").update(certificate).digest("hex").toUpperCase();
const validProfile = {
  TeamIdentifier: [teamId], ApplicationIdentifierPrefix: [teamId], Platform: ["OSX"],
  ProvisionsAllDevices: true, ExpirationDate: "2099-01-01T00:00:00Z",
  DeveloperCertificates: [certificate.toString("base64")],
  Entitlements: {
    "com.apple.application-identifier": teamId + ".ai.zipviz.signer",
    "com.apple.developer.team-identifier": teamId,
    "keychain-access-groups": [teamId + ".ai.zipviz.signer"],
  },
};
function macho(signed = false) {
  const bytes = Buffer.alloc(signed ? 48 : 32);
  bytes.writeUInt32LE(0xfeedfacf, 0);
  bytes.writeUInt32LE(0x0100000c, 4);
  bytes.writeUInt32LE(2, 12);
  if (signed) {
    bytes.writeUInt32LE(1, 16);
    bytes.writeUInt32LE(16, 20);
    bytes.writeUInt32LE(0x1d, 32);
    bytes.writeUInt32LE(16, 36);
  }
  return bytes;
}
describe("macOS packaging portability and profile preflight", () => {
  let dir: string, executable: string, bundle: string, provisioningProfile: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(await realpath(tmpdir()), "zipviz-package-portable-"));
    await chmod(dir, 0o700);
    executable = join(dir, "native-host");
    bundle = join(dir, "ZipVizSigner.app");
    provisioningProfile = join(dir, "distribution.provisionprofile");
    await writeFile(executable, macho(), { mode: 0o755 });
    await writeFile(provisioningProfile, "synthetic profile", { mode: 0o644 });
  });
  afterEach(async () => { await rm(dir, { recursive: true, force: true }); });
  const buildOptions = () => ({ executable, output: bundle, teamId, version: "0.0.0", arch: "arm64" });
  const releaseOptions = () => ({ bundle, identity, teamId, provisioningProfile });
  const context = (run: any) => ({ platform: "darwin", env: {}, now: () => Date.parse("2026-12-06T00:00:00Z"), run });
  function profileRunner(profile: unknown) {
    return vi.fn(async (file: string, args: string[], input?: string) => {
      if (file === "/usr/bin/security") return { stdout: "synthetic cms", stderr: "" };
      if (file === "/usr/bin/python3") return { stdout: JSON.stringify(input === "synthetic cms" ? profile : validProfile.Entitlements), stderr: "" };
      if (file === "/usr/bin/codesign" && args.includes("--sign")) {
        await writeFile(join(bundle, "Contents/MacOS/zipviz-signer"), macho(true));
        return { stdout: "", stderr: "" };
      }
      // This profile-policy runner supports both reviewed and corrected argument
      // forms. Dedicated command-construction tests enforce the attached form.
      const extraction = args.find(arg => arg.startsWith("--extract-certificates="));
      if (file === "/usr/bin/codesign" && (extraction || args.includes("--extract-certificates"))) {
        const prefix = extraction ? extraction.slice("--extract-certificates=".length) : args[args.indexOf("--extract-certificates") + 1];
        await writeFile(prefix + "0", certificate);
        return { stdout: "", stderr: "" };
      }
      if (file === "/usr/bin/codesign" && args.includes("--entitlements")) return { stdout: "synthetic entitlements", stderr: "" };
      if (file === "/usr/bin/codesign" && args.includes("--display"))
        return { stdout: "", stderr: `Identifier=ai.zipviz.signer\nAuthority=Developer ID Application: Example (${teamId})\nTeamIdentifier=${teamId}\nCodeDirectory v=20500 flags=0x10000(runtime)\nTimestamp=Dec 6, 2026 at 12:00:00 AM\n` };
      if (file === "/usr/bin/codesign" && args.includes("--verify")) return { stdout: "", stderr: "" };
      throw new Error("Unexpected fake packaging command");
    });
  }
  it("canonicalizes a symlinked temporary root before creating packaging stage paths", async () => {
    const physical = join(dir, "physical"), alias = join(dir, "alias");
    await mkdir(physical, { mode: 0o700 });
    await symlink(physical, alias, "dir");
    const canonicalStage = await mkdtemp(join(await realpath(alias), "stage-"));
    const output = join(canonicalStage, "ZipVizSigner.app");
    expect(await buildBundle({ ...buildOptions(), output })).toMatchObject({ mode: "unsigned" });
    await expect(buildBundle({ ...buildOptions(), output: join(alias, "ZipVizSigner.app") })).rejects.toThrow(/symlink/i);
  });
  it.each([undefined, null, "OSX", [], ["iOS"], { 0: "OSX" }])("rejects non-macOS Platform metadata %j before signing", async Platform => {
    await buildBundle(buildOptions());
    const run = profileRunner({ ...validProfile, Platform });
    await expect(signBundle(releaseOptions(), context(run))).rejects.toThrow(/profile metadata/i);
    expect(run.mock.calls.some(([file]) => file === "/usr/bin/codesign")).toBe(false);
    await expect(readFile(join(bundle, "Contents/embedded.provisionprofile"))).rejects.toThrow();
  });
  it.each([2099, ["2099-01-01T00:00:00Z"], null, true, {}])("rejects non-string profile expiry %j before signing", async ExpirationDate => {
    await buildBundle(buildOptions());
    const run = profileRunner({ ...validProfile, ExpirationDate });
    await expect(signBundle(releaseOptions(), context(run))).rejects.toThrow(/profile metadata/i);
    expect(run.mock.calls.some(([file]) => file === "/usr/bin/codesign")).toBe(false);
    await expect(readFile(join(bundle, "Contents/embedded.provisionprofile"))).rejects.toThrow();
  });
  it.each([["OSX"], ["iOS", "OSX"]])("accepts an OSX platform array %j and string expiry at preflight", async (...Platform) => {
    await buildBundle(buildOptions());
    const run = profileRunner({ ...validProfile, Platform });
    await expect(signBundle(releaseOptions(), context(run))).resolves.toMatchObject({ mode: "signed" });
    expect(run.mock.calls.some(([file, args]) => file === "/usr/bin/codesign" && args.includes("--sign"))).toBe(true);
  });
});
