import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { chmod, mkdir, mkdtemp, readFile, realpath, lstat, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";
// @ts-expect-error Packaging is dependency-free Node ESM.
import { buildBundle, signBundle, notarizeBundle } from "../scripts/macos-signer/package.mjs";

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
      // Model the macOS optional argument exactly in every release-tool fake.
      if (file === "/usr/bin/codesign" && args.includes("--extract-certificates"))
        throw new Error("Certificate extraction requires the attached argument form");
      const extraction = args.find(arg => arg.startsWith("--extract-certificates="));
      if (file === "/usr/bin/codesign" && extraction) {
        const prefix = extraction.slice("--extract-certificates=".length);
        if (!prefix || args.length !== 3) throw new Error("Invalid attached certificate extraction arguments");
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
  it("rejects split certificate extraction arguments in the profile-policy fake", async () => {
    const run = profileRunner(validProfile);
    await expect(run("/usr/bin/codesign", ["--display", "--extract-certificates", join(dir, "leaf"), bundle])).rejects.toThrow("attached");
  });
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
  it("uses a readable app root while retaining a private staging parent", async () => {
    await buildBundle(buildOptions());
    expect((await lstat(bundle)).mode & 0o777).toBe(0o755);
    expect((await lstat(dir)).mode & 0o777).toBe(0o700);
  });
  it("preserves app-root mode 0755 under a restrictive caller umask", async () => {
    const module = pathToFileURL(join(process.cwd(), "scripts/macos-signer/package.mjs")).href;
    const script = `import { buildBundle } from ${JSON.stringify(module)}; process.umask(0o077); await buildBundle(${JSON.stringify(buildOptions())});`;
    execFileSync(process.execPath, ["--input-type=module", "--eval", script]);
    for (const [path, mode] of [
      [bundle, 0o755],
      [join(bundle, "Contents"), 0o755],
      [join(bundle, "Contents/MacOS"), 0o755],
      [join(bundle, "Contents/Resources"), 0o755],
      [join(bundle, "Contents/MacOS/zipviz-signer"), 0o755],
      [join(bundle, "Contents/Info.plist"), 0o644],
      [join(bundle, "Contents/Resources/package-metadata.json"), 0o644],
    ] as const) {
      expect((await lstat(path)).mode & 0o777, path).toBe(mode);
    }
    expect((await lstat(dir)).mode & 0o777).toBe(0o700);
  });
  it("still rejects a group/world-writable staging parent", async () => {
    await chmod(dir, 0o777);
    await expect(buildBundle(buildOptions())).rejects.toThrow(/writ|unsafe/i);
    await chmod(dir, 0o700);
  });
  it.each(["zipvizsigner.app", "ZIPVIZSIGNER.APP", "zIpViZsIgNeR.aPp"])("rejects nested archive paths through APFS case alias %s before any Apple command", async alias => {
    await buildBundle(buildOptions());
    const run = vi.fn();
    const archive = join(dir, alias, "nonexistent", "release.zip");
    await expect(notarizeBundle({ ...releaseOptions(), keychainProfile: "synthetic-notary", archive }, context(run))).rejects.toThrow(/archive must be outside/i);
    expect(run).not.toHaveBeenCalled();
  });
  it("allows a boundary-prefix sibling archive directory", async () => {
    await buildBundle(buildOptions());
    const parent = join(dir, "ZipVizSigner.app-archive");
    await mkdir(parent, { mode: 0o700 });
    const run = vi.fn();
    // This unsigned bundle reaches the next explicit precondition, proving the
    // sibling path was accepted without invoking any release command.
    await expect(notarizeBundle({ ...releaseOptions(), keychainProfile: "synthetic-notary", archive: join(parent, "release.zip") }, context(run))).rejects.toThrow(/matching signed production app required/i);
    expect(run).not.toHaveBeenCalled();
  });

});
