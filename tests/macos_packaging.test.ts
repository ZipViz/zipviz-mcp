import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile, chmod, realpath } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
// @ts-expect-error The packaging tool intentionally ships as dependency-free Node ESM.
import { buildBundle, verifyBundle, signBundle, notarizeBundle } from "../scripts/macos-signer/package.mjs";
const teamId = "ABCDE12345", version = "0.0.0", certificate = Buffer.from("public synthetic certificate"), identity = createHash("sha1").update(certificate).digest("hex").toUpperCase();
const profile = { Platform: ["OSX"], Name: "Synthetic distribution profile", UUID: "00000000-0000-4000-8000-000000000001", TeamIdentifier: [teamId], ApplicationIdentifierPrefix: [teamId], ProvisionsAllDevices: true, ExpirationDate: "2099-01-01T00:00:00Z", DeveloperCertificates: [certificate.toString("base64")], Entitlements: { "com.apple.application-identifier": teamId + ".ai.zipviz.signer", "com.apple.developer.team-identifier": teamId, "keychain-access-groups": [teamId + ".ai.zipviz.signer"] } };
const entitlements = profile.Entitlements;
const jobId = "00000000-0000-4000-8000-000000000002";
const signedDetails = [
  "Identifier=ai.zipviz.signer",
  "CodeDirectory v=20500 size=512 flags=0x10000(runtime) hashes=8+7 location=embedded",
  `Authority=Developer ID Application: Example (${teamId})`,
  "Authority=Developer ID Certification Authority",
  `TeamIdentifier=${teamId}`,
  "Timestamp=Dec 6, 2026 at 12:00:00 PM",
  "CDHash=synthetic",
].join("\n") + "\n";
const diagnosticStreams = (text: string, stream: string) => stream === "stdout" ? { stdout: text, stderr: "" }
  : stream === "stderr" ? { stdout: "", stderr: text }
  : { stdout: text.split("\n").filter((_, index) => index % 2 === 0).join("\n"), stderr: text.split("\n").filter((_, index) => index % 2 !== 0).join("\n") };

function macho(cpu = 0x0100000c, signed = false) {
  const b = Buffer.alloc(signed ? 48 : 32);
  b.writeUInt32LE(0xfeedfacf, 0);
  b.writeUInt32LE(cpu, 4);
  b.writeUInt32LE(cpu === 0x01000007 ? 3 : 0, 8);
  b.writeUInt32LE(2, 12);
  if (signed) {
    b.writeUInt32LE(1, 16);
    b.writeUInt32LE(16, 20);
    b.writeUInt32LE(0x1d, 32);
    b.writeUInt32LE(16, 36);
  }
  return b;
}
describe("macOS packaging preparation", () => {
  let dir: string, executable: string, bundle: string, provisioningProfile: string;
  beforeEach(async () => { dir = await mkdtemp(join(await realpath(tmpdir()), "zipviz-package-")); await chmod(dir, 0o700); executable = join(dir, "native-host"); bundle = join(dir, "ZipVizSigner.app"); provisioningProfile = join(dir, "distribution.provisionprofile"); await writeFile(executable, macho(), { mode: 0o755 }); await writeFile(provisioningProfile, "synthetic profile", { mode: 0o644 }); });
  afterEach(async () => { await rm(dir, { recursive: true, force: true }); });
  const options = () => ({ executable, output: bundle, version, teamId, arch: "arm64" });
  const context = (run: any) => ({ run, platform: "darwin", env: {}, now: () => Date.parse("2026-12-06T00:00:00Z") });
  function fakeRunner(overrides: Record<string, unknown> = {}) {
    return vi.fn(async (file: string, args: string[], input?: string) => {
      const command = file + " " + args.join(" ");
      if (overrides[command] !== undefined)
        return { stdout: overrides[command], stderr: "" };
      if (file === "/usr/bin/security")
        return { stdout: "synthetic cms", stderr: "" };
      if (file === "/usr/bin/python3")
        return { stdout: JSON.stringify(input === "synthetic cms" ? (overrides.profile ?? profile) : entitlements), stderr: "" };
      if (file === "/usr/bin/codesign" && args.some(arg => arg.startsWith("--extract-certificates"))) {
        const option = args.find(arg => arg.startsWith("--extract-certificates="));
        if (!option || args.includes("--extract-certificates") || args.length !== 3 || args[0] !== "--display" || args[2] !== bundle)
          throw new Error("Certificate extraction requires one attached optional argument");
        const prefix = option.slice("--extract-certificates=".length);
        if (!prefix) throw new Error("Certificate prefix is required");
        await writeFile(prefix + "0", certificate);
        return { stdout: "", stderr: "" };
      }
      if (file === "/usr/bin/codesign" && args.includes("--display") && args.includes("--entitlements"))
        return { stdout: "synthetic entitlements", stderr: "" };
      if (file === "/usr/bin/codesign" && args.includes("--display"))
        return (overrides.signedDiagnostics as { stdout: string; stderr: string } | undefined) ?? { stdout: "", stderr: signedDetails };
      if (file === "/usr/sbin/spctl")
        return (overrides.gatekeeperDiagnostics as { stdout: string; stderr: string } | undefined) ?? { stdout: "", stderr: `${bundle}: accepted\nsource=Notarized Developer ID\norigin=Developer ID Application: Example (${teamId})\n` };
      if (file === "/usr/bin/codesign" && args.includes("--sign")) {
        await writeFile(join(bundle, "Contents/MacOS/zipviz-signer"), macho(0x0100000c, true));
        return { stdout: "", stderr: "" };
      }
      if (file === "/usr/bin/xcrun" && args[0] === "notarytool" && args[1] === "submit")
        return { stdout: JSON.stringify({ id: jobId, status: "Accepted" }), stderr: "" };
      if (file === "/usr/bin/xcrun" && args[0] === "notarytool" && args[1] === "log")
        return { stdout: JSON.stringify({ jobId, status: "Accepted", statusCode: 0, issues: null }), stderr: "" };
      if (file === "/usr/bin/ditto")
        await writeFile(args.at(-1)!, "synthetic zip");
      return { stdout: "", stderr: "" };
    });
  }
  it("requires an explicit real native executable; no contract-checker fallback", async () => {
    await expect(buildBundle({ ...options(), executable: undefined })).rejects.toThrow(/executable/i);
    await expect(buildBundle({ ...options(), executable: join(dir, "missing") })).rejects.toThrow();
  });
  it("builds and verifies a marked unsigned fixture without running any commands", async () => {
    const run = vi.fn();
    const fixture = join(dir, "ZipVizSignerFixture.app");
    await buildBundle({ ...options(), output: fixture, fixture: true }, context(run));
    const result = await verifyBundle({ bundle: fixture, fixture: true }, context(run));
    expect(result.kind).toBe("fixture");
    expect(run).not.toHaveBeenCalled();
    expect(await readFile(join(fixture, "Contents/Info.plist"), "utf8")).toContain("ZipVizNonDistributable");
    expect(await readFile(join(fixture, "Contents/Info.plist"), "utf8")).toContain("ai.zipviz.signer.fixture");
    await expect(buildBundle({ ...options(), fixture: true })).rejects.toThrow(/fixture/i);
  });
  it("creates the required native-only bundle layout and owner-visible UI flag", async () => {
    await buildBundle(options());
    const result = await verifyBundle({ bundle });
    expect(result).toMatchObject({ kind: "production", arch: ["arm64"], teamId, version });
    const plist = await readFile(join(bundle, "Contents/Info.plist"), "utf8");
    expect(plist).toContain("LSUIElement");
    expect(plist).toContain("zipviz-signer");
    await expect(readFile(join(bundle, "Contents/embedded.provisionprofile"))).rejects.toThrow();
  });
  it.each([Buffer.from("#!/usr/bin/env node\n"), macho(7), macho(0x0100000c, true), Buffer.alloc(3)])("refuses script, wrong architecture, signed or invalid input", async (bytes) => {
    await writeFile(executable, bytes);
    await expect(buildBundle(options())).rejects.toThrow();
  });
  it("refuses a different explicitly requested architecture", async () => {
    await expect(buildBundle({ ...options(), arch: "x86_64" })).rejects.toThrow(/arch/i);
  });
  it("refuses interpreters even when their executable is Mach-O", async () => {
    const node = join(dir, "node");
    await writeFile(node, macho(), { mode: 0o755 });
    await expect(buildBundle({ ...options(), executable: node })).rejects.toThrow(/interpreter/i);
  });
  it("never overwrites output or follows input/output symlinks", async () => {
    await buildBundle(options());
    await expect(buildBundle(options())).rejects.toThrow();
    const link = join(dir, "alias");
    await symlink(executable, link);
    await expect(buildBundle({ ...options(), executable: link, output: join(dir, "other.app") })).rejects.toThrow();
    const parent = join(dir, "linkdir");
    await symlink(dir, parent);
    await expect(buildBundle({ ...options(), output: join(parent, "ZipVizSignerFixture.app"), fixture: true })).rejects.toThrow();
  });
  it("rejects non-private output parents and unexpected bundle resources", async () => {
    await chmod(dir, 0o777);
    await expect(buildBundle(options())).rejects.toThrow(/writ|permission|unsafe/i);
    await chmod(dir, 0o700);
    await buildBundle(options());
    await writeFile(join(bundle, "Contents/Resources/plugin.js"), "untrusted");
    await expect(verifyBundle({ bundle })).rejects.toThrow();
  });
  it("detects modified native input copied into the bundle", async () => {
    await buildBundle(options());
    await writeFile(join(bundle, "Contents/MacOS/zipviz-signer"), Buffer.concat([macho(), Buffer.from("changed")]));
    await expect(verifyBundle({ bundle })).rejects.toThrow(/hash|digest|changed/i);
  });
  it.each(["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"])("refuses future signing/notarization in %s before any tool runs", async (field) => {
    const run = vi.fn();
    await buildBundle(options());
    const ctx = { ...context(run), env: { [field]: "present" } };
    await expect(signBundle({ bundle, identity, teamId, provisioningProfile }, ctx)).rejects.toThrow(/SSH|GUI/i);
    await expect(notarizeBundle({ bundle, identity, teamId, provisioningProfile, keychainProfile: "owner-notary", archive: join(dir, "release.zip") }, ctx)).rejects.toThrow(/SSH|GUI/i);
    expect(run).not.toHaveBeenCalled();
  });
  it("fixtures are rejected from signing and notarization without touching credentials", async () => {
    const fixture = join(dir, "ZipVizSignerFixture.app"), run = vi.fn();
    await buildBundle({ ...options(), output: fixture, fixture: true });
    await expect(signBundle({ bundle: fixture, identity, teamId, provisioningProfile }, context(run))).rejects.toThrow(/fixture/i);
    await expect(notarizeBundle({ bundle: fixture, identity, teamId, provisioningProfile, keychainProfile: "owner-notary", archive: join(dir, "release.zip") }, context(run))).rejects.toThrow(/fixture/i);
    expect(run).not.toHaveBeenCalled();
  });
  it.each([{}, { identity: "Developer ID Application: Example" }, { identity: "-" }, { teamId: "BAD" }, { provisioningProfile: undefined }])("requires explicit certificate, team and provisioning profile inputs", async (change) => {
    const run = vi.fn();
    await buildBundle(options());
    const config = Object.keys(change).length ? { bundle, identity, teamId, provisioningProfile, ...change } : { bundle, teamId, provisioningProfile };
    await expect(signBundle(config, context(run))).rejects.toThrow();
    expect(run).not.toHaveBeenCalled();
  });
  it("models certificate extraction optional arguments without accepting split argv", async () => {
    const run = fakeRunner(), prefix = join(dir, "public-certificate");
    await expect(run("/usr/bin/codesign", ["--display", "--extract-certificates", prefix, bundle])).rejects.toThrow(/attached optional argument/);
    await expect(run("/usr/bin/codesign", ["--display", "--extract-certificates=" + prefix, bundle])).resolves.toEqual({ stdout: "", stderr: "" });
    expect(await readFile(prefix + "0")).toEqual(certificate);
  });
  it("extracts the signed leaf certificate with a single attached optional argument", async () => {
    await buildBundle(options());
    const run = fakeRunner();
    await signBundle({ bundle, identity, teamId, provisioningProfile }, context(run));
    const extraction = run.mock.calls.find(([file, args]) => file === "/usr/bin/codesign" && args.some(arg => arg.startsWith("--extract-certificates")))!;
    expect(extraction[1]).toHaveLength(3);
    expect(extraction[1][0]).toBe("--display");
    expect(extraction[1][1]).toMatch(/^--extract-certificates=.+/);
    expect(extraction[1][2]).toBe(bundle);
    expect(extraction[1]).not.toContain("--extract-certificates");
  });
  it("signs with one explicit Developer ID identity and the closed entitlements, never deep-signs or unlocks", async () => {
    await buildBundle(options());
    const run = fakeRunner();
    await signBundle({ bundle, identity, teamId, provisioningProfile }, context(run));
    const calls = run.mock.calls;
    const signing = calls.find(([file, args]) => file === "/usr/bin/codesign" && args.includes("--sign"))!;
    expect(signing[1]).toContain(identity);
    expect(signing[1]).toContain("runtime");
    expect(signing[1]).toContain("--timestamp");
    expect(signing[1]).not.toContain("--deep");
    const text = JSON.stringify(calls);
    expect(text).not.toMatch(/unlock-keychain|import|find-identity|store-credentials|--password|--apple-id|--key-id/);
    const embed = await readFile(join(bundle, "Contents/embedded.provisionprofile"), "utf8");
    expect(embed).toBe("synthetic profile");
  });
  it.each([
    { ...profile, TeamIdentifier: ["OTHER12345"] },
    { ...profile, ExpirationDate: "2000-01-01T00:00:00Z" },
    { ...profile, ProvisionsAllDevices: false },
    { ...profile, DeveloperCertificates: [] },
    { ...profile, Entitlements: { ...entitlements, "get-task-allow": true } },
    { ...profile, Entitlements: { ...entitlements, "keychain-access-groups": ["*"] } },
  ])("refuses mismatched, expired, debug or unrestricted profile metadata before signing", async (badProfile) => {
    await buildBundle(options());
    const run = fakeRunner({ profile: badProfile });
    await expect(signBundle({ bundle, identity, teamId, provisioningProfile }, context(run))).rejects.toThrow();
    expect(run.mock.calls.some(([file, args]) => file === "/usr/bin/codesign" && args.includes("--sign"))).toBe(false);
  });
  it.each([
    ["missing timestamp", signedDetails.replace(/^Timestamp=.*\n/m, "")],
    ["none timestamp", signedDetails.replace(/^Timestamp=.*$/m, "Timestamp=none")],
    ["uppercase none timestamp", signedDetails.replace(/^Timestamp=.*$/m, "Timestamp=NONE")],
    ["empty timestamp", signedDetails.replace(/^Timestamp=.*$/m, "Timestamp=   ")],
    ["local signing time only", signedDetails.replace(/^Timestamp=.*$/m, "Signed Time=Dec 6, 2026 at 12:00:00 PM")],
    ["wrong identifier", signedDetails.replace("Identifier=ai.zipviz.signer", "Identifier=ai.zipviz.other")],
    ["unanchored identifier", signedDetails.replace("Identifier=ai.zipviz.signer", "DecoyIdentifier=ai.zipviz.signer")],
    ["contradictory identifier", signedDetails + "Identifier=ai.zipviz.other\n"],
    ["wrong team", signedDetails.replace(`TeamIdentifier=${teamId}`, "TeamIdentifier=OTHER12345")],
    ["unanchored team", signedDetails.replace(`TeamIdentifier=${teamId}`, `DecoyTeamIdentifier=${teamId}`)],
    ["contradictory team", signedDetails + "TeamIdentifier=OTHER12345\n"],
    ["unanchored authority", signedDetails.replace("Authority=Developer ID Application:", "DecoyAuthority=Developer ID Application:")],
    ["unanchored code directory", signedDetails.replace("CodeDirectory v=", "Decoy CodeDirectory v=")],
    ["runtime decoy outside code directory", signedDetails.replace("flags=0x10000(runtime)", "flags=0x0(none)") + "Decoy flags=0x10000(runtime)\n"],
    ["unanchored timestamp", signedDetails.replace("Timestamp=", "DecoyTimestamp=")],
  ])("rejects %s before notarization submission", async (_label, details) => {
    await buildBundle(options());
    const run = fakeRunner({ signedDiagnostics: { stdout: "", stderr: details } });
    await expect(signBundle({ bundle, identity, teamId, provisioningProfile }, context(run))).rejects.toThrow(/signature|identifier|timestamp|authority|runtime|team/i);
    run.mockClear();
    const archive = join(dir, "release.zip");
    await expect(notarizeBundle({ bundle, identity, teamId, provisioningProfile, keychainProfile: "owner-notary", archive }, context(run))).rejects.toThrow(/signature|identifier|timestamp|authority|runtime|team/i);
    expect(run.mock.calls.some(([file, args]) => file === "/usr/bin/xcrun" && args[0] === "notarytool" && args[1] === "submit")).toBe(false);
    expect(run.mock.calls.some(([file]) => file === "/usr/bin/ditto")).toBe(false);
    await expect(readFile(archive)).rejects.toThrow();
  });
  it.each(["stdout", "stderr", "split", "crlf"])("accepts complete signed diagnostics in %s", async stream => {
    await buildBundle(options());
    const details = stream === "crlf" ? signedDetails.replaceAll("\n", "\r\n") : signedDetails;
    const run = fakeRunner({ signedDiagnostics: diagnosticStreams(details, stream === "crlf" ? "stderr" : stream) });
    await expect(signBundle({ bundle, identity, teamId, provisioningProfile }, context(run))).resolves.toMatchObject({ mode: "signed" });
  });
  it.each([
    ["disabled assessment", "assessments disabled\n"],
    ["disabled with accepted decoy", "APP: accepted\nsource=Notarized Developer ID\nassessments disabled\n"],
    ["local override", "APP: accepted\nsource=Notarized Developer ID\noverride=security disabled\n"],
    ["uppercase override", "APP: accepted\nsource=Notarized Developer ID\nOVERRIDE=local policy\n"],
    ["non-notarized source", "APP: accepted\nsource=Developer ID\n"],
    ["missing source", "APP: accepted\n"],
    ["unanchored source", "APP: accepted\nDecoysource=Notarized Developer ID\n"],
    ["missing accepted result", "source=Notarized Developer ID\n"],
    ["rejected result", "APP: rejected\nsource=Notarized Developer ID\n"],
    ["acceptance prose decoy", "APP: accepted by local override policy\nsource=Notarized Developer ID\n"],
    ["contradictory source", "APP: accepted\nsource=Notarized Developer ID\nsource=Developer ID\n"],
  ])("refuses exit-zero Gatekeeper %s and produces no final ZIP", async (_label, text) => {
    await buildBundle(options());
    const run = fakeRunner({ gatekeeperDiagnostics: { stdout: "", stderr: text.replaceAll("APP", bundle) } });
    await signBundle({ bundle, identity, teamId, provisioningProfile }, context(run));
    run.mockClear();
    const archive = join(dir, "release.zip");
    await expect(notarizeBundle({ bundle, identity, teamId, provisioningProfile, keychainProfile: "owner-notary", archive }, context(run))).rejects.toThrow(/Gatekeeper|notarized|assessment/i);
    expect(run.mock.calls.filter(([file, args]) => file === "/usr/bin/xcrun" && args[0] === "notarytool" && args[1] === "submit")).toHaveLength(1);
    expect(run.mock.calls.filter(([file]) => file === "/usr/bin/ditto")).toHaveLength(1);
    await expect(readFile(archive)).rejects.toThrow();
  });
  it.each(["stdout", "stderr", "split", "crlf"])("accepts notarized Gatekeeper diagnostics in %s", async stream => {
    await buildBundle(options());
    let details = `${bundle}: accepted\nsource=Notarized Developer ID\norigin=Developer ID Application: Example (${teamId})\n`;
    if (stream === "crlf") details = details.replaceAll("\n", "\r\n");
    const run = fakeRunner({ gatekeeperDiagnostics: diagnosticStreams(details, stream === "crlf" ? "stderr" : stream) });
    await signBundle({ bundle, identity, teamId, provisioningProfile }, context(run));
    const archive = join(dir, "release.zip");
    await expect(notarizeBundle({ bundle, identity, teamId, provisioningProfile, keychainProfile: "owner-notary", archive }, context(run))).resolves.toMatchObject({ mode: "notarized", submissionId: jobId });
    expect(await readFile(archive, "utf8")).toBe("synthetic zip");
  });
  it("notarizes once, checks accepted log, staples and validates the app, assesses it, then builds final ZIP", async () => {
    await buildBundle(options());
    const run = fakeRunner();
    await signBundle({ bundle, identity, teamId, provisioningProfile }, context(run));
    run.mockClear();
    const archive = join(dir, "release.zip");
    await notarizeBundle({ bundle, identity, teamId, provisioningProfile, keychainProfile: "owner-notary", archive }, context(run));
    const calls = run.mock.calls.map(([file, args]) => [file, ...args]);
    const submit = calls.find(c => c[1] === "notarytool" && c[2] === "submit")!;
    expect(submit).toContain("--keychain-profile");
    expect(submit).toContain("owner-notary");
    expect(submit).toContain("--wait");
    const staple = calls.findIndex(c => c[1] === "stapler" && c[2] === "staple");
    const validate = calls.findIndex(c => c[1] === "stapler" && c[2] === "validate");
    const assess = calls.findIndex(c => c[0] === "/usr/sbin/spctl");
    const finalZip = calls.findLastIndex(c => c[0] === "/usr/bin/ditto");
    expect(calls[staple].at(-1)).toBe(bundle);
    expect(validate).toBeGreaterThan(staple);
    expect(assess).toBeGreaterThan(validate);
    expect(finalZip).toBeGreaterThan(assess);
    expect(calls[finalZip].at(-1)).toMatch(/distribution\.zip$/);
    expect(await readFile(archive, "utf8")).toBe("synthetic zip");
    expect(calls.filter(c => c[1] === "notarytool" && c[2] === "submit")).toHaveLength(1);
  });
  it.each(["Invalid", "In Progress", "Rejected", undefined])("rejects notary status %s and never staples or retries", async (status) => {
    await buildBundle(options());
    const run = fakeRunner();
    await signBundle({ bundle, identity, teamId, provisioningProfile }, context(run));
    run.mockClear();
    const base = run.getMockImplementation()!;
    run.mockImplementation(async (file, args, input) => file === "/usr/bin/xcrun" && args[0] === "notarytool" && args[1] === "submit" ? { stdout: JSON.stringify({ id: jobId, status }), stderr: "" } : base(file, args, input));
    await expect(notarizeBundle({ bundle, identity, teamId, provisioningProfile, keychainProfile: "owner-notary", archive: join(dir, "release.zip") }, context(run))).rejects.toThrow();
    expect(run.mock.calls.filter(([f, a]) => f === "/usr/bin/xcrun" && a[0] === "notarytool" && a[1] === "submit")).toHaveLength(1);
    expect(run.mock.calls.some(([f, a]) => f === "/usr/bin/xcrun" && a[0] === "stapler")).toBe(false);
  });
  it("sanitizes raw tool failures instead of logging private tool output", async () => {
    await buildBundle(options());
    const run = vi.fn(async () => { throw new Error("sensitive user data"); });
    await expect(signBundle({ bundle, identity, teamId, provisioningProfile }, context(run))).rejects.toThrow(/command|tool/i);
    try {
      await signBundle({ bundle, identity, teamId, provisioningProfile }, context(run));
    }
    catch (error) {
      expect(String(error)).not.toContain("sensitive");
    }
  });
  it("refuses known fixtures and contract checkers as production input", async () => {
    for (const name of ["packaging-fixture", "Checks", "signer-contract-checks"]) {
      const input = join(dir, name);
      await writeFile(input, macho(), { mode: 0o755 });
      await expect(buildBundle({ ...options(), executable: input })).rejects.toThrow(/fixture|checker/i);
    }
  });
  it("refuses a marked fixture even when its native executable is renamed", async () => {
    await writeFile(executable, Buffer.concat([macho(), Buffer.from("ZIPVIZ_NON_DISTRIBUTABLE_FIXTURE")]));
    await expect(buildBundle(options())).rejects.toThrow(/fixture/i);
  });
  it("never follows a metadata symlink in the bundle", async () => {
    await buildBundle(options());
    const metadata = join(bundle, "Contents/Resources/package-metadata.json");
    const saved = join(dir, "meta.json");
    await writeFile(saved, await readFile(metadata), { mode: 0o644 });
    await rm(metadata);
    await symlink(saved, metadata);
    await expect(verifyBundle({ bundle })).rejects.toThrow(/symlink/i);
  });
  it("closed actual entitlements reject runtime exceptions even when false", async () => {
    await buildBundle(options());
    const run = fakeRunner();
    const base = run.getMockImplementation()!;
    run.mockImplementation(async (file, args, input) => file === "/usr/bin/python3" && input !== "synthetic cms" ? { stdout: JSON.stringify({ ...entitlements, "com.apple.security.cs.allow-jit": false }), stderr: "" } : base(file, args, input));
    await expect(signBundle({ bundle, identity, teamId, provisioningProfile }, context(run))).rejects.toThrow(/entitlements/i);
  });
  it("checks the actual signed leaf certificate rather than accepting the requested SHA alone", async () => {
    await buildBundle(options());
    const run = fakeRunner();
    const base = run.getMockImplementation()!;
    run.mockImplementation(async (file, args, input) => {
      const value = await base(file, args, input);
      if (file === "/usr/bin/codesign") {
        const option = args.find(arg => arg.startsWith("--extract-certificates="));
        if (option) await writeFile(option.slice("--extract-certificates=".length) + "0", "wrong public certificate");
      }
      return value;
    });
    await expect(signBundle({ bundle, identity, teamId, provisioningProfile }, context(run))).rejects.toThrow(/fingerprint/i);
  });
  it.each(["not-a-uuid", undefined])("requires a valid accepted submission ID %s", async (id) => {
    await buildBundle(options());
    const run = fakeRunner();
    await signBundle({ bundle, identity, teamId, provisioningProfile }, context(run));
    run.mockClear();
    const base = run.getMockImplementation()!;
    run.mockImplementation(async (file, args, input) => file === "/usr/bin/xcrun" && args[0] === "notarytool" && args[1] === "submit" ? { stdout: JSON.stringify({ id, status: "Accepted" }), stderr: "" } : base(file, args, input));
    await expect(notarizeBundle({ bundle, identity, teamId, provisioningProfile, keychainProfile: "owner-notary", archive: join(dir, "release.zip") }, context(run))).rejects.toThrow(/Accepted/i);
    expect(run.mock.calls.some(([file, args]) => file === "/usr/bin/xcrun" && args[0] === "stapler")).toBe(false);
  });
  it("accepted notarization with warning issues stops for owner log review", async () => {
    await buildBundle(options());
    const run = fakeRunner();
    await signBundle({ bundle, identity, teamId, provisioningProfile }, context(run));
    run.mockClear();
    const base = run.getMockImplementation()!;
    run.mockImplementation(async (file, args, input) => file === "/usr/bin/xcrun" && args[0] === "notarytool" && args[1] === "log" ? { stdout: JSON.stringify({ jobId, status: "Accepted", statusCode: 0, issues: [{ severity: "warning" }] }), stderr: "" } : base(file, args, input));
    await expect(notarizeBundle({ bundle, identity, teamId, provisioningProfile, keychainProfile: "owner-notary", archive: join(dir, "release.zip") }, context(run))).rejects.toMatchObject({ submissionId: jobId });
    expect(run.mock.calls.some(([file, args]) => file === "/usr/bin/xcrun" && args[0] === "stapler")).toBe(false);
  });
  it("stapler failure prevents Gatekeeper assessment and final ZIP creation", async () => {
    await buildBundle(options());
    const run = fakeRunner();
    await signBundle({ bundle, identity, teamId, provisioningProfile }, context(run));
    run.mockClear();
    const base = run.getMockImplementation()!;
    run.mockImplementation(async (file, args, input) => {
      if (file === "/usr/bin/xcrun" && args[0] === "stapler" && args[1] === "staple")
        throw new Error("synthetic failure");
      return base(file, args, input);
    });
    const archive = join(dir, "release.zip");
    await expect(notarizeBundle({ bundle, identity, teamId, provisioningProfile, keychainProfile: "owner-notary", archive }, context(run))).rejects.toMatchObject({ submissionId: jobId });
    expect(run.mock.calls.some(([file]) => file === "/usr/sbin/spctl")).toBe(false);
    await expect(readFile(archive)).rejects.toThrow();
  });
  it("final archive cannot be created inside the signed app", async () => {
    const run = vi.fn();
    await buildBundle(options());
    await expect(notarizeBundle({ bundle, identity, teamId, provisioningProfile, keychainProfile: "owner-notary", archive: join(bundle, "Contents/Resources/release.zip") }, context(run))).rejects.toThrow(/outside/i);
    expect(run).not.toHaveBeenCalled();
  });
  it("refuses a fixture marker at verification even if package metadata is rewritten", async () => {
    await buildBundle(options());
    const bytes = Buffer.concat([macho(), Buffer.from("ZIPVIZ_NON_DISTRIBUTABLE_FIXTURE")]);
    await writeFile(join(bundle, "Contents/MacOS/zipviz-signer"), bytes);
    const path = join(bundle, "Contents/Resources/package-metadata.json");
    const metadata = JSON.parse(await readFile(path, "utf8"));
    metadata.unsignedExecutableSha256 = createHash("sha256").update(bytes).digest("hex");
    await writeFile(path, JSON.stringify(metadata));
    const run = vi.fn();
    await expect(signBundle({ bundle, identity, teamId, provisioningProfile }, context(run))).rejects.toThrow(/fixture/i);
    expect(run).not.toHaveBeenCalled();
  });
  it.each(["-p", "--password", ".profile", "_profile"])("rejects option-shaped keychain profile name %s before any Apple command", async (keychainProfile) => {
    await buildBundle(options());
    const run = vi.fn();
    await expect(notarizeBundle({ bundle, identity, teamId, provisioningProfile, keychainProfile, archive: join(dir, "release.zip") }, context(run))).rejects.toThrow(/profile name/i);
    expect(run).not.toHaveBeenCalled();
  });
});
