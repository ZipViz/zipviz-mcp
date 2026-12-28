import { describe, expect, it } from "vitest";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
const decoder = fileURLToPath(new URL("../scripts/macos-signer/decode-plist.py", import.meta.url));
// A cold system Python startup took 6.3 s on macOS CI. Bound the child to
// 10 s and allow 15 s only for these real-parser cases, including when filtered.
const run = (input: string) => spawnSync("/usr/bin/python3", [decoder], {
  input, encoding: "utf8", timeout: 10_000, killSignal: "SIGKILL",
});
describe("public packaging metadata plist decoder", () => {
  it("uses the standard parser for real NSDate and NSData XML types", () => {
    const result = run('<?xml version="1.0"?><plist version="1.0"><dict><key>ExpirationDate</key><date>2040-01-01T00:00:00Z</date><key>DeveloperCertificates</key><array><data>cHVibGlj</data></array></dict></plist>');
    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout)).toEqual({ ExpirationDate: "2040-01-01T00:00:00Z", DeveloperCertificates: ["cHVibGlj"] });
  }, 15_000);
  it.each([
    '<plist version="1.0"><dict><key>x</key><string>one</string><key>x</key><string>two</string></dict></plist>',
    '<!DOCTYPE plist [<!ENTITY x "arbitrary">]><plist version="1.0"><string>&x;</string></plist>',
    '<plist version="1.0">' + "<array>".repeat(40) + '<string>x</string>' + "</array>".repeat(40) + '</plist>',
    "x".repeat(2 * 1024 * 1024 + 1),
  ])("rejects ambiguous, entity, deep or oversized input without echoing it", input => {
    const result = run(input);
    expect(result.status).toBe(1);
    expect(result.stdout).toBe("");
    expect(result.stderr).toBe("Invalid public packaging plist\n");
  }, 15_000);
});
