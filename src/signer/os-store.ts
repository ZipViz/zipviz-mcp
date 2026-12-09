import { spawnSync } from "node:child_process";
import { createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";

// ELU-1259: the owner's signing key in the OS password store, for Windows and
// for Linux without admin rights. Switched off by default (see ../os-store.ts).
//
// - Linux: the Secret Service (a desktop keyring) through /usr/bin/secret-tool.
// - Windows: Credential Manager through the in-box Windows PowerShell 5.1, which
//   calls CredReadW / CredWriteW in advapi32 by P/Invoke (Add-Type). Windows
//   has no built-in command that reads a stored secret back: cmdkey only lists,
//   adds and deletes. So the read goes through the Win32 API, with no new
//   dependency and no native code of ours.
// - macOS: not switched on. Macs wait for the Mac app (ELU-1257). A keychain
//   driver can be added to DRIVERS and OS_STORE_PLATFORMS later.
//
// Every tool is run by absolute path, with a fixed minimal environment and no
// shell. A secret is only ever written on the tool's standard input, never in
// its arguments or environment, and never to a file. There is no silent
// fallback: a missing, locked or refusing store fails with a code.
//
// What the store does and does not do (say this plainly to owners):
// - Any program run by the same user can read the key, the agent included.
//   Against a tricked agent this is no stronger than a key file.
// - The key is locked away while the user is logged out, and it is not sitting
//   in a plain file or in a backup of one.
// - No person approves each signature.

export const OS_STORE_SERVICE = "ai.zipviz.signing-key";
export const LINUX_SECRET_TOOL = "/usr/bin/secret-tool";
/** The platforms whose store is switched on. macOS is deliberately absent. */
export const OS_STORE_PLATFORMS = ["linux", "win32"] as const;
export type OsStorePlatform = (typeof OS_STORE_PLATFORMS)[number];

const TOOL_TIMEOUT_MS = 30_000;
const MAX_TOOL_OUTPUT = 4096;
// PKCS#8 DER for Ed25519 is 48 bytes, 64 characters of base64.
const STORED_SECRET_RE = /^[A-Za-z0-9+/]{64}$/;
const ACCOUNT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
// One folder under a drive root, never one made only of dots ("C:\\..").
const WINDOWS_ROOT_RE = /^[A-Za-z]:\\(?!\.+$)[A-Za-z0-9 _.()-]{1,120}$/;

export type OsStoreErrorCode =
  | "E_STORE_UNAVAILABLE"
  | "E_STORE_REFUSED"
  | "E_STORE_EXISTS"
  | "E_STORE_KEY_INVALID"
  | "E_STORE_KEY_MISMATCH"
  | "E_STORE_IDENTITY";

const MESSAGES: Record<OsStoreErrorCode, string> = {
  E_STORE_UNAVAILABLE: "No OS password store can be reached on this machine",
  E_STORE_REFUSED: "The OS password store has no key for this sign-up, is locked, or refused the request",
  E_STORE_EXISTS: "The OS password store already holds a key for this sign-up; it was not replaced",
  E_STORE_KEY_INVALID: "The OS password store returned something that is not an Ed25519 signing key",
  E_STORE_KEY_MISMATCH: "The key in the OS password store does not match the key the registry holds",
  E_STORE_IDENTITY: "Invalid sign-up id for the OS password store",
};

/** Fixed messages only: never the tool's output, the account or the secret. */
export class OsStoreError extends Error {
  readonly code: OsStoreErrorCode;
  constructor(code: OsStoreErrorCode) {
    super(MESSAGES[code]);
    this.name = "OsStoreError";
    this.code = code;
  }
}

export type StoreCall = { file: string; args: readonly string[]; input: string; env: Readonly<Record<string, string>> };
export type ToolResult = { status: number | null; stdout: string; missing: boolean };
/** Runs one store tool. `file` is absolute. `input` is the only channel for a secret. */
export type ToolRunner = (call: StoreCall) => ToolResult;

export const defaultToolRunner: ToolRunner = ({ file, args, input, env }) => {
  if (!(file.startsWith("/") || /^[A-Za-z]:\\/.test(file))) throw new OsStoreError("E_STORE_UNAVAILABLE");
  const result = spawnSync(file, [...args], {
    input,
    env: { ...env },
    timeout: TOOL_TIMEOUT_MS,
    maxBuffer: MAX_TOOL_OUTPUT,
    stdio: ["pipe", "pipe", "ignore"],
    shell: false,
    windowsHide: true,
  });
  const missing = (result.error as NodeJS.ErrnoException | undefined)?.code === "ENOENT";
  return { status: result.error ? null : result.status, stdout: result.stdout?.toString("utf8") ?? "", missing };
};

type Env = Readonly<Record<string, string | undefined>>;

function pick(source: Env, names: readonly string[], base: Record<string, string>): Record<string, string> {
  const env = { ...base };
  for (const name of names) {
    const value = source[name];
    if (typeof value === "string" && value.length > 0 && value.length < 1024) env[name] = value;
  }
  return env;
}

function windowsRoot(env: Env): string {
  const root = env.SystemRoot ?? "C:\\Windows";
  if (!WINDOWS_ROOT_RE.test(root)) throw new OsStoreError("E_STORE_UNAVAILABLE");
  return root;
}

/** The in-box Windows PowerShell 5.1, by absolute path under SystemRoot. */
export function windowsPowerShellPath(env: Env = process.env): string {
  return `${windowsRoot(env)}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
}

const CRED_TYPES = `using System;
using System.Runtime.InteropServices;
public static class ZipVizCred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct CREDENTIAL {
    public uint Flags; public uint Type; public string TargetName; public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
    public uint CredentialBlobSize; public IntPtr CredentialBlob; public uint Persist;
    public uint AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName;
  }
  [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern bool CredRead(string target, uint type, uint flags, out IntPtr credential);
  [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern bool CredWrite(ref CREDENTIAL credential, uint flags);
  [DllImport("advapi32.dll")]
  public static extern void CredFree(IntPtr credential);
}`;

// Exit codes: 0 done, 1 no entry, 2 refused, 3 store unreachable (for
// example Add-Type blocked by Constrained Language Mode). The read writes the
// secret's bytes straight to the standard output stream, not to the
// PowerShell pipeline, so host transcription does not record it.
function windowsScript(op: "read" | "write", target: string): string {
  return `$op = '${op}'
$target = '${target}'
$ErrorActionPreference = 'Stop'
try { Add-Type -TypeDefinition @'
${CRED_TYPES}
'@ } catch { exit 3 }
$M = [System.Runtime.InteropServices.Marshal]
if ($op -eq 'read') {
  $p = [IntPtr]::Zero
  if (-not [ZipVizCred]::CredRead($target, 1, 0, [ref]$p)) {
    if ($M::GetLastWin32Error() -eq 1168) { exit 1 } else { exit 2 }
  }
  try {
    $c = $M::PtrToStructure($p, [type][ZipVizCred+CREDENTIAL])
    $n = [int]$c.CredentialBlobSize
    if ($n -le 0 -or $n -gt 256) { exit 2 }
    $b = New-Object byte[] $n
    $M::Copy($c.CredentialBlob, $b, 0, $n)
    $o = [Console]::OpenStandardOutput()
    $o.Write($b, 0, $n)
    $o.Flush()
    [Array]::Clear($b, 0, $n)
  } finally { [ZipVizCred]::CredFree($p) }
  exit 0
}
if ($op -eq 'write') {
  $s = [Console]::In.ReadLine()
  if ($null -eq $s -or $s -cnotmatch '^[A-Za-z0-9+/]{64}$') { exit 2 }
  $b = [System.Text.Encoding]::ASCII.GetBytes($s)
  $h = $M::AllocHGlobal($b.Length)
  try {
    $M::Copy($b, 0, $h, $b.Length)
    $c = New-Object ZipVizCred+CREDENTIAL
    $c.Type = 1
    $c.TargetName = $target
    $c.CredentialBlobSize = $b.Length
    $c.CredentialBlob = $h
    # CRED_PERSIST_LOCAL_MACHINE: this machine only, never roams with the profile.
    $c.Persist = 2
    $c.UserName = 'zipviz'
    if (-not [ZipVizCred]::CredWrite([ref]$c, 0)) { exit 2 }
  } finally {
    for ($i = 0; $i -lt $b.Length; $i++) { $M::WriteByte($h, $i, 0) }
    $M::FreeHGlobal($h)
    [Array]::Clear($b, 0, $b.Length)
  }
  exit 0
}
exit 2
`;
}

/** What one platform's driver does: read and write one entry. */
type Driver = {
  tool(env: Env): string;
  env(env: Env): Record<string, string>;
  read(account: string): { args: string[]; input: string };
  write(account: string, secret: string): { args: string[]; input: string };
  /** Maps a read's exit status to found, absent or a refusal code. */
  readStatus(status: number | null): "found" | "absent" | OsStoreErrorCode;
  writeOk(status: number | null): true | OsStoreErrorCode;
};

const linuxDriver: Driver = {
  tool: () => LINUX_SECRET_TOOL,
  env: source => pick(source, ["HOME", "USER", "LOGNAME", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"], { PATH: "/usr/bin:/bin" }),
  read: account => ({ args: ["lookup", "service", OS_STORE_SERVICE, "account", account], input: "" }),
  write: (account, secret) => ({
    args: ["store", `--label=ZipViz signing key ${account}`, "service", OS_STORE_SERVICE, "account", account], input: secret,
  }),
  // secret-tool exits 1 both for no entry and for most failures, so a read
  // cannot tell them apart. A locked keyring then fails on the write.
  readStatus: status => status === 0 ? "found" : status === 1 ? "absent" : "E_STORE_REFUSED",
  writeOk: status => status === 0 ? true : "E_STORE_REFUSED",
};

const windowsDriver: Driver = {
  tool: env => windowsPowerShellPath(env),
  env: source => {
    const root = windowsRoot(source);
    return pick(source, ["USERPROFILE", "USERNAME", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"],
      { SystemRoot: root, windir: root, PATH: `${root}\\System32;${root}` });
  },
  read: account => ({ args: powershellArgs(windowsScript("read", `${OS_STORE_SERVICE}/${account}`)), input: "" }),
  write: (account, secret) => ({ args: powershellArgs(windowsScript("write", `${OS_STORE_SERVICE}/${account}`)), input: `${secret}\n` }),
  readStatus: status => status === 0 ? "found" : status === 1 ? "absent" : status === 3 ? "E_STORE_UNAVAILABLE" : "E_STORE_REFUSED",
  writeOk: status => status === 0 ? true : status === 3 ? "E_STORE_UNAVAILABLE" : "E_STORE_REFUSED",
};

function powershellArgs(script: string): string[] {
  return ["-NoProfile", "-NonInteractive", "-NoLogo", "-ExecutionPolicy", "Bypass", "-EncodedCommand",
    Buffer.from(script, "utf16le").toString("base64")];
}

const DRIVERS: Record<OsStorePlatform, Driver> = { linux: linuxDriver, win32: windowsDriver };

/**
 * Whether this machine has a store the route can use, without touching it.
 * Linux: secret-tool is installed and a session bus is running (most servers
 * have neither). Windows: the in-box PowerShell is present. macOS: never.
 */
export function probeOsStore(platform: string, env: Env, exists: (path: string) => boolean): boolean {
  if (platform === "linux") return exists(LINUX_SECRET_TOOL) && typeof env.DBUS_SESSION_BUS_ADDRESS === "string" && env.DBUS_SESSION_BUS_ADDRESS.length > 0;
  if (platform === "win32") {
    try { return exists(windowsPowerShellPath(env)); } catch { return false; }
  }
  return false;
}

export type OsStoreOptions = {
  /** Defaults to process.platform. Only linux and win32 are switched on. */
  platform?: string;
  /** Trusted host code and tests only. Defaults to spawning the absolute tool path. */
  runner?: ToolRunner;
  /** The environment the store tool is built from. Defaults to process.env. */
  env?: Env;
  /** Expected public key (64 hex) per sign-up id, from the registry. A mismatch is refused. */
  expected?: Record<string, string>;
};

/**
 * One OS password store. Entries are keyed by sign-up id, so a key is made
 * before the registry gives a name. The name-to-sign-up mapping is public
 * metadata the caller keeps.
 */
export class OsStore {
  readonly custody = "os-store" as const;
  private readonly driver: Driver | null;
  private readonly runner: ToolRunner;
  private readonly env: Env;
  private readonly expected: Record<string, string>;

  constructor(opts: OsStoreOptions = {}) {
    const platform = opts.platform ?? process.platform;
    this.driver = (OS_STORE_PLATFORMS as readonly string[]).includes(platform) ? DRIVERS[platform as OsStorePlatform] : null;
    this.runner = opts.runner ?? defaultToolRunner;
    this.env = opts.env ?? process.env;
    this.expected = {};
    for (const [account, hex] of Object.entries(opts.expected ?? {})) {
      if (!ACCOUNT_RE.test(account) || !/^[0-9a-f]{64}$/.test(hex)) throw new OsStoreError("E_STORE_IDENTITY");
      this.expected[account] = hex;
    }
  }

  private run(make: (driver: Driver) => { args: string[]; input: string }): { driver: Driver; result: ToolResult } {
    if (this.driver === null) throw new OsStoreError("E_STORE_UNAVAILABLE");
    const driver = this.driver;
    const { args, input } = make(driver);
    let result: ToolResult;
    try { result = this.runner({ file: driver.tool(this.env), args, input, env: driver.env(this.env) }); }
    catch (error) {
      if (error instanceof OsStoreError) throw error;
      throw new OsStoreError("E_STORE_REFUSED");
    }
    if (result.missing) throw new OsStoreError("E_STORE_UNAVAILABLE");
    return { driver, result };
  }

  private readSecret(account: string): string | null {
    if (!ACCOUNT_RE.test(account)) throw new OsStoreError("E_STORE_IDENTITY");
    const { driver, result } = this.run(d => d.read(account));
    const state = driver.readStatus(result.status);
    if (state === "absent") return null;
    if (state !== "found") throw new OsStoreError(state);
    return result.stdout.replace(/\r?\n$/, "");
  }

  /** Reads the private key for one sign-up. Internal to this package's route code; never keep it. */
  loadPrivateKeySync(account: string): KeyObject {
    const secret = this.readSecret(account);
    if (secret === null) throw new OsStoreError("E_STORE_REFUSED");
    if (!STORED_SECRET_RE.test(secret)) throw new OsStoreError("E_STORE_KEY_INVALID");
    let key: KeyObject;
    try { key = createPrivateKey({ key: Buffer.from(secret, "base64"), format: "der", type: "pkcs8" }); }
    catch { throw new OsStoreError("E_STORE_KEY_INVALID"); }
    if (key.asymmetricKeyType !== "ed25519") throw new OsStoreError("E_STORE_KEY_INVALID");
    const expected = this.expected[account];
    if (expected !== undefined && publicHexOf(key) !== expected) throw new OsStoreError("E_STORE_KEY_MISMATCH");
    return key;
  }

  /**
   * Puts a newly made private key into the store under a new sign-up id, then
   * reads it back and checks the public half. Never replaces an entry. The
   * secret travels on the tool's standard input only.
   */
  createSync(account: string, privateKey: KeyObject): void {
    if (privateKey.type !== "private" || privateKey.asymmetricKeyType !== "ed25519") throw new OsStoreError("E_STORE_KEY_INVALID");
    if (this.readSecret(account) !== null) throw new OsStoreError("E_STORE_EXISTS");
    const secret = (privateKey.export({ type: "pkcs8", format: "der" }) as Buffer).toString("base64");
    const { driver, result } = this.run(d => d.write(account, secret));
    const ok = driver.writeOk(result.status);
    if (ok !== true) throw new OsStoreError(ok);
    if (publicHexOf(this.loadPrivateKeySync(account)) !== publicHexOf(privateKey)) throw new OsStoreError("E_STORE_KEY_MISMATCH");
  }

  /** The stored key's public half, 64 hex. */
  publicKeySync(account: string): string {
    return publicHexOf(this.loadPrivateKeySync(account));
  }

  /** Signs bytes with the stored key. The key is read for this call only. */
  signSync(account: string, bytes: Buffer): Buffer {
    return sign(null, bytes, this.loadPrivateKeySync(account));
  }
}

export function publicHexOf(key: KeyObject): string {
  const publicKey = key.type === "private" ? createPublicKey(key) : key;
  return (publicKey.export({ type: "spki", format: "der" }) as Buffer).subarray(-32).toString("hex");
}
