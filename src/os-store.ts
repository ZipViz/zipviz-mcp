// Node entry for the OS password store sign-up route (ELU-1259): Windows, and
// Linux without admin rights, when no ZipViz signer is installed. Switched off
// by default. It adds no MCP tool; the MCP tools (ELU-1248) and the command
// line (ELU-1249) wire it in. Shared vectors: test-vectors/os-store-route-v1.json.
//
// Order of choice: a signer if one is installed, otherwise this route,
// otherwise stop with a plain message. Never a key file.
//
// There is no import, migrate or export here, by decision (Zorro, ELU-1259,
// 09/12/2026). The key is always made in place: a new key is generated in
// this process and handed straight to the store on its standard input. It is
// never written to a file, printed, or put in an argument or environment.
import { generateKeyPairSync } from "node:crypto";
import { adoptDecision, platformAllows, type AdoptResult, type PlatformRef, type SignUpPlatform } from "./core/one-sign-up.js";
import { JoinCodecError, checkStart, makeStart, type StartFields } from "./lib/join-codec.js";
import { OsStore, OsStoreError, publicHexOf } from "./signer/os-store.js";

export {
  OsStore, OsStoreError, probeOsStore, windowsPowerShellPath, defaultToolRunner,
  OS_STORE_SERVICE, OS_STORE_PLATFORMS, LINUX_SECRET_TOOL,
} from "./signer/os-store.js";
export type {
  OsStoreErrorCode, OsStoreOptions, OsStorePlatform, StoreCall, ToolResult, ToolRunner,
} from "./signer/os-store.js";

/** The route is offered only when this is exactly "1". Off by default. */
export const OS_STORE_ROUTE_FLAG = "ZIPVIZ_OS_STORE_ROUTE";

/**
 * The warning shown to the owner once, before the key is made.
 * [COPY NEEDED]: Stu's words, pending on ELU-1259. Do not switch the route on
 * for owners until this placeholder is replaced with the approved text.
 */
export const OS_STORE_WARNING = "[COPY NEEDED]";

export type RouteStopCode = "E_ROUTE_OFF" | "E_ROUTE_MAC_APP" | "E_ROUTE_PLATFORM" | "E_ROUTE_NO_KEYRING" | "E_ROUTE_NO_STORE";

/** Plain messages for each stop. Draft wording; Stu may change it. */
export const ROUTE_MESSAGES: Readonly<Record<RouteStopCode, string>> = Object.freeze({
  E_ROUTE_OFF: "No ZipViz signer is installed, and signing up with the OS password store is switched off. Nothing was saved.",
  E_ROUTE_MAC_APP: "On a Mac, sign up with the ZipViz Mac app. Nothing was saved.",
  E_ROUTE_PLATFORM: "This operating system has no ZipViz sign-up route yet. Nothing was saved.",
  E_ROUTE_NO_KEYRING: "This Linux machine has no keyring running, so it has no sign-up route without admin rights. Ask an admin to install the ZipViz server signer. Nothing was saved.",
  E_ROUTE_NO_STORE: "Windows Credential Manager could not be reached on this machine, so it has no sign-up route. Nothing was saved.",
});

export type RouteInput = {
  platform: string;
  signerInstalled: boolean;
  /** From probeOsStore. */
  storeAvailable: boolean;
  /** From osStoreRouteEnabled. */
  enabled: boolean;
};
export type RouteChoice =
  | Readonly<{ route: "signer" }>
  | Readonly<{ route: "os-store"; warning: string }>
  | Readonly<{ route: "none"; code: RouteStopCode; message: string }>;

export function osStoreRouteEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  return env[OS_STORE_ROUTE_FLAG] === "1";
}

const stop = (code: RouteStopCode): RouteChoice => Object.freeze({ route: "none", code, message: ROUTE_MESSAGES[code] });

/** Picks the sign-up route. Pure: the caller supplies what it found. */
export function chooseSignUpRoute(input: RouteInput): RouteChoice {
  if (input.signerInstalled) return Object.freeze({ route: "signer" });
  if (!input.enabled) return stop("E_ROUTE_OFF");
  if (input.platform === "darwin") return stop("E_ROUTE_MAC_APP");
  if (input.platform !== "linux" && input.platform !== "win32") return stop("E_ROUTE_PLATFORM");
  if (!input.storeAvailable) return stop(input.platform === "linux" ? "E_ROUTE_NO_KEYRING" : "E_ROUTE_NO_STORE");
  return Object.freeze({ route: "os-store", warning: OS_STORE_WARNING });
}

export type OsStoreSignUpOptions = {
  store: OsStore;
  /** Shows text to the owner. Called once, with the warning, before anything else. */
  show: (text: string) => void | Promise<void>;
  fields: StartFields;
  platform: SignUpPlatform;
  platformRef: PlatformRef;
  signupId: string;
  issuedAt: number;
  audience: string;
  /** Sends the signed sign-up request to the registry. */
  send: (bytes: string) => Promise<unknown>;
};

/**
 * Steps 2 and 3 of the one sign-up contract for the os-store route: show the
 * warning, make the key straight into the store, then send the sign-up
 * request signed with the stored key and reporting custody "os-store".
 * Nothing is sent unless the store took the key and gave the same key back.
 */
export async function osStoreSignUp(opts: OsStoreSignUpOptions): Promise<{ signupId: string; publicKey: string }> {
  // Validate everything first: bad input shows nothing and never touches the
  // store, so it can leave no unused entry behind. A sign-up is a register,
  // so a link-only platform (ans) is refused.
  if (!platformAllows(opts.platform, "register")) throw new JoinCodecError("E_REPORTED", 400);
  checkStart(opts.fields, opts.signupId, opts.issuedAt, opts.audience,
    { platform: opts.platform, platform_ref: opts.platformRef, custody_reported: "os-store" });
  await opts.show(OS_STORE_WARNING);
  const { privateKey } = generateKeyPairSync("ed25519");
  opts.store.createSync(opts.signupId, privateKey);
  const stored = opts.store.loadPrivateKeySync(opts.signupId);
  const bytes = makeStart(opts.fields, opts.signupId, stored, opts.issuedAt, opts.audience, {
    platform: opts.platform, platform_ref: opts.platformRef, custody_reported: "os-store",
  });
  await opts.send(bytes);
  return { signupId: opts.signupId, publicKey: publicHexOf(stored) };
}

/**
 * Step 5: adopt only our own approved sign-up showing the stored key. A
 * stored key that does not match the registry is refused.
 */
export async function osStoreAdopt(store: OsStore, signupId: string, approval: unknown): Promise<AdoptResult> {
  let publicKey: string;
  try { publicKey = store.publicKeySync(signupId); }
  catch (error) {
    if (error instanceof OsStoreError) throw error;
    throw new OsStoreError("E_STORE_REFUSED");
  }
  return adoptDecision({ signup_id: signupId, public_key: publicKey }, approval);
}
