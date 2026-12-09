// ELU-1248: the local signer as the public package sees it.
//
// The local signer is the ZipViz Mac app or the ZipViz server signer. It makes
// every key for a live name, holds it, and signs with it. This package never
// sees a private key on this route; it asks the signer and checks each
// signature against the signer's own public binding before using it.
//
// This file is an interface only. The real transports are not in the public
// package yet: the server signer ships after the scan and Simon's patent check
// (ELU-1261), and the Mac app's hand-off is switched on in the signed release
// (ELU-1257). Until then discoverLocalSigner() finds none, and tests pass a fake.
//
// Switched off: nothing here changes behavior unless ZIPVIZ_LOCAL_SIGNER_ROUTE
// is exactly "1". Off, signing and joining stay exactly as they were.
import { createPublicKey, verify } from "node:crypto";
import { existsSync } from "node:fs";
import type { PlatformRef } from "../core/one-sign-up.js";
import { OsStore, osStoreRouteEnabled, probeOsStore } from "../os-store.js";
import { OsStoreNames } from "../lib/os-store-names.js";

/** The route is used only when this is exactly "1". Off by default. */
export const SIGNER_ROUTE_FLAG = "ZIPVIZ_LOCAL_SIGNER_ROUTE";
/** Key-file mode, for tests only, needs this setting with exactly KEY_FILE_TEST_ONLY. */
export const KEY_FILE_MODE_FLAG = "ZIPVIZ_KEY_FILE_MODE";
export const KEY_FILE_TEST_ONLY = "test-only";
/** The live registry. Key-file mode never signs up a name here. */
export const LIVE_AUDIENCE = "api.zipviz.ai";

/** The signing purposes the signer accepts, one per signed message type. */
export const SIGNER_PURPOSES = ["join-v1", "message-v1", "envelope-v2", "envelope-v3"] as const;
export type SignerPurpose = (typeof SIGNER_PURPOSES)[number];
export type SignerCustody = "mac-app" | "server-signer";
export type SignerBinding = { keyId: string; publicKey: string };

export interface LocalSigner {
  /** Where the signer holds its keys, as it reports it (ELU-1244 custody label). */
  readonly custody: SignerCustody;
  /**
   * Step 2 of the one sign-up contract: make a new key for this sign-up, from a
   * contract start hint (public data only). Never imports a key. The identity
   * used for join signing is the sign-up id until the name is adopted.
   */
  makeSignUpKey(request: { signupId: string; hint: string }): Promise<{ publicKey: string; platformRef: PlatformRef }>;
  /** The public half the signer holds for an identity (a sign-up id or a .viz domain). */
  binding(identity: string, purpose: SignerPurpose): Promise<SignerBinding>;
  /** Signs canonical UTF-8 bytes for one identity and purpose; base64 signature. */
  sign(identity: string, purpose: SignerPurpose, canonical: string): Promise<string>;
  /** Step 5: tie the approved name to the sign-up's key, after this package checked the registry. */
  adoptSignUp(request: { signupId: string; domain: string; publicKey: string }): Promise<void>;
}

export class LocalSignerError extends Error {
  constructor(readonly code: "E_SIGNER_UNAVAILABLE" | "E_SIGNER_REFUSED" | "E_SIGNER_SIGNATURE") {
    super(code);
    this.name = "LocalSignerError";
  }
}

/**
 * Finds the signer installed on this machine. None is reachable from the
 * public package yet (see the top of this file), so this always returns null.
 */
export function discoverLocalSigner(): LocalSigner | null {
  return null;
}

type Env = Readonly<Record<string, string | undefined>>;

export function signerRouteEnabled(env: Env = process.env): boolean {
  return env[SIGNER_ROUTE_FLAG] === "1";
}
export function keyFileTestMode(env: Env = process.env): boolean {
  return env[KEY_FILE_MODE_FLAG] === KEY_FILE_TEST_ONLY;
}

const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");
const HEX64 = /^[0-9a-f]{64}$/;
const SIGNATURE_B64 = /^[A-Za-z0-9+/]{86}==$/;

/**
 * Asks the signer for a signature and checks it against the signer's own
 * binding for that identity and purpose. Fails closed on anything else.
 */
export async function signThroughSigner(signer: LocalSigner, identity: string, purpose: SignerPurpose, canonical: string):
  Promise<{ signature: string; publicKey: string }> {
  let binding: SignerBinding;
  let signature: string;
  try {
    binding = await signer.binding(identity, purpose);
    signature = await signer.sign(identity, purpose, canonical);
  } catch { throw new LocalSignerError("E_SIGNER_REFUSED"); }
  if (!binding || typeof binding.publicKey !== "string" || !HEX64.test(binding.publicKey)) throw new LocalSignerError("E_SIGNER_SIGNATURE");
  if (typeof signature !== "string" || !SIGNATURE_B64.test(signature)) throw new LocalSignerError("E_SIGNER_SIGNATURE");
  let ok = false;
  try {
    const key = createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(binding.publicKey, "hex")]), format: "der", type: "spki" });
    ok = verify(null, Buffer.from(canonical, "utf8"), key, Buffer.from(signature, "base64"));
  } catch { ok = false; }
  if (!ok) throw new LocalSignerError("E_SIGNER_SIGNATURE");
  return { signature, publicKey: binding.publicKey };
}

/** How zipviz_sign_message and zipviz_send sign. */
export type SigningRoute =
  | Readonly<{ mode: "file" }>
  | Readonly<{ mode: "signer"; signer: LocalSigner }>
  | Readonly<{ mode: "os-store"; store: OsStore; names: OsStoreNames }>
  | Readonly<{ mode: "none"; message: string }>;

/** Draft wording; Stu may change it. */
export const NO_SIGNER_MESSAGE =
  "No ZipViz signer is installed on this machine, so nothing was signed. Sign with the ZipViz Mac app or the ZipViz server signer. Key files are for tests only.";

/**
 * Route off: today's key-file path, unchanged. Route on: the signer if one is
 * installed; else key files only in explicit test mode; else the OS password
 * store, for names adopted through it, when its own switch is on and a store
 * is reachable; else a plain refusal.
 */
export function signingRouteFor(opts: {
  env?: Env; signer?: LocalSigner | null; store?: OsStore | null; platform?: string; names?: OsStoreNames;
} = {}): SigningRoute {
  const env = opts.env ?? process.env;
  if (!signerRouteEnabled(env)) return Object.freeze({ mode: "file" });
  const signer = opts.signer === undefined ? discoverLocalSigner() : opts.signer;
  if (signer) return Object.freeze({ mode: "signer", signer });
  if (keyFileTestMode(env)) return Object.freeze({ mode: "file" });
  if (osStoreRouteEnabled(env)) {
    const platform = opts.platform ?? process.platform;
    const store = opts.store !== undefined ? opts.store
      : probeOsStore(platform, env, existsSync) ? new OsStore({ platform, env }) : null;
    if (store) return Object.freeze({ mode: "os-store", store, names: opts.names ?? new OsStoreNames({ platform }) });
  }
  return Object.freeze({ mode: "none", message: NO_SIGNER_MESSAGE });
}

/** Draft wording; Stu may change it. */
export const NO_STORE_NAME_MESSAGE =
  "This name was not adopted through the OS password store on this computer, so nothing was signed. Adopt it first with zipviz_join_adopt.";

/**
 * Signs as a name adopted through the OS password store: finds its store entry
 * from the adopt record, signs with that entry, and checks the signature
 * against the public key recorded at adopt. Fails closed otherwise.
 */
export async function signThroughStore(store: OsStore, names: OsStoreNames, domain: string, canonical: string): Promise<string> {
  const name = await names.lookup(domain);
  if (!name) throw new Error(NO_STORE_NAME_MESSAGE);
  let signature: Buffer;
  try { signature = store.signSync(name.signupId, Buffer.from(canonical, "utf8")); }
  catch { throw new LocalSignerError("E_SIGNER_REFUSED"); }
  let ok = false;
  try {
    const key = createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(name.publicKey, "hex")]), format: "der", type: "spki" });
    ok = signature.length === 64 && verify(null, Buffer.from(canonical, "utf8"), key, signature);
  } catch { ok = false; }
  if (!ok) throw new LocalSignerError("E_SIGNER_SIGNATURE");
  return signature.toString("base64");
}
