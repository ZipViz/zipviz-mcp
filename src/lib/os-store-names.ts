// ELU-1248: which OS password store entry holds an adopted name's key.
//
// The store keeps the key under its sign-up id (ELU-1259). After adopt checks
// the registry, this records the name -> sign-up id link so zipviz_sign_message
// and zipviz_send can sign as that name. The record is public data only:
// the name, the sign-up id and the public key. No secret is ever written.
//
// Only adopt writes a record, so a sign-up that was never adopted (abandoned,
// cancelled, or from another session) has none, and its key can never sign.
//
// Linux reuses JoinStore's checked writer (owner-only 0700/0600, fsync,
// rename, no symlinks), in its own folder ~/.zipviz/os-store-names/. Windows
// has no POSIX owner or mode bits, so JoinStore refuses every path there; it
// uses JoinStore's PublicRecordStore instead: same folder layout, no links followed
// (symlinks and junctions are refused), a fresh temporary file renamed into
// place, and the user profile's own access rules. Records are named by a fixed
// id derived from the name, so lookup needs no directory listing.
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { JoinStore, PublicRecordStore } from "./join-store.js";
import { JOIN_DOMAIN, JOIN_UUID } from "./join-codec.js";

export const OS_STORE_NAMES_DIR = "os-store-names";
const HEX64 = /^[0-9a-f]{64}$/;

export type OsStoreName = { domain: string; signupId: string; publicKey: string };

/** A UUIDv4-shaped id derived from the name, so the record path is fixed. */
export function nameRecordId(domain: string): string {
  const h = createHash("sha256").update(`zipviz os-store name v1\0${domain}`, "utf8").digest("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${"89ab"[parseInt(h[16], 16) & 3]}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

type Records = { read(id: string): Promise<unknown>; write(id: string, value: unknown): Promise<void> };

export class OsStoreNames {
  private readonly records: Records;
  private readonly root: string;
  constructor(opts: { root?: string; platform?: string } = {}) {
    this.root = resolve(opts.root ?? join(homedir(), ".zipviz", OS_STORE_NAMES_DIR));
    this.records = (opts.platform ?? process.platform) === "win32" ? new PublicRecordStore(this.root) : new JoinStore(this.root);
  }

  async record(name: OsStoreName): Promise<void> {
    if (!JOIN_DOMAIN.test(name.domain) || !JOIN_UUID.test(name.signupId) || !HEX64.test(name.publicKey)) throw new Error("Invalid name record");
    await this.records.write(nameRecordId(name.domain),
      { schema_version: "1.0", domain: name.domain, signup_id: name.signupId, public_key: name.publicKey });
  }

  /** The adopted record for this name, or null if there is none. */
  async lookup(domain: string): Promise<OsStoreName | null> {
    if (!JOIN_DOMAIN.test(domain)) return null;
    // Look before reading: reading would create the folders.
    if (!existsSync(join(this.root, "pending", `${nameRecordId(domain)}.json`))) return null;
    let value: unknown;
    try { value = await this.records.read(nameRecordId(domain)); } catch { return null; }
    const v = value as Record<string, unknown> | null;
    if (!v || typeof v !== "object" || Object.keys(v).sort().join(",") !== "domain,public_key,schema_version,signup_id"
      || v.schema_version !== "1.0" || v.domain !== domain || typeof v.signup_id !== "string" || !JOIN_UUID.test(v.signup_id)
      || typeof v.public_key !== "string" || !HEX64.test(v.public_key)) return null;
    return { domain, signupId: v.signup_id, publicKey: v.public_key };
  }
}
