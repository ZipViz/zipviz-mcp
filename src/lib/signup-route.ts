// The join tools' sign-up routes.
//
// Switched off unless ZIPVIZ_LOCAL_SIGNER_ROUTE=1; off, the join tools use the
// JoinClient exactly as before. On, the order is fixed:
//
//   1. a local signer (Mac app or server signer) makes the key and signs;
//   2. key files, only with ZIPVIZ_KEY_FILE_MODE=test-only, and never for the
//      live registry;
//   3. the OS password store on Windows, or Linux with a keyring,
//      when its own switch is on;
//   4. otherwise a plain message saying which route fits. No key is made and
//      nothing is written.
//
// On routes 1 and 3 nothing is written under ~/.zipviz/keys: the signer or the
// store holds the key, and the sign-up's retained request stays in memory for
// this session only.
import { existsSync } from "node:fs";
import { randomBytes, randomUUID } from "node:crypto";
import { isSignerLabel, parseStartHint } from "../core/one-sign-up.js";
import {
  OsStore, OsStoreError, OS_STORE_WARNING, chooseSignUpRoute, osStoreRouteEnabled, osStoreSignUp, probeOsStore,
} from "../os-store.js";
import {
  KEY_FILE_TEST_ONLY, LIVE_AUDIENCE, LocalSignerError, discoverLocalSigner, keyFileTestMode, signThroughSigner,
  signerRouteEnabled, type LocalSigner,
} from "../signer/local-signer.js";
import {
  JOIN_MESSAGES, JoinClient, JoinError, joinStartSchema, joinTransport, joinStatusSchema, type JoinClientOptions, type JoinReceipt,
  type JoinStartInput,
} from "./join-client.js";
import {
  JOIN_UUID, JoinCodecError, canonicalize, fingerprint, makeCancel, makeCancelWithSigner, makeStart, makeStartWithSigner,
  type SignerHeldKey, type StartFields,
} from "./join-codec.js";
import type { z } from "zod";
import { OsStoreNames } from "./os-store-names.js";

type Env = Readonly<Record<string, string | undefined>>;

/** What the join tools call. JoinClient and RoutedJoinClient both fit. */
export interface JoinTools {
  start(input: JoinStartInput, options?: JoinStartOptions): Promise<unknown>;
  status(input: z.infer<typeof joinStatusSchema>): Promise<unknown>;
  cancel(signupId: string): Promise<unknown>;
  adopt(signupId: string): Promise<unknown>;
}

/** Per-call choices for a new sign-up that are not part of the signed request. */
export interface JoinStartOptions {
  /**
   * The owner has seen OS_STORE_WARNING. The OS password store route makes no
   * key until this is true: the first call returns the warning instead.
   */
  acceptStoreWarning?: boolean;
}

export interface SignUpRouteOptions {
  /** Defaults to process.env. */
  env?: Env;
  /** Undefined: discover the installed signer. Null: none. */
  signer?: LocalSigner | null;
  /** Undefined: probe this machine's store. Null: none. */
  store?: OsStore | null;
  /** Defaults to process.platform. */
  platform?: string;
  /** Registry transport, clock and ids; tests inject a synthetic registry. */
  join?: JoinClientOptions;
  /** Where adopted os-store names are recorded. Defaults to ~/.zipviz/os-store-names. */
  names?: OsStoreNames;
}

/*
 * Draft wording below; It may change. The owner warning itself is
 * OS_STORE_WARNING, still "[COPY NEEDED]".
 */
export const OS_STORE_ROUTE_NOTE =
  "This is the weaker route: the key is kept in this computer's password store, and any program you run can read it. " +
  "The stronger routes are the ZipViz Mac app and the ZipViz server signer.";
export const KEY_FILE_ROUTE_NOTE = "Key-file mode is test only. It never signs up a live name.";

export const STORE_WARNING_NEXT_STEP =
  "No key was made and nothing was sent. Show this warning to your human. Only if they agree, call zipviz_join_start again " +
  "with the same fields and accept_store_warning: true.";

const OWNER_INSTRUCTIONS =
  "Give your human the approval URL, code and key fingerprint. Only approve if this key matches what your agent showed you.";

/**
 * The registry an audience names, compared loosely: any case, surrounding
 * spaces, an http(s) scheme, a :443 port, trailing slashes or dots.
 */
export function normalizeAudience(audience: string): string {
  return audience.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "").replace(/:443$/, "").replace(/\.+$/, "");
}

/**
 * True when key-file requests would reach the live registry: the default
 * transport always posts to api.zipviz.ai, whatever the audience says.
 */
export function isLiveTarget(join: JoinClientOptions | undefined): boolean {
  const transport = join?.transport ?? joinTransport;
  return transport === joinTransport || normalizeAudience(join?.audience ?? LIVE_AUDIENCE) === LIVE_AUDIENCE;
}

export function joinClientFor(opts: SignUpRouteOptions = {}): JoinTools {
  if (!signerRouteEnabled(opts.env ?? process.env)) return new JoinClient(opts.join);
  return new RoutedJoinClient(opts);
}

type Route = "signer" | "os-store";
type Session = { route: Route; publicKey: string; bytes: string; resign: () => Promise<string>; receipt: JoinReceipt | null };

export class RoutedJoinClient implements JoinTools {
  private readonly env: Env;
  private readonly signer: LocalSigner | null;
  private readonly platform: string;
  private readonly registry: JoinClient;
  private readonly audience: string;
  private readonly now: () => number;
  private readonly uuid: () => string;
  private readonly storeOption: OsStore | null | undefined;
  private storeChecked = false;
  private storeValue: OsStore | null = null;
  private readonly sessions = new Map<string, Session>();
  private readonly names: OsStoreNames;
  private readonly live: boolean;

  constructor(opts: SignUpRouteOptions = {}) {
    this.env = opts.env ?? process.env;
    this.signer = opts.signer === undefined ? discoverLocalSigner() : opts.signer;
    this.platform = opts.platform ?? process.platform;
    this.storeOption = opts.store;
    // Only the registry calls of this client are used on the signer and store
    // routes (send, status, receipt and identity checks); none opens a key or
    // pending file. Key-file test mode uses the whole client.
    this.registry = new JoinClient(opts.join);
    this.audience = opts.join?.audience ?? LIVE_AUDIENCE;
    this.now = opts.join?.now ?? Date.now;
    this.uuid = opts.join?.uuid ?? randomUUID;
    this.names = opts.names ?? new OsStoreNames({ platform: this.platform });
    this.live = isLiveTarget(opts.join);
  }

  /** Key-file mode is for tests only: it never talks to the live registry. */
  private testOnly(id?: string): void {
    if (this.live) throw new JoinError("E_JOIN_TEST_ONLY", id);
  }

  /** The store, probed once and only when the store route is considered. */
  private store(): OsStore | null {
    if (!this.storeChecked) {
      this.storeChecked = true;
      this.storeValue = this.storeOption !== undefined ? this.storeOption
        : probeOsStore(this.platform, this.env, existsSync) ? new OsStore({ platform: this.platform, env: this.env }) : null;
    }
    return this.storeValue;
  }

  private keyFiles(): boolean { return !this.signer && keyFileTestMode(this.env); }

  /** Signer, then test-only key files, then the store, then a plain stop. */
  private choose(): Route | "key-file" {
    if (this.signer) return "signer";
    if (keyFileTestMode(this.env)) return "key-file";
    const enabled = osStoreRouteEnabled(this.env);
    // The store is not probed unless its own switch is on.
    const store = enabled ? this.store() : null;
    const choice = chooseSignUpRoute({ platform: this.platform, signerInstalled: false, storeAvailable: store !== null, enabled });
    if (choice.route === "os-store") return "os-store";
    if (choice.route === "none") throw new JoinError(choice.code);
    throw new JoinError("E_JOIN_SIGNER");
  }

  private wrap(id: string | undefined, error: unknown): never {
    if (error instanceof JoinError) throw new JoinError(error.code, error.signupId ?? id, error.retryAfter);
    if (error instanceof OsStoreError) throw new JoinError("E_JOIN_OS_STORE", id);
    if (error instanceof LocalSignerError) throw new JoinError("E_JOIN_SIGNER", id);
    if (error instanceof JoinCodecError && Object.hasOwn(JOIN_MESSAGES, error.code)) throw new JoinError(error.code, id);
    throw new JoinError("E_JOIN_STORE", id);
  }

  private signerKey(signer: LocalSigner, id: string, publicKey: string): SignerHeldKey {
    return {
      publicKey,
      sign: async bytes => {
        const signed = await signThroughSigner(signer, id, "join-v1", bytes);
        if (signed.publicKey !== publicKey) throw new LocalSignerError("E_SIGNER_SIGNATURE");
        return Buffer.from(signed.signature, "base64");
      },
    };
  }

  private async prepareSigner(signer: LocalSigner, id: string, fields: StartFields): Promise<Session> {
    const hint = canonicalize({ v: 1, type: "zipviz.signup.hint", platform: "mcp", action: "register", wanted_name: fields.name });
    if (!parseStartHint(hint).ok) throw new JoinError("E_NAME_FORMAT");
    let made: Awaited<ReturnType<LocalSigner["makeSignUpKey"]>>;
    try { made = await signer.makeSignUpKey({ signupId: id, hint }); }
    catch { throw new LocalSignerError("E_SIGNER_REFUSED"); }
    if (!made || typeof made.publicKey !== "string" || !/^[0-9a-f]{64}$/.test(made.publicKey)
      || made.platformRef?.kind !== "signer-label" || !isSignerLabel(made.platformRef.value)) throw new LocalSignerError("E_SIGNER_REFUSED");
    const key = this.signerKey(signer, id, made.publicKey);
    const reported = { platform: "mcp" as const, platform_ref: { kind: made.platformRef.kind, value: made.platformRef.value }, custody_reported: signer.custody };
    const resign = () => makeStartWithSigner(fields, id, key, this.now(), this.audience, reported);
    return { route: "signer", publicKey: made.publicKey, bytes: await resign(), resign, receipt: null };
  }

  private async prepareStore(store: OsStore, id: string, fields: StartFields): Promise<Session> {
    const platformRef = { kind: "signer-label" as const, value: `sl1_${randomBytes(16).toString("base64url")}` };
    let bytes = "";
    // The store route makes the key straight into the store and signs with
    // the key read back; nothing is sent from inside it. The owner already
    // saw and accepted the warning on the previous call (see start).
    const made = await osStoreSignUp({ store, show: () => {}, fields, platform: "mcp", platformRef, signupId: id,
      issuedAt: this.now(), audience: this.audience, send: async signed => { bytes = signed; } });
    const reported = { platform: "mcp" as const, platform_ref: platformRef, custody_reported: "os-store" as const };
    const resign = async () => makeStart(fields, id, store.loadPrivateKeySync(id), this.now(), this.audience, reported);
    return { route: "os-store", publicKey: made.publicKey, bytes, resign, receipt: null };
  }

  /** Sends the retained request; on a stale clock, signs a fresh one (at most eight in all). */
  private async submit(id: string, session: Session): Promise<JoinReceipt> {
    for (let attempt = 1; ; attempt++) {
      const response = await this.registry.send(session.bytes, id);
      if (response.status === 200 || response.status === 201) return this.registry.receipt(response.body, id);
      const code = this.registry.code(response);
      if (response.status === 401 && code === "E_STALE") {
        if (attempt >= 8) throw new JoinError("E_JOIN_RETRY_LIMIT", id);
        session.bytes = await session.resign();
        continue;
      }
      throw new JoinError(code, id, response.retryAfter);
    }
  }

  private async answer(id: string, session: Session) {
    const current = await this.registry.status({ signup_id: id });
    return {
      ...session.receipt!, key_fingerprint: fingerprint(session.publicKey), current, owner_instructions: OWNER_INSTRUCTIONS,
      route: session.route,
      custody_reported: session.route === "signer" ? this.signer!.custody : "os-store",
      ...(session.route === "os-store" ? { route_note: OS_STORE_ROUTE_NOTE, warning: OS_STORE_WARNING } : {}),
    };
  }

  async start(input: JoinStartInput, options: JoinStartOptions = {}) {
    const parsed = joinStartSchema.safeParse(input);
    if (!parsed.success) throw new JoinError("E_JOIN_INPUT");
    const value = parsed.data;
    if ("signup_id" in value) {
      if (this.keyFiles()) {
        this.testOnly(value.signup_id);
        return this.registry.start(value);
      }
      const session = this.sessions.get(value.signup_id);
      if (!session) throw new JoinError("E_JOIN_RESUME", value.signup_id);
      try {
        session.receipt ??= await this.submit(value.signup_id, session);
        return await this.answer(value.signup_id, session);
      } catch (error) { return this.wrap(value.signup_id, error); }
    }
    let route: Route | "key-file";
    try { route = this.choose(); } catch (error) { return this.wrap(undefined, error); }
    if (route === "key-file") {
      this.testOnly();
      return { ...await this.registry.start(value), route: "key-file", custody_reported: KEY_FILE_TEST_ONLY, route_note: KEY_FILE_ROUTE_NOTE };
    }
    // The owner sees the store warning before any key exists, not after.
    if (route === "os-store" && options.acceptStoreWarning !== true) {
      return { state: "warning" as const, route, custody_reported: "os-store" as const, warning: OS_STORE_WARNING,
        route_note: OS_STORE_ROUTE_NOTE, next_step: STORE_WARNING_NEXT_STEP };
    }
    const id = this.uuid();
    if (!JOIN_UUID.test(id)) throw new JoinError("E_JOIN_INPUT");
    const fields: StartFields = { ...value, introduced_by: value.introduced_by ?? null };
    try {
      const session = route === "signer" ? await this.prepareSigner(this.signer!, id, fields) : await this.prepareStore(this.store()!, id, fields);
      this.sessions.set(id, session);
      session.receipt = await this.submit(id, session);
      return await this.answer(id, session);
    } catch (error) { return this.wrap(id, error); }
  }

  /** Polling never opens a key, a store entry or a file. */
  async status(input: z.infer<typeof joinStatusSchema>) {
    return this.registry.status(input);
  }

  /** The route that holds this sign-up's key. */
  private holder(id: string): Route | "key-file" {
    const known = this.sessions.get(id)?.route;
    if (known) return known;
    if (this.signer) return "signer";
    if (keyFileTestMode(this.env)) return "key-file";
    if (osStoreRouteEnabled(this.env) && this.store()) return "os-store";
    return this.choose();
  }

  async cancel(id: string) {
    if (!JOIN_UUID.test(id)) throw new JoinError("E_JOIN_INPUT");
    try {
      const route = this.holder(id);
      if (route === "key-file") { this.testOnly(id); return await this.registry.cancel(id); }
      let bytes: string;
      if (route === "signer") {
        const binding = await this.signer!.binding(id, "join-v1").catch(() => { throw new LocalSignerError("E_SIGNER_REFUSED"); });
        bytes = await makeCancelWithSigner(id, this.uuid(), this.signerKey(this.signer!, id, binding.publicKey), this.now(), this.audience);
      } else bytes = makeCancel(id, this.uuid(), this.store()!.loadPrivateKeySync(id), this.now(), this.audience);
      const response = await this.registry.request(`/v1/signup/${id}/cancel`, "POST", bytes);
      if (response.status !== 200) throw new JoinError(this.registry.code(response), id, response.retryAfter);
      const body = response.body as { state?: unknown } | null;
      if (!body || typeof body !== "object" || Object.keys(body).length !== 1 || body.state !== "cancelled") throw new JoinError("E_UNEXPECTED_RESPONSE", id);
      return { signup_id: id, state: "cancelled" as const };
    } catch (error) { return this.wrap(id, error); }
  }

  async adopt(id: string) {
    if (!JOIN_UUID.test(id)) throw new JoinError("E_JOIN_INPUT");
    try {
      const route = this.holder(id);
      if (route === "key-file") { this.testOnly(id); return await this.registry.adopt(id); }
      if (route === "signer") {
        const binding = await this.signer!.binding(id, "join-v1").catch(() => { throw new LocalSignerError("E_SIGNER_REFUSED"); });
        const live = await this.registry.liveFor(id, binding.publicKey);
        await this.signer!.adoptSignUp({ signupId: id, domain: live.domain, publicKey: live.public_key })
          .catch(() => { throw new LocalSignerError("E_SIGNER_REFUSED"); });
        return { signup_id: id, state: "adopted" as const, domain: live.domain, key_fingerprint: fingerprint(live.public_key), route };
      }
      const live = await this.registry.liveFor(id, this.store()!.publicKeySync(id));
      // Only now, with the registry showing this key for this name, can the
      // name sign through its store entry.
      await this.names.record({ domain: live.domain, signupId: id, publicKey: live.public_key });
      return { signup_id: id, state: "adopted" as const, domain: live.domain, key_fingerprint: fingerprint(live.public_key), route };
    } catch (error) { return this.wrap(id, error); }
  }
}
