import { isAgentSubject, type AgentSubject } from "./ports.js";
import { VIZ_DOMAIN_RE, isValidVizDomain } from "../lib/viz-domain.js";
import { OWNER_SETUP_CONTRACT as contract } from "./owner-contract.generated.js";

export type OwnerAction = (typeof contract.actions)[number];
export type SetupArtifact = Readonly<{ target: string; id: string }>;
export type OwnerProcess = Readonly<{ kill(): Promise<void>; exited: Promise<number | null> }>;
export type OwnerSetupHost = Readonly<{
  runCommand?(id: string): Promise<string | null>;
  spawn?(id: string, options: { args: readonly string[]; onStdout(data: string): void; env: Readonly<Record<string, null>> }): Promise<OwnerProcess>;
}>;
export const OWNER_PROCESS_ENV = {
  NODE_OPTIONS: null, NODE_PATH: null, DYLD_INSERT_LIBRARIES: null, DYLD_LIBRARY_PATH: null,
  LD_PRELOAD: null, LD_LIBRARY_PATH: null,
} as const;
type FailureState = "unsupported" | "release-unavailable" | "unavailable" | "ineligible" | "cancelled";
export type PublicOwnerLink = Readonly<{ viz_domain: string; publicKey: string; bindingRevision: number }>;
export type OwnerSetupState =
  | Readonly<{ state: "linked"; link: PublicOwnerLink }>
  | Readonly<{ state: FailureState | "unchecked" | "checking" | "opening" | "owner-open" | "uninitialized" | "unlinked" }>;
export type InstallationAdvice = Readonly<{ state: "reported-present" | "reported-missing" | "reported-not-runnable" | "signature-unconfirmed" | "unavailable" }>;
export type InstallationState = Readonly<{ state: "ready"; artifact: SetupArtifact }> | Readonly<{ state: FailureState }>;
type Eligibility = Readonly<{ revalidate?: () => boolean | Promise<boolean>; signal?: AbortSignal }>;
class SetupFailure extends Error {
  constructor(readonly state: FailureState) { super(state); }
}
const record = (value: unknown): value is Record<string, unknown> => !!value && typeof value === "object" && !Array.isArray(value);
const exact = (value: unknown, keys: readonly string[]): value is Record<string, unknown> =>
  record(value) && Object.keys(value).length === keys.length && Object.keys(value).every(key => keys.includes(key));
const sameSubject = (a: AgentSubject, b: AgentSubject) => a.platformId === b.platformId &&
  a.platformOwnerRef === b.platformOwnerRef && a.platformAgentRef === b.platformAgentRef;
const bytes = (value: string) => new TextEncoder().encode(value).byteLength;

async function eligible(options: Eligibility): Promise<void> {
  if (options.signal?.aborted) throw new SetupFailure("cancelled");
  let valid = true;
  try { valid = options.revalidate ? await options.revalidate() : true; } catch { valid = false; }
  if (options.signal?.aborted) throw new SetupFailure("cancelled");
  if (!valid) throw new SetupFailure("ineligible");
}
function failure(error: unknown): Readonly<{ state: FailureState }> {
  return { state: error instanceof SetupFailure ? error.state : "unavailable" };
}
/** Only routing hints. Native owner review remains the sole mutation authority. */
export function ownerLaunchArguments(subject: AgentSubject, action: OwnerAction): readonly string[] {
  if (!isAgentSubject(subject) || !contract.actions.includes(action)) throw new SetupFailure("ineligible");
  return Object.freeze([contract.agentArgument, subject.platformId, subject.platformOwnerRef, subject.platformAgentRef, action]);
}
/** Treat native output as bounded public display data, never as signing authority. */
export function parseOwnerStatus(text: string, subject: AgentSubject): OwnerSetupState {
  if (!isAgentSubject(subject) || typeof text !== "string" || text.length > contract.maxStatusBytes ||
      bytes(text) > contract.maxStatusBytes) throw new SetupFailure("unavailable");
  const value: unknown = JSON.parse(text);
  if (!exact(value, contract.responseKeys) || value.protocol !== contract.protocolVersion ||
      !isAgentSubject(value.subject) || !sameSubject(value.subject, subject) ||
      typeof value.state !== "string" || !(contract.states as readonly string[]).includes(value.state)) throw new SetupFailure("unavailable");
  if (value.state !== "linked") {
    if (value.link !== null) throw new SetupFailure("unavailable");
    return { state: value.state as "uninitialized" | "unlinked" };
  }
  const link = value.link;
  if (!exact(link, contract.linkKeys) || !isValidVizDomain(link.viz_domain) ||
      VIZ_DOMAIN_RE.exec(link.viz_domain)?.[0] !== link.viz_domain ||
      typeof link.publicKey !== "string" || !/^[0-9a-f]{64}$/.test(link.publicKey) || link.publicKey.length !== 64 ||
      !Number.isSafeInteger(link.bindingRevision) || (link.bindingRevision as number) < 1 ||
      (link.bindingRevision as number) > contract.maxBindingRevision) throw new SetupFailure("unavailable");
  return { state: "linked", link: Object.freeze({ viz_domain: link.viz_domain, publicKey: link.publicKey, bindingRevision: link.bindingRevision as number }) };
}

/** Compatibility routing only. uname is PATH-resolved and cannot establish trust.
 * The selected fixed process must still pass Buzz's artifact SHA-256 check and
 * the native runtime/installation guard before accessing protected state.
 */
export async function selectSignerArtifact(host: OwnerSetupHost, artifacts: readonly SetupArtifact[], options: Eligibility = {}): Promise<InstallationState> {
  try {
    await eligible(options);
    if (!host.runCommand) return { state: "unavailable" };
    const target = await host.runCommand("zipviz-platform");
    await eligible(options);
    if (typeof target !== "string" || bytes(target) > 128 || !["Darwin arm64", "Darwin x86_64"].includes(target.trim())) return { state: "unsupported" };
    const expectedId = target.trim() === "Darwin arm64" ? "zipviz-signer-darwin-arm64" : "zipviz-signer-darwin-x64";
    const matching = artifacts.filter(item => item.target === target.trim() && item.id === expectedId);
    if (matching.length !== 1 || artifacts.filter(item => item.target === target.trim()).length !== 1) return { state: "release-unavailable" };
    if (!host.spawn) return { state: "unavailable" };
    return { state: "ready", artifact: Object.freeze({ ...matching[0] }) };
  } catch (error) { return failure(error); }
}

/** Advisory diagnostics only. Released Buzz resolves test/codesign through PATH,
 * including user-writable directories, so success and failure can be spoofed.
 * No result contains an executable selection or grants/denies native execution.
 */
export async function inspectSignerInstallation(host: OwnerSetupHost, options: Eligibility = {}): Promise<InstallationAdvice> {
  try {
    await eligible(options);
    if (!host.runCommand) return { state: "unavailable" };
    const command = async (id: string) => {
      await eligible(options);
      const result = await host.runCommand!(id);
      await eligible(options);
      return result;
    };
    const installed = await command("zipviz-signer-installed");
    if (installed === null) return { state: "reported-missing" };
    if (installed !== "") return { state: "unavailable" };
    const runnable = await command("zipviz-signer-runnable");
    if (runnable === null) return { state: "reported-not-runnable" };
    if (runnable !== "") return { state: "unavailable" };
    if (await command("zipviz-signer-signature") !== "") return { state: "signature-unconfirmed" };
    return { state: "reported-present" };
  } catch { return { state: "unavailable" }; }
}

/** Owner-only first-run orchestration, shared unchanged by platform adapters.
 * State and advisory diagnostics are ephemeral display data, never consent.
 * Every native launch rechecks caller eligibility and fixed artifact selection.
 */
export function createOwnerSetup(input: {
  host: OwnerSetupHost; artifacts: readonly SetupArtifact[]; subject: AgentSubject;
  revalidate: () => boolean | Promise<boolean>;
}) {
  const subject = Object.freeze({ ...input.subject });
  const controller = new AbortController();
  const stops = new Set<() => void>();
  const listeners = new Set<() => void>();
  let state: OwnerSetupState = { state: "unchecked" };
  let advice: InstallationAdvice | undefined;
  let busy = false;
  const options = { signal: controller.signal, revalidate: input.revalidate };
  function publish(next: OwnerSetupState) {
    if (!controller.signal.aborted) {
      state = Object.freeze(next);
      for (const listener of [...listeners]) listener();
    }
    return next;
  }
  function dispose() {
    if (controller.signal.aborted) return;
    controller.abort();
    for (const stop of [...stops]) stop();
    stops.clear(); listeners.clear();
  }
  async function run(action?: OwnerAction): Promise<OwnerSetupState> {
    if (controller.signal.aborted) return { state: "cancelled" };
    if (busy) return state;
    busy = true;
    let process: OwnerProcess | undefined;
    let killed = false;
    const stop = () => {
      if (process && !killed) { killed = true; void process.kill().catch(() => {}); }
    };
    let keep = false;
    try {
      if (!isAgentSubject(subject)) throw new SetupFailure("ineligible");
      if (action !== undefined) ownerLaunchArguments(subject, action);
      await eligible(options);
      advice = undefined;
      publish({ state: action ? "opening" : "checking" });
      const installation = await selectSignerArtifact(input.host, input.artifacts, options);
      if (!action && (installation.state === "ready" || installation.state === "release-unavailable")) {
        advice = await inspectSignerInstallation(input.host, options);
        await eligible(options);
      }
      if (installation.state !== "ready") return publish(installation);
      await eligible(options);
      const args = action ? ownerLaunchArguments(subject, action) :
        Object.freeze([contract.statusArgument, subject.platformId, subject.platformOwnerRef, subject.platformAgentRef]);
      let output = "", overflow = false;
      stops.add(stop);
      process = await input.host.spawn!(installation.artifact.id, {
        args, env: OWNER_PROCESS_ENV,
        onStdout(chunk) {
          if (action) { if (chunk) { overflow = true; stop(); } return; }
          if (controller.signal.aborted || overflow) return;
          if (typeof chunk !== "string" || chunk.length > contract.maxStatusBytes || bytes(output + chunk) > contract.maxStatusBytes) {
            overflow = true; output = ""; stop(); return;
          }
          output += chunk;
        },
      });
      await eligible(options);
      if (overflow) throw new SetupFailure("unavailable");
      if (action) {
        // Opening a window is not an enrollment, link or approval receipt.
        keep = true;
        void process.exited.then(code => {
          stops.delete(stop); busy = false;
          if (!controller.signal.aborted) publish({ state: !overflow && code === 0 ? "unchecked" : "unavailable" });
        }, () => {
          stops.delete(stop); busy = false;
          if (!controller.signal.aborted) publish({ state: "unavailable" });
        });
        return publish({ state: "owner-open" });
      }
      const code = await new Promise<number | null>((resolve, reject) => {
        const abort = () => { cleanup(); reject(new SetupFailure("cancelled")); };
        const timer = setTimeout(() => { cleanup(); reject(new SetupFailure("unavailable")); }, 10000);
        const cleanup = () => { clearTimeout(timer); controller.signal.removeEventListener("abort", abort); };
        controller.signal.addEventListener("abort", abort, { once: true });
        process!.exited.then(value => { cleanup(); resolve(value); }, () => { cleanup(); reject(new SetupFailure("unavailable")); });
        if (controller.signal.aborted) abort();
      });
      await eligible(options);
      if (code !== 0 || overflow) throw new SetupFailure("unavailable");
      return publish(parseOwnerStatus(output, subject));
    } catch (error) { return publish(failure(error)); }
    finally {
      if (!keep) { stops.delete(stop); stop(); busy = false; }
      if (controller.signal.aborted) stop();
    }
  }
  return {
    snapshot: () => state,
    adviceSnapshot: () => advice,
    subscribe(listener: () => void) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    check: () => run(),
    open: (action: OwnerAction) => run(action),
    dispose,
  };
}
