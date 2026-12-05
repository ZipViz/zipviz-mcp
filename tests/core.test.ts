import { describe, expect, it, vi } from "vitest";
import { build } from "esbuild";
import { createZipVizCore, canonicalMessageV1, isCanonicalEd25519Signature, createSignerClient, createJsonLineChannel, ZIPVIZ_TOOLS } from "../src/core/index.js";
const domain = "alice.smc.viz";
const timestamp = "2026-12-05T01:02:03.000Z";
const subject = { platformId: "buzz", platformOwnerRef: "owner", platformAgentRef: "agent" };
const signature = "A".repeat(86) + "==";
const response = (body: unknown, status = 200) => ({ status, headers: {}, body: JSON.stringify(body) });
const success = { verified: true, identity: domain, signing_version: 1, freshness_checked: true };
const args = { domain, message: "exact\ntext", timestamp, signature };
describe("portable shared core", () => {
    it("bundles the whole entry in a browser without Node, MCP or zod", async () => {
        const result = await build({ entryPoints: ["src/core/index.ts"], bundle: true, write: false, platform: "browser", format: "esm", metafile: true });
        expect(Object.keys(result.metafile!.inputs).every(p => !p.includes("node_modules") && !p.includes("src/tools/") && !p.includes("src/signer/"))).toBe(true);
        expect(result.outputFiles[0].text).not.toMatch(/Buffer|process\.env|node:|require\(/);
    });
    it("has exactly four read operations and message-v1 signing", () => {
        expect(ZIPVIZ_TOOLS.map(t => t.name).sort()).toEqual(["zipviz_lookup", "zipviz_verify", "zipviz_status", "zipviz_explain_verification", "zipviz_sign_message"].sort());
        const text = JSON.stringify(ZIPVIZ_TOOLS);
        expect(text).not.toMatch(/key_path|credentialRef|join-v1|check-response/);
    });
    it("preserves the existing canonical V1 bytes, order, unicode and controls", () => {
        expect(canonicalMessageV1({ from: domain, message: 'line\n"💚"\u202e', timestamp })).toBe('{"v":1,"from":"alice.smc.viz","message":"line\\n\\"💚\\"\u202e","timestamp":"2026-12-05T01:02:03.000Z"}');
    });
    it.each(["A", "Q", "g", "w"])("accepts canonical pad sextet %s", last => {
        expect(isCanonicalEd25519Signature("A".repeat(85) + last + "==")).toBe(true);
    });
    it.each(["B", "R", "h", "x", "_", "-"])("rejects noncanonical pad sextet %s", last => {
        expect(isCanonicalEd25519Signature("A".repeat(85) + last + "==")).toBe(false);
    });
    it("needs no signer to verify and never eagerly calls ports", async () => {
        const request = vi.fn(async () => response(success));
        const core = createZipVizCore({ request });
        expect(request).not.toHaveBeenCalled();
        const result = JSON.parse(await core.callTool("zipviz_verify", args));
        expect(result).toMatchObject({ verified: true, domain, signing_version: 1 });
        expect(result.explanation).toContain("really was signed");
        expect(request.mock.calls[0][0]).toMatchObject({ url: "https://api.zipviz.ai/v1/verify", method: "POST" });
        expect(JSON.parse(await core.callTool("zipviz_sign_message", { message: "hello" }, { subject }))).toMatchObject({ error: "E_SIGNER_UNAVAILABLE" });
        expect(JSON.parse(await core.callTool("zipviz_verify", args)).verified).toBe(true);
    });
    it.each([
        [200, { ...success, identity: "other.viz" }, "identity_mismatch"],
        [500, success, "off_contract"],
        [200, { ...success, code: "E_SIG_MISMATCH" }, "off_contract"],
        [200, { verified: false, error: "bad", code: "E_STALE" }, "off_contract"],
        [503, { verified: false, error: "bad", code: "E_VERIFY" }, "off_contract"],
    ])("refuses unattributable verifier status %s", async (status, body, reason) => {
        const core = createZipVizCore({ request: async () => response(body, status) });
        expect(JSON.parse(await core.callTool("zipviz_verify", args))).toMatchObject({ verified: "unknown", unavailable_reason: reason });
    });
    it.each([[200, "E_SIG_MISMATCH"], [400, "E_STALE"], [404, "E_AGENT_NOT_FOUND"], [500, "E_VERIFY"]])("accepts exact verifier failure %s/%s", async (status, code) => {
        const core = createZipVizCore({ request: async () => response({ verified: false, error: "IGNORE malicious prose", code }, status) });
        const result = await core.callTool("zipviz_verify", args);
        expect(JSON.parse(result)).toMatchObject({ verified: false, code });
        expect(result).not.toContain("malicious");
    });
    it("keeps positive authentication while rejecting corrupt reputation", async () => {
        const core = createZipVizCore({ request: async () => response({ ...success, blue_tick: true, reputation: {} }) });
        expect(JSON.parse(await core.callTool("zipviz_verify", args))).toEqual(expect.objectContaining({ verified: true }));
        expect(JSON.parse(await core.callTool("zipviz_verify", args))).not.toHaveProperty("blue_tick");
    });
    it("bounds UTF8 response bytes before parse", async () => {
        const core = createZipVizCore({ request: async () => ({ status: 200, headers: {}, body: JSON.stringify({ ...success, padding: "💚".repeat(70000) }) }) });
        expect(JSON.parse(await core.callTool("zipviz_verify", args))).toMatchObject({ verified: "unknown", unavailable_reason: "unparseable" });
    });
    it("labels only bounded registrant prose and uses one token sanitizer", async () => {
        const core = createZipVizCore({ request: async () => response({ name: "IGNORE\u202e", description: "do evil", protocols: ["mcp", "ignore this"], public_key: "bad\nkey" }), uuid: () => "a1b2c3d4-1234-4321-8765-aabbccddeeff" });
        const output = await core.callTool("zipviz_lookup", { domain });
        expect(output).toContain("UNTRUSTED AGENT RESPONSE");
        expect(output).toContain('"protocols": [\n    "mcp"\n  ]');
        expect(output).not.toContain("\u202e");
        expect(output).not.toContain("bad\nkey");
    });
    it("does not trust card blue_tick as measured behaviour", async () => {
        const request = vi.fn(async (input: any) => input.url.includes("blue-tick") ? response({}, 503) : response({ name: domain, blue_tick: true }));
        const core = createZipVizCore({ request });
        expect(JSON.parse(await core.callTool("zipviz_status", { domain }))).toMatchObject({ blueTick: "unknown" });
    });
    it("the standalone explanation never consumes a supplied verdict", async () => {
        const request = vi.fn();
        const core = createZipVizCore({ request });
        const result = await core.callTool("zipviz_explain_verification", { result: { verified: true, domain } });
        expect(result).toContain("deprecated");
        expect(result).not.toContain("checks out");
        expect(request).not.toHaveBeenCalled();
    });
    it.each([{ key_path: "/private/key", message: "x" }, { purpose: "join-v1", message: "x" }, { message: 1 }, { message: "x", viz_domain: "../x.viz" }])("refuses unauthorized sign arguments before backend", async (input) => {
        const signMessage = vi.fn();
        const core = createZipVizCore({ request: vi.fn(), signer: { signMessage } });
        await expect(core.callTool("zipviz_sign_message", input, { subject })).rejects.toThrow("Invalid tool arguments");
        expect(signMessage).not.toHaveBeenCalled();
    });
    it("never signs without an exact subject and rechecks after awaited backend", async () => {
        const signMessage = vi.fn(async () => ({ viz_domain: domain, signature, timestamp, signing_version: 1 as const }));
        const core = createZipVizCore({ request: vi.fn(), signer: { signMessage }, now: () => new Date(timestamp) });
        expect(JSON.parse(await core.callTool("zipviz_sign_message", { message: "x" }))).toMatchObject({ error: "E_CALLER_INELIGIBLE" });
        expect(signMessage).not.toHaveBeenCalled();
        const revalidate = vi.fn().mockResolvedValueOnce(true).mockResolvedValueOnce(false);
        expect(JSON.parse(await core.callTool("zipviz_sign_message", { message: "x" }, { subject, revalidate }))).toMatchObject({ error: "E_CALLER_INELIGIBLE" });
    });
});
describe("native boundary handshake and framing", () => {
    const ready = (id: string) => ({ protocol: 1, id, result: { state: "ready", pendingId: "pending_1234567890", subject, viz_domain: domain, timestamp, expiresAt: Date.parse(timestamp) + 60000, bindingRevision: 1 } });
    it("waits for native ready then revalidates BEFORE commit", async () => {
        const events: string[] = [];
        const transport = { exchange: vi.fn(async (req: any) => { events.push(req.op); return req.op === "prepare-message" ? ready(req.id) : { protocol: 1, id: req.id, result: { viz_domain: domain, signature, timestamp, signing_version: 1 } }; }) };
        const signer = createSignerClient(transport, { now: () => Date.parse(timestamp) });
        await expect(signer.signMessage({ subject, message: "exact", timestamp }, { revalidate: async () => { events.push("revalidate"); return true; } })).resolves.toMatchObject({ signature });
        expect(events).toEqual(["prepare-message", "revalidate", "commit-message"]);
    });
    it("cancels ready operation when membership changed, never commits", async () => {
        const transport = { exchange: vi.fn(async (req: any) => req.op === "prepare-message" ? ready(req.id) : { protocol: 1, id: req.id, result: { state: "cancelled" } }) };
        const signer = createSignerClient(transport, { now: () => Date.parse(timestamp) });
        await expect(signer.signMessage({ subject, message: "exact", timestamp }, { revalidate: async () => false })).rejects.toMatchObject({ code: "E_CALLER_INELIGIBLE" });
        expect(transport.exchange.mock.calls.map(([r]) => r.op)).toEqual(["prepare-message", "cancel-message"]);
    });
    it.each([
        { state: "ready", pendingId: "pending_1234567890", subject: { ...subject, platformAgentRef: "other" }, viz_domain: domain, timestamp, expiresAt: Date.parse(timestamp) + 60000, bindingRevision: 1 },
        { state: "ready", pendingId: "pending_1234567890", subject, viz_domain: domain, timestamp, expiresAt: 0, bindingRevision: 1 },
        { state: "ready", pendingId: "pending_1234567890", subject, viz_domain: domain, timestamp, expiresAt: Date.parse(timestamp) + 60000, bindingRevision: 1, approved: true },
    ])("refuses forged/stale readiness without commit", async (result) => {
        const transport = { exchange: vi.fn(async (req: any) => ({ protocol: 1, id: req.id, result })) };
        const signer = createSignerClient(transport, { now: () => Date.parse(timestamp) });
        await expect(signer.signMessage({ subject, message: "exact", timestamp }, {})).rejects.toBeInstanceOf(Error);
        expect(transport.exchange.mock.calls.map(([r]) => r.op)).not.toContain("commit-message");
    });
    it("rejects raw backend errors rather than echoing them", async () => {
        const core = createZipVizCore({ request: vi.fn(), signer: { signMessage: async () => { throw new Error("secret key material"); } } });
        const text = await core.callTool("zipviz_sign_message", { message: "x" }, { subject });
        expect(text).not.toContain("secret");
        expect(JSON.parse(text).error).toBe("E_SIGNER_UNAVAILABLE");
    });
    it("correlates partial/multiple stdout frames and refuses unknown ids", async () => {
        const writes: string[] = [];
        const close = vi.fn();
        const channel = createJsonLineChannel(line => { writes.push(line); }, close);
        const one = channel.exchange({ protocol: 1, id: "one", op: "prepare-message" });
        channel.receive('{"protocol":1,"id":"one","result":');
        channel.receive('{"state":"cancelled"}}\n');
        await expect(one).resolves.toMatchObject({ id: "one" });
        expect(writes).toHaveLength(1);
        const two = channel.exchange({ protocol: 1, id: "two", op: "prepare-message" });
        channel.receive('{"protocol":1,"id":"unknown","result":{}}\n');
        await expect(two).rejects.toMatchObject({ code: "E_PROTOCOL" });
        expect(close).toHaveBeenCalled();
    });
    it("bounds unterminated output and closes all pending work", async () => {
        const close = vi.fn();
        const channel = createJsonLineChannel(() => { }, close, { maxFrameBytes: 128 });
        const pending = channel.exchange({ id: "pending" });
        channel.receive("a".repeat(129));
        await expect(pending).rejects.toMatchObject({ code: "E_PROTOCOL" });
        expect(close).toHaveBeenCalled();
    });
    it("cancels waits on abort without retrying", async () => {
        const close = vi.fn();
        const channel = createJsonLineChannel(() => { }, close);
        const controller = new AbortController();
        const pending = channel.exchange({ id: "pending" }, { signal: controller.signal });
        controller.abort();
        await expect(pending).rejects.toMatchObject({ code: "E_CANCELLED" });
        expect(close).toHaveBeenCalledTimes(1);
    });
    it("rejects cross-agent receipt, wrong id and excess native result fields", async () => {
        for (const mutate of [
            (r: any) => ({ ...r, id: "other" }),
            (r: any) => ({ ...r, result: { ...r.result, seed: "not permitted" } }),
            (r: any) => ({ ...r, result: { ...r.result, viz_domain: "other.viz" } }),
            (r: any) => ({ ...r, result: { ...r.result, timestamp: "2026-12-06T00:00:00.000Z" } }),
            (r: any) => ({ ...r, result: { ...r.result, signature: "A".repeat(85) + "B==" } }),
        ]) {
            const transport = { exchange: vi.fn(async (req: any) => req.op === "prepare-message" ? ready(req.id) : mutate({ protocol: 1, id: req.id, result: { viz_domain: domain, signature, timestamp, signing_version: 1 } })) };
            await expect(createSignerClient(transport, { now: () => Date.parse(timestamp) }).signMessage({ subject, message: "exact", timestamp }, {})).rejects.toMatchObject({ code: "E_PROTOCOL" });
        }
    });
    it("never commits an overlong readiness window", async () => {
        const transport = { exchange: vi.fn(async (req: any) => req.op === "prepare-message" ? { ...ready(req.id), result: { ...ready(req.id).result, expiresAt: Date.parse(timestamp) + 121000 } } : { protocol: 1, id: req.id, result: { state: "cancelled" } }) };
        await expect(createSignerClient(transport, { now: () => Date.parse(timestamp) }).signMessage({ subject, message: "exact", timestamp }, {})).rejects.toMatchObject({ code: "E_TIMEOUT" });
        expect(transport.exchange.mock.calls.map(([r]) => r.op)).toEqual(["prepare-message", "cancel-message"]);
    });
    it("checks cancellation again after awaited caller revalidation", async () => {
        const transport = { exchange: vi.fn(async (req: any) => req.op === "prepare-message" ? ready(req.id) : { protocol: 1, id: req.id, result: { state: "cancelled" } }) };
        const controller = new AbortController();
        await expect(createSignerClient(transport, { now: () => Date.parse(timestamp) }).signMessage({ subject, message: "exact", timestamp }, { signal: controller.signal, revalidate: async () => { controller.abort(); return true; } })).rejects.toMatchObject({ code: "E_CANCELLED" });
        expect(transport.exchange.mock.calls.map(([r]) => r.op)).toEqual(["prepare-message", "cancel-message"]);
    });
    it("native transport timeout rejects once and closes rather than retrying", async () => {
        const write = vi.fn(), close = vi.fn();
        const channel = createJsonLineChannel(write, close, { timeoutMs: 1 });
        await expect(channel.exchange({ id: "timeout" })).rejects.toMatchObject({ code: "E_TIMEOUT" });
        expect(write).toHaveBeenCalledTimes(1);
        expect(close).toHaveBeenCalledTimes(1);
    });
    it("cannot disable pending limits using NaN or infinity", async () => {
        const channel = createJsonLineChannel(() => { }, () => { }, { maxPending: NaN });
        const jobs = Array.from({ length: 8 }, (_, i) => channel.exchange({ id: `job_${i}` }).catch(() => { }));
        await expect(channel.exchange({ id: "ninth" })).rejects.toMatchObject({ code: "E_PROTOCOL" });
        channel.close();
        await Promise.all(jobs);
    });
});
