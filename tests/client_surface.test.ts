import { describe, expect, it } from "vitest";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createClientServer } from "../src/server-core.js";

const CLIENT_TOOLS = [
  "zipviz_lookup",
  "zipviz_status",
  "zipviz_send",
  "zipviz_verify",
  "zipviz_explain_verification",
  "zipviz_sign_message",
  "zipviz_join_start",
  "zipviz_join_status",
  "zipviz_join_cancel",
  "zipviz_join_adopt",
];

// The one file the stdio entry reaches that may write to disk: the join tools'
// key store, which keeps an agent's pending key between sign-up steps. It writes
// only under ~/.zipviz/keys/ (its default root). Every other reachable file keeps
// the ban on persistence and file writes.
const WRITE_ALLOWED = new Set(["src/lib/join-store.ts"]);
const WRITES = /node:sqlite|appendFile|writeFile|createWriteStream|mkdir/;

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SRC = join(ROOT, "src");

/** Every relative import (value, type-only and dynamic) reachable from `entry`. */
export function importClosure(entry: string): Set<string> {
  const pattern =
    /(?:import|export)\s[^'"]*?from\s*['"]([^'"]+)['"]|import\s*\(\s*['"]([^'"]+)['"]\s*\)|import\s+['"]([^'"]+)['"]/g;
  const seen = new Set<string>();
  const todo = [resolve(entry)];
  while (todo.length > 0) {
    const file = todo.pop()!;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const match of readFileSync(file, "utf8").matchAll(pattern)) {
      const spec = match[1] ?? match[2] ?? match[3];
      if (!spec.startsWith(".")) continue;
      todo.push(resolve(dirname(file), spec.replace(/\.js$/, ".ts")));
    }
  }
  return seen;
}

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? sourceFiles(path) : path.endsWith(".ts") ? [path] : [];
  });
}

async function listToolNames(server: McpServer): Promise<string[]> {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "surface-test", version: "0.0.0" });
  await Promise.all([server.connect(serverSide), client.connect(clientSide)]);
  const { tools } = await client.listTools();
  await client.close();
  return tools.map((tool) => tool.name);
}

describe("client tool surface", () => {
  it("is exactly the ten client tools", async () => {
    expect((await listToolNames(createClientServer())).sort()).toEqual([...CLIENT_TOOLS].sort());
  });

  it("runs the instrument hook before any tool is registered", async () => {
    let registeredAtHook = -1;
    const server = createClientServer({
      instrument: (s) => {
        registeredAtHook = Object.keys(
          (s as unknown as { _registeredTools: Record<string, unknown> })._registeredTools,
        ).length;
      },
    });
    expect(registeredAtHook).toBe(0);
    expect(await listToolNames(server)).toHaveLength(CLIENT_TOOLS.length);
  });

  it("publishes the key custody entry and keeps it out of the portable core", () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
    expect(pkg.exports["./key-custody"]).toEqual({ types: "./dist/key-custody.d.ts", import: "./dist/key-custody.js" });
    const core = importClosure(join(SRC, "core/index.ts"));
    expect([...core].some((file) => /key-custody/.test(file))).toBe(false);
  });

  it("publishes the one sign-up entry and keeps it out of the portable core and the Buzz bundle", () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
    expect(pkg.exports["./one-sign-up"]).toEqual({ types: "./dist/core/one-sign-up.d.ts", import: "./dist/core/one-sign-up.js" });
    const core = importClosure(join(SRC, "core/index.ts"));
    expect([...core].some((file) => /one-sign-up/.test(file))).toBe(false);
  });

  it("publishes the OS password store entry and keeps it out of the portable core", () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
    expect(pkg.exports["./os-store"]).toEqual({ types: "./dist/os-store.d.ts", import: "./dist/os-store.js" });
    const core = importClosure(join(SRC, "core/index.ts"));
    expect([...core].some((file) => /os-store/.test(file))).toBe(false);
    // The local signer route wires the store route into the join tools, behind
    // ZIPVIZ_LOCAL_SIGNER_ROUTE and the store's own switch. Only the routed
    // sign-up, the signing route (names adopted through the store) and the join
    // messages (the route's stop messages) may import it,
    // besides the entry's own import of its store driver.
    const stdio = importClosure(join(SRC, "stdio.ts"));
    const importers = [...stdio].filter((file) => /from\s*["'][^"']*\/os-store\.js["']/.test(readFileSync(file, "utf8")))
      .map((file) => relative(ROOT, file)).sort();
    expect(importers).toEqual(["src/lib/join-client.ts", "src/lib/signup-route.ts", "src/os-store.ts", "src/signer/local-signer.ts"]);
  });

  it("ships only code published entries reach, with no persistence or file writes outside the join key store", () => {
    const closure = new Set([...importClosure(join(SRC, "stdio.ts")), ...importClosure(join(SRC, "core/index.ts")),
      ...importClosure(join(SRC, "key-custody.ts")), ...importClosure(join(SRC, "core/one-sign-up.ts")),
      ...importClosure(join(SRC, "os-store.ts"))]);
    for (const file of closure) {
      expect(statSync(file).isFile(), relative(ROOT, file)).toBe(true);
      if (WRITE_ALLOWED.has(relative(ROOT, file))) continue;
      const text = readFileSync(file, "utf8");
      expect(text, relative(ROOT, file)).not.toMatch(WRITES);
    }
    // The allowlist is exact: every allowed file is reachable, and each one does write.
    for (const allowed of WRITE_ALLOWED) {
      expect(closure.has(join(ROOT, allowed)), allowed).toBe(true);
      expect(readFileSync(join(ROOT, allowed), "utf8"), allowed).toMatch(WRITES);
    }
    const unreachable = sourceFiles(SRC)
      .filter((file) => !closure.has(file))
      .map((file) => relative(ROOT, file));
    expect(unreachable).toEqual([]);
  });

  it("keeps the join key store under ~/.zipviz/keys/ by default", () => {
    const text = readFileSync(join(SRC, "lib/join-store.ts"), "utf8");
    expect(text).toContain('constructor(root = join(homedir(), ".zipviz", "keys"))');
    // The only home-relative path it builds is that root.
    expect(text.match(/homedir\(\)/g)).toHaveLength(1);
  });
});
