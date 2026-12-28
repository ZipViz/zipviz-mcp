import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8").replace(/\r\n/g, "\n");
/** What each `npx -y` command runs, in a shell line or a config entry. The CLI is a separate package. */
const commands = (path: string) =>
  [...read(path).matchAll(/-y"?,?\s+"?(zipviz-mcp[^\s"`\]]*)/g)].map((match) => match[1]);

describe("goose setup", () => {
  it("runs the same published version as the main README", () => {
    const [version, ...others] = commands("README.md");
    expect(version).toMatch(/^zipviz-mcp@\d+\.\d+\.\d+$/);
    expect(new Set(others)).toEqual(new Set([version]));
    expect(commands("integrations/goose/README.md")).toEqual([version]);
    expect(commands("integrations/goose/check-agent.yaml")).toEqual([version]);
  });

  it("gives the check recipe only the two read-only tools", () => {
    const recipe = read("integrations/goose/check-agent.yaml");
    // Other sections, such as sub_recipes or retry, can bring in more tools or shell commands.
    expect(recipe.match(/^\S[^:\n]*/gm)).toEqual([
      "version", "title", "description", "parameters", "instructions", "prompt", "extensions",
    ]);
    const [version] = commands("README.md");
    expect(recipe.split("\nextensions:\n")[1]).toBe(`  - type: stdio
    name: zipviz
    description: ZipViz agent registry
    cmd: npx
    args: ["-y", "${version}"]
    timeout: 300
    available_tools:
      - zipviz_lookup
      - zipviz_status
`);
  });
});
