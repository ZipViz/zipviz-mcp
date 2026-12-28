import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const pins = (path: string) => [...new Set(read(path).match(/zipviz-mcp@\d[\w.-]*\w/g))];

describe("goose setup", () => {
  it("runs the same published version as the main README", () => {
    const version = pins("README.md");
    expect(version).toHaveLength(1);
    expect(pins("integrations/goose/README.md")).toEqual(version);
    expect(pins("integrations/goose/check-agent.yaml")).toEqual(version);
  });

  it("gives the check recipe only the two read-only tools", () => {
    const recipe = read("integrations/goose/check-agent.yaml");
    expect(recipe.match(/^extensions:/gm)).toHaveLength(1);
    expect(recipe.match(/- type:/g)).toHaveLength(1);
    const tools = recipe.split("available_tools:\n")[1]?.trim().split(/\s*- /).filter(Boolean);
    expect(tools).toEqual(["zipviz_lookup", "zipviz_status"]);
  });
});
