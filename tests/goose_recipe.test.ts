import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const recipe = readFileSync('integrations/goose/check-agent.yaml', 'utf8');
const readme = readFileSync('README.md', 'utf8');
const pins = (text: string) => [...new Set(text.match(/zipviz-mcp@[\w.-]+/g))];
const tools = (text: string) => [...text.matchAll(/^\s*available_tools: \[(.*)\]$/gm)].map((m) => m[1]);

describe('goose setup', () => {
  it('runs the same published version as the README', () => {
    expect(pins(recipe)).toHaveLength(1);
    expect(pins(readme)).toEqual(pins(recipe));
  });

  // goose runs tools without asking by default, so neither entry may offer signing or sending.
  it.each([['recipe', recipe], ['README', readme]])('offers only the checking tools: %s', (_name, text) => {
    expect(tools(text)).toEqual(['zipviz_lookup, zipviz_status, zipviz_verify']);
  });
});
