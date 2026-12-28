// A second platform needs only registration and host-port wiring.
import { createZipVizCore, ZIPVIZ_TOOLS, createOwnerSetup, type CoreHostRequest, type CoreHostResponse } from '../../src/core/index.js';

export function attachZipViz(
  add: (name: string, schema: Readonly<Record<string, unknown>>, call: (args: Record<string, unknown>) => Promise<string>) => void,
  request: (input: CoreHostRequest) => Promise<CoreHostResponse>,
): void {
  const core = createZipVizCore({ request });
  for (const tool of ZIPVIZ_TOOLS) add(tool.name, tool.inputSchema, args => core.callTool(tool.name, args));
}

// The platform adapter only supplies host capabilities and the existing subject.
export function attachZipVizOwner(options: Parameters<typeof createOwnerSetup>[0]) {
  return createOwnerSetup(options);
}
