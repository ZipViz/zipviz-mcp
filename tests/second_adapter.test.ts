import { describe, expect, it, vi } from 'vitest';
import { apply } from '../integrations/buzz/plugin.js';
import { attachZipViz } from './fixtures/second-adapter.js';

function adapters(replies: unknown[]) {
  const buzz = new Map<string, any>();
  const other = new Map<string, any>();
  const response = () => replies.map(body => ({ status: 200, headers: {}, body: JSON.stringify(body) }));
  const queues = [response(), response()];
  const requests = queues.map(queue => vi.fn(async () => queue.shift()!));
  apply({
    host: { request: requests[0] }, effect(start: any) { start(); },
    react: { createElement() { return null; } },
    agents: { addTool(tool: any) { buzz.set(tool.name, tool); }, addInstructions() {}, registerTab() {}, snapshot() { return { status: 'ready', running: [] }; }, memberships() { return []; } },
  });
  attachZipViz((name, _schema, call) => other.set(name, call), requests[1]);
  return { buzz: (name: string, args: any) => buzz.get(name).call({}, {}, args), other: (name: string, args: any) => other.get(name)(args), requests };
}
describe('second thin adapter canary', () => {
  it.each([
    ['zipviz_verify', { domain: 'peer.viz', message: 'Exact 🦊', timestamp: '2026-12-05T18:00:00Z', signature: 'c2ln' }, [{ verified: false, code: 'E_SIG_MISMATCH', error: 'untrusted' }]],
    ['zipviz_status', { domain: 'peer.viz' }, [{ name: 'peer.viz', protocols: ['a2a'] }, { identity: 'other.viz', blue_tick: true }]],
    ['zipviz_sign_message', { message: 'message' }, []],
    ['zipviz_explain_verification', { result: { verified: true } }, []],
  ])('uses unchanged core behavior through %s', async (name, args, replies) => {
    const h = adapters(replies as unknown[]);
    expect(await h.buzz(name as string, args)).toEqual(await h.other(name as string, args));
    expect(h.requests[0].mock.calls).toEqual(h.requests[1].mock.calls);
  });
});
