// Isolated, memory-only protocol double; never the production ZipVizSigner.
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { writeSync, closeSync } from 'node:fs';

const args = process.argv.slice(2);
if (args.length !== 2 || args[0] !== '--machine' || !['a', 'b'].includes(args[1])) process.exit(1);
const machine = args[1];
const domain = `machine-${machine}.example.viz`;
const subject = { platformId: 'buzz', platformOwnerRef: 'f'.repeat(64), platformAgentRef: machine.repeat(64) };
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const rawPublicKey = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
writeSync(3, JSON.stringify({ domain, publicKey: rawPublicKey }) + '\n'); closeSync(3);
let pending;
let buffer = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => {
  buffer += chunk;
  if (Buffer.byteLength(buffer) > 32768) process.exit(1);
  while (buffer.includes('\n')) {
    const index = buffer.indexOf('\n'), line = buffer.slice(0, index); buffer = buffer.slice(index + 1);
    try {
      const request = JSON.parse(line);
      let result;
      if (request.protocol !== 1 || JSON.stringify(request.subject) !== JSON.stringify(subject)) throw new Error();
      if (request.op === 'prepare-message' && !pending && request.expectedDomain === domain && typeof request.message === 'string' &&
          new Date(request.timestamp).toISOString() === request.timestamp && Math.abs(Date.now() - Date.parse(request.timestamp)) <= 300000) {
        const canonical = Buffer.from(JSON.stringify({ v: 1, from: domain, message: request.message, timestamp: request.timestamp }));
        pending = { id: randomUUID(), canonical, timestamp: request.timestamp, expires: Date.now() + 60000 };
        result = { state: 'ready', pendingId: pending.id, subject, viz_domain: domain, timestamp: pending.timestamp, expiresAt: pending.expires, bindingRevision: 1 };
      } else if (request.op === 'commit-message' && pending?.id === request.pendingId && pending.expires > Date.now()) {
        const operation = pending; pending = undefined;
        result = { viz_domain: domain, signature: sign(null, operation.canonical, privateKey).toString('base64'), timestamp: operation.timestamp, signing_version: 1 };
      } else if (request.op === 'cancel-message' && pending?.id === request.pendingId) { pending = undefined; result = { state: 'cancelled' }; }
      else throw new Error();
      process.stdout.write(JSON.stringify({ protocol: 1, id: request.id, result }) + '\n');
    } catch { process.exit(1); }
  }
});
