#!/usr/bin/env node
// Test-only stand-in for a ZipViz signer (the Mac app or the server signer) in the
// sign-up rehearsal. It is never the production signer and is never shipped.
//
// It runs as its own process so its keys never enter the MCP process. Keys live
// in this process's memory only and die with it; nothing is written to disk.
// It speaks one JSON line per request on stdin and answers on stdout:
//   make    {signupId, hint}            -> {publicKey, platformRef}
//   binding {identity}                  -> {keyId, publicKey}
//   sign    {identity, purpose, canonical} -> {signature}
//   adopt   {signupId, domain, publicKey}  -> {}
//   sign-link {identity, statement}     -> {signature (hex)}: a Buzz Link statement for this identity only
// For the rehearsal's log search only, it reports the encodings of each new
// private key on file descriptor 3, which the rehearsal holds in memory and never
// writes anywhere.
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { writeSync } from 'node:fs';

const custody = process.argv[2];
if (process.argv.length !== 3 || !['mac-app', 'server-signer'].includes(custody)) process.exit(1);

const keys = new Map();
const PURPOSES = new Set(['join-v1', 'message-v1', 'envelope-v2', 'envelope-v3']);
const raw = key => key.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');

function canary(privateKey) {
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  const seed = pkcs8.subarray(-32);
  const values = [seed.toString('hex'), seed.toString('base64'), seed.toString('base64url'), pkcs8.toString('base64')];
  writeSync(3, JSON.stringify({ canary: values }) + '\n');
}

function handle(request) {
  switch (request.op) {
    case 'make': {
      const hint = JSON.parse(request.hint);
      if (hint.type !== 'zipviz.signup.hint' || hint.v !== 1) throw new Error();
      if (typeof request.signupId !== 'string' || keys.has(request.signupId)) throw new Error();
      const { privateKey, publicKey } = generateKeyPairSync('ed25519');
      canary(privateKey);
      keys.set(request.signupId, { privateKey, publicKey });
      return { publicKey: raw(publicKey), platformRef: { kind: 'signer-label', value: `sl1_${randomBytes(16).toString('base64url')}` } };
    }
    case 'binding': {
      const entry = keys.get(request.identity);
      if (!entry) throw new Error();
      const publicKey = raw(entry.publicKey);
      return { keyId: `sha256:${createHash('sha256').update(Buffer.from(publicKey, 'hex')).digest('hex')}`, publicKey };
    }
    case 'sign': {
      const entry = keys.get(request.identity);
      if (!entry || !PURPOSES.has(request.purpose) || typeof request.canonical !== 'string') throw new Error();
      return { signature: sign(null, Buffer.from(request.canonical, 'utf8'), entry.privateKey).toString('base64') };
    }
    case 'sign-link': {
      // Buzz Link's .viz half: only a link statement naming this identity, its own key and the link audience.
      const entry = keys.get(request.identity);
      if (!entry || typeof request.statement !== 'string') throw new Error();
      const parts = request.statement.split(':');
      if (parts.length !== 13 || parts.slice(0, 3).join(':') !== 'zipviz:identity-link:v2' || parts[3] !== 'link' ||
          parts[4] !== 'api.zipviz.ai' || parts[5] !== request.identity || parts[6] !== raw(entry.publicKey)) throw new Error();
      return { signature: sign(null, Buffer.from(request.statement, 'utf8'), entry.privateKey).toString('hex') };
    }
    case 'adopt': {
      const entry = keys.get(request.signupId);
      if (!entry || raw(entry.publicKey) !== request.publicKey || keys.has(request.domain)) throw new Error();
      keys.set(request.domain, entry);
      return {};
    }
    default: throw new Error();
  }
}

let buffer = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => {
  buffer += chunk;
  if (Buffer.byteLength(buffer) > 65536) process.exit(1);
  while (buffer.includes('\n')) {
    const index = buffer.indexOf('\n');
    const line = buffer.slice(0, index);
    buffer = buffer.slice(index + 1);
    let request;
    try { request = JSON.parse(line); } catch { process.exit(1); }
    let reply;
    try { reply = { id: request.id, ok: true, result: handle(request) }; }
    catch { reply = { id: request.id, ok: false }; }
    process.stdout.write(JSON.stringify(reply) + '\n');
  }
});
process.stdin.on('end', () => process.exit(0));
