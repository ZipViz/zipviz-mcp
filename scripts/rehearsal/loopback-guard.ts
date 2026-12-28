// Test-only guard for the sign-up rehearsal. The rehearsal talks only to its own
// fake registry on this machine's loopback address. Anything else aborts the run
// before a request is sent.
import { randomInt } from 'node:crypto';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]']);

/** Throws unless the URL is plain http to the loopback address with an explicit port. */
export function assertLoopbackRegistry(value: string): URL {
  let url: URL;
  try { url = new URL(value); } catch { throw new Error('Not the loopback fake registry.'); }
  if (url.protocol !== 'http:' || !LOOPBACK_HOSTS.has(url.hostname) || !/^[1-9][0-9]{0,4}$/.test(url.port) ||
      url.username || url.password || url.search || url.hash) {
    throw new Error('Not the loopback fake registry.');
  }
  return url;
}

/**
 * The URL for one request to the loopback registry. The path must be a plain
 * absolute path, and the result must stay on the registry's own origin: no
 * scheme-relative path, other host, port or scheme.
 */
export function loopbackTarget(origin: URL, path: string): URL {
  if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//") || path.includes("\\")) {
    throw new Error("Not the loopback fake registry.");
  }
  const target = new URL(path, origin);
  if (target.origin !== origin.origin) throw new Error("Not the loopback fake registry.");
  return target;
}

const SUFFIX_CHARS = 'abcdefghijklmnopqrstuvwxyz0123456789';

/** A synthetic test name: the base plus a random five-character suffix. Never registered. */
export function syntheticName(base: string): string {
  if (!/^rh-[a-z]{1,6}$/.test(base)) throw new Error('Not a rehearsal name base.');
  let suffix = '';
  for (let index = 0; index < 5; index++) suffix += SUFFIX_CHARS[randomInt(SUFFIX_CHARS.length)];
  return `${base}-${suffix}`;
}
