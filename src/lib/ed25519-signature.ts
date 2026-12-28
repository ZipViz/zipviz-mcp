/** Canonical base64 for exactly 64 Ed25519 signature bytes.
 * The final sextet has four zero pad bits. Checking it directly preserves the
 * existing decode/re-encode rule without depending on a Node byte codec.
 */
export function isCanonicalEd25519Signature(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9+/]{85}[AQgw]==$/.test(value);
}
