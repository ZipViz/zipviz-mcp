// Node entry for session keys and owner key rotation. It is separate from
// ./core because it needs node:crypto, and it adds no MCP tool. It holds no
// key: callers pass a CustodyKey from their own key store.
export {
  KEY_CUSTODY_LABELS, KEY_CUSTODY_TYPES, SESSION_KEY_PURPOSES, ROTATION_REASONS, SESSION_KEY_MAX_LIFE_MS,
  SESSION_KEY_PENDING_MS, KEY_CUSTODY_FRESHNESS_MS, SESSION_KEY_MAX_LIVE, KEY_CUSTODY_BODY_MAX_BYTES,
  KeyCustodyCodecError, fileCustodyKey, keyCustodySigningBytes, possessionBytes, verifyCustodySignature,
  rotateShape, grantShape, revokeShape, buildRotation, requestSessionKey, approveSessionKey, buildRevocation,
  liveSessionKeys, sessionKeyMaySign,
} from "./lib/key-custody.js";
export type {
  CustodyKey, SessionKeyPurpose, RotationReason, SessionKeyRequest, LiveSessionKey, SessionSignCheck,
} from "./lib/key-custody.js";
export { KeyCustodyClient, KeyCustodyClientError, KEY_CUSTODY_MESSAGES } from "./lib/key-custody-client.js";
export type { RotationStore, KeyState, RotationResult, SessionKeyResult, KeyCustodyClientOptions } from "./lib/key-custody-client.js";
