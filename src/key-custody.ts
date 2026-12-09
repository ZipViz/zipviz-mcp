// Node entry for session keys and owner key rotation. It is separate from
// ./core because it needs node:crypto, and it adds no MCP tool. Rotation and
// grants hold no key: callers pass a CustodyKey from their own key store. The
// one exception is SessionKeyAgent (ELU-1258), which makes and keeps an
// agent's short-lived key on the agent's side, by design.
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
// ELU-1258: short-lived keys for unattended and hosted agents (label "session").
// The agent side makes and keeps the key; the owner side runs the closed
// session-grant operation. Both off unless ZIPVIZ_SESSION_KEYS=1 (agent side).
export {
  SESSION_KEYS_FLAG, SESSION_KEY_LABEL, SESSION_KEY_MESSAGES, SESSION_KEY_ROUTE_NOTE, SessionKeyAgent, SessionKeyError,
  sessionKeysEnabled,
} from "./lib/session-key-agent.js";
export type { SessionKeyAgentOptions, SessionKeyErrorCode, SessionKeyState, SessionKeyStatus } from "./lib/session-key-agent.js";
export {
  SESSION_GRANT_LABEL, SESSION_GRANT_OPERATION, SESSION_GRANT_MESSAGES, SESSION_GRANT_NOTE, SessionGrantRefused,
  approveSessionKeyGrant, checkGrantBytesForSigning, closedGrantOperation, localSignerGrantSigner, osStoreGrantSigner,
  reviewSessionGrant, signerGrantKey,
} from "./lib/session-grant-approval.js";
export type {
  GrantNames, GrantStore, OwnerGrantSigner, SessionGrantOperation, SessionGrantRefusalCode, SessionGrantReview,
} from "./lib/session-grant-approval.js";
