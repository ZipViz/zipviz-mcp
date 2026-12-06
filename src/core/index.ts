// Public portable entry: no MCP SDK, filesystem, key loader or Node runtime.
export { createZipVizCore, parseCoreResponse } from "./runtime.js";
export { ZIPVIZ_TOOLS, VERIFY_PEER_INSTRUCTIONS } from "./tools.js";
export { canonicalMessageV1 } from "./message-v1.js";
export { isCanonicalEd25519Signature } from "../lib/ed25519-signature.js";
export { explainVerification, projectVerification } from "./verification.js";
export type { VerifyToolResult } from "./verification.js";
export type { AgentSubject, CoreHostRequest, CoreHostResponse, CoreCallContext, SignerPort, SignerReceipt, SignRequest } from "./ports.js";
export { createSignerClient, createJsonLineChannel, SignerError, isSignerErrorCode } from "./signer-client.js";
export type { SignerErrorCode, SignerTransport, JsonLineChannel } from "./signer-client.js";

export { createOwnerSetup, inspectSignerInstallation, selectSignerArtifact, ownerLaunchArguments, parseOwnerStatus, OWNER_PROCESS_ENV } from "./owner-setup.js";
export { OWNER_SETUP_CONTRACT } from "./owner-contract.generated.js";
export type { OwnerAction, OwnerSetupState, OwnerSetupHost, OwnerProcess, SetupArtifact, PublicOwnerLink, InstallationAdvice } from "./owner-setup.js";
