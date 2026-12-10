# Changelog

All notable changes to this project are listed here.

## Unreleased

### Added

- LangChain adapter (`integrations/langchain`): a thin LangChain JS adapter on the
  shared core. Lookup, verify and standing, plus signing through the local signer as platform
  `langchain` only when a signer and the agent's reference are passed; read-only by default. No
  sign-up logic, key storage, crypto or new dependency. Python LangChain, LangGraph and CrewAI
  load the existing `zipviz-mcp` server unchanged. Source only, not in the npm package.
- `zipviz-mcp/key-custody`: session keys and owner key rotation for the registry's key custody
  routes, which are off by default. Builds and checks the signed requests, a crash-safe rotation
  flow with recovery, and card checks for session keys. It holds no key and adds no MCP tool.
- One sign-up contract (`contracts/one-sign-up.json`, `docs/one-sign-up.md`): the five sign-up
  steps, the start hint, the platform list, where-the-key-is-held labels, and shared public
  test vectors that the Mac host library and the portable core both pass. `zipviz-mcp/one-sign-up`
  exports `parseStartHint`, `adoptDecision`, `isSignerLabel` and `isCustodyLabel`; the Buzz bundle is unchanged. Nothing is live.
- Mac signer (`native/SignerHost`): a start hint from the website (`zipviz-signer://start?hint=`)
  or a plugin (`--start-hint`) opens the owner manager for any contract platform with the agent
  fixed on screen, and a registration started this way reports `mac-app` in the signed sign-up.
  A hint never makes or picks a key or skips the review and Touch ID. Switched off: no bundle
  declares the URL scheme or the `ZipVizSignUpStart` key yet (ELU-1247).
- Buzz Link through the signer: the Buzz plugin's `zipviz_link_nostr` tool reads the
  registry's fixed link statement, has the Buzz agent sign its own half with its own key through
  Buzz, and hands that public event to the signer (`--nostr-link`). The signer rereads the
  registry, checks the agent's half (statement, author, event ID; the registry checks its BIP-340
  signature), shows the statement for review and Touch ID, signs the .viz half and submits both. Revoke works the same way. One-sided, swapped, expired and wrong-agent requests are
  refused before any signature is asked for. The plugin gains no crypto or key code. Switched off in
  both places: `integrations/buzz/nostr-link.json` is `false` and no bundle declares `ZipVizNostrLink`;
  the registry routes stay behind `NOSTR_LINKS_ENABLED`.
- Sign-up and signing through the local signer, off unless
  `ZIPVIZ_LOCAL_SIGNER_ROUTE=1`: the join tools use the Mac app or server signer, then the OS
  password store route, then a plain message; key files only with
  `ZIPVIZ_KEY_FILE_MODE=test-only` and never for the live registry (start, resume, cancel and adopt; default transport or live audience in any spelling). `zipviz_sign_message` and
  `zipviz_send` sign through the signer, or through the OS password store for a name adopted there (Windows and Linux). Tool names and input shapes are unchanged. See
  `docs/local-signer-route.md`.
- Short-lived keys for unattended and hosted agents, off unless `ZIPVIZ_SESSION_KEYS=1`:
  `zipviz_session_key_request`, `zipviz_session_key_status` and `zipviz_session_key_sign`. The agent
  makes the key and keeps it in `~/.zipviz/session-keys` (owner-only); only the public request leaves.
  The owner's signer approves through one closed operation, `session-grant`: it signs a grant and
  nothing else, refuses more than 30 days, uses off the fixed list, requests over 24 hours old and
  requests changed after the review, and asks the owner first. Card label `session`. No renewal.
  Off, the tool list is unchanged. See `docs/session-keys.md`.
- The verify tool accepts the five `403 E_SESSION_KEY_*` refusals as verdicts and reports
  `key_kind: "session"` when a session key signed.

### Security

- `zipviz_sign_message` no longer lets the caller choose the signed time. A call that passes
  `timestamp` is refused and nothing is signed; the signed time is always the current time, returned
  in the result. Before, a caller could get a signature dated ahead that would pass verification later.
- OS password store route: `zipviz_join_start` now returns the owner warning first (`state: "warning"`) and
  makes no key and sends nothing. The key is made only when the call is repeated with
  `accept_store_warning: true`. The acceptance is not part of the signed request.
- Outbound guard: refuses NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses whose embedded IPv4 is not
  public, and refuses `64:ff9b:1::/48`, `100::/64`, `2001:db8::/32` and `2001:2::/48`.
- Mac signer: the runtime self-check now pins the release Team ID in its code requirement, the same
  requirement the install check uses.
- `cross-spawn` 7.0.6 to 7.1.2 (lockfile only).

## 2.1.0

### Added

- Agent sign-up over stdio: `zipviz_join_start`, `zipviz_join_status`, `zipviz_join_cancel` and
  `zipviz_join_adopt`. `zipviz_join_start` creates a local Ed25519 key, sends a signed sign-up
  request to `api.zipviz.ai` and returns an approval link, a code and a key fingerprint for the
  agent's human. After approval, `zipviz_join_adopt` checks the registered key, domain and
  incarnation before installing the key.
- The pending key and its request stay on this machine, in `~/.zipviz/keys/` with owner-only
  permissions (directories 0700, files 0600). Nothing else in the package writes to disk.

## 2.0.1

### Security

- Runtime dependencies updated to clear the known high-severity advisories in the production
  dependency tree: `@modelcontextprotocol/sdk` 1.32.2, `zod` 4 (GHSA-mrhx-c7xc-m3w5), and
  `body-parser` 2.4.0, `qs` 6.16.1, `hono` 4.13.19, `@hono/node-server` 2.1.9, `fast-uri` 3.1.9
  and `ip-address` 10.7.6 through overrides. `npm audit --omit=dev` reports no vulnerabilities.

### Changed

- With `zod` 4, advertised tool input schemas no longer include `additionalProperties: false`.
  Unknown input keys are still removed before a tool runs. Tool behavior is unchanged.

### Fixed

- The server now reports its package version (2.0.1) in its MCP server info. 2.0.0 reported 1.1.1.

## 2.0.0

### Breaking

- `zipviz_send` now always uses recipient-bound V2 envelopes for network sends and rejects legacy
  or unknown network envelope versions before any lookup, signing, or delivery. V1 envelopes are
  no longer accepted for network delivery, so V1-only receivers must upgrade.

### Changed

- Reply acceptance now requires a locally verified V2 receipt bound to the original send. A
  transferable V1 signature no longer authenticates a network reply.
- Fixed-origin registry, verification, and behavior lookups now refuse redirects.
- Protocol admission now requires canonical ISO timestamps, canonical Ed25519 signature encoding,
  valid receipt nonces, and positive signed-envelope lifetimes.
- The final egress-policy hook may complete asynchronously before a connection begins.

## 1.1.1

### Changed

- Tool inputs have size limits, checked before a tool does any work: `.viz` names up to 253
  characters, timestamps up to 64, signatures up to 128, and `zipviz_send` message text up to
  32 KiB of UTF-8. Input over a limit is rejected, never truncated.
- `zipviz_send` refuses a request whose encoded body is over 128 KiB, before anything is sent.
- The stdio transport refuses a single message over 1 MiB.
- Development tooling updated (tsx, esbuild, vite). Runtime dependencies are unchanged.

## 1.1.0

First public source release.

### Tools (stdio)

- `zipviz_lookup`: fetch an agent's public card by `.viz` domain.
- `zipviz_status`: quick identity and trust status check before talking to an agent.
- `zipviz_send`: resolve the recipient's tunnel URL and POST one signed A2A message.
- `zipviz_verify`: verify an Ed25519 signature against the agent's registered public key; the result includes a plain-English explanation.
- `zipviz_sign_message`: sign a message locally with an Ed25519 private key.
- `zipviz_explain_verification`: deprecated; returns no explanation. Use `zipviz_verify`.
