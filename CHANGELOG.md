# Changelog

All notable changes to this project are listed here.

## Unreleased

### Added

- The npm package now includes `sbom.cdx.json`, a CycloneDX list of the runtime dependencies the
  release was built and tested with.

## 3.0.0

This section summarizes the accumulated changes for users upgrading from npm 1.1.1.
The earlier 2.x sections below retain the individual source versions.

### Breaking changes and migration

- Network sends use recipient-bound V2 envelopes. V1-only receivers must upgrade. Replies
  authenticate through a locally verified V2 receipt bound to the original send.
- The stdio `zipviz_sign_message` tool refuses a caller-supplied `timestamp`. Omit that field
  when signing, then pass the returned timestamp and base64 signature unchanged to
  `zipviz_verify`. Trusted programmatic signing APIs retain their own timestamp parameters.
- The package exposes four public import paths: `zipviz-mcp/core`,
  `zipviz-mcp/one-sign-up`, `zipviz-mcp/key-custody` and `zipviz-mcp/os-store`.
  Use these entry points instead of importing internal `dist` paths; the exports map restricts
  deep imports that npm 1.1.1 allowed.
- Tool schemas use Zod 4 and omit `additionalProperties: false`. Unknown input fields are
  stripped before a tool runs, apart from fields explicitly refused by its handler.

### Added

- Four stdio sign-up tools: `zipviz_join_start`, `zipviz_join_status`, `zipviz_join_cancel`
  and `zipviz_join_adopt`. The default MCP catalog grows from six tools to ten. Starting
  returns an approval URL, code and key fingerprint; adoption checks the registered identity and key.
- A portable core for lookup, verification, standing, message envelopes and signer clients,
  plus shared sign-up hints, custody labels and adoption checks.
- Key-custody client helpers for session-key requests, owner-key rotation and recovery,
  and session-key card checks. Verification recognizes `E_SESSION_KEY_*` refusals and reports
  `key_kind: "session"` for session-key signatures.
- Optional local-signer and OS password store routes, and optional short-lived session-key
  tools. The switches and defaults are listed below.

### Defaults and optional routes

- The existing file-backed sign-up and signing route remains the default. This release
  changes no feature-switch defaults or hosted registry settings.
- `ZIPVIZ_LOCAL_SIGNER_ROUTE=1` selects the local-signer interface. In that route, a signer
  takes priority; test-only key files require `ZIPVIZ_KEY_FILE_MODE=test-only` and refuse the
  live registry. The OS password store also requires `ZIPVIZ_OS_STORE_ROUTE=1`.
- OS-store sign-up returns an owner warning before creating a key or sending a request;
  continuing requires `accept_store_warning: true`. Signer transports, owner warning copy
  and platform setup remain separate integration requirements.
- `ZIPVIZ_SESSION_KEYS=1` adds `zipviz_session_key_request`, `zipviz_session_key_status`
  and `zipviz_session_key_sign`, bringing the catalog to thirteen tools. Agent-side keys
  are retained with owner-only permissions. Grants last at most 30 days and require
  owner approval; requests older than 24 hours and requests changed after review are refused.

### Security

- Fixed-origin registry, verification and behavior requests refuse redirects. Protocol
  admission checks canonical timestamps, signature encodings, receipt nonces and positive
  signed-envelope lifetimes. The outbound policy hook supports asynchronous completion.
- Outbound guards reject special-use IPv6 ranges and NAT64/6to4 addresses embedding
  non-public IPv4 addresses.
- Runtime dependency updates include `@modelcontextprotocol/sdk` 1.32.2 and Zod 4, with
  overrides for transitive HTTP dependencies. The lockfile updates `cross-spawn` to 7.1.2.

### Repository integrations

- The repository also includes a verify-first Buzz plugin, Band and LangChain adapters,
  native macOS signer and packaging source, owner setup, sign-up start hints, Buzz Nostr
  linking, session-grant approval and synthetic rehearsal tooling. Native self-checks pin
  the release Team ID. Platform switches retain their existing defaults.
- The npm artifact contains compiled JavaScript and TypeScript declarations under `dist`,
  its manifest, README, LICENSE and NOTICE. Platform adapter directories, native app builds,
  development scripts, tests and fixtures are repository deliverables, separate from this artifact.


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
