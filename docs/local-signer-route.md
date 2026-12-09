# Sign-up and signing through the local signer (ELU-1248)

Switched off. Nothing here changes behavior unless `ZIPVIZ_LOCAL_SIGNER_ROUTE=1`.
Off, the join tools and the signing tools work exactly as before.

## What changes when it is on

The join tools (`zipviz_join_start`, `_status`, `_cancel`, `_adopt`) pick one route,
in this fixed order:

| Order | Route | When | What is written to disk |
| -- | -- | -- | -- |
| 1 | `signer` | a ZipViz signer is installed (the Mac app or the server signer) | nothing. The signer makes and holds the key |
| 2 | `key-file` | no signer, and `ZIPVIZ_KEY_FILE_MODE=test-only` | the pending key under `~/.zipviz/keys/`, as before. **Test only:** start, resume, cancel and adopt are refused (`E_JOIN_TEST_ONLY`) whenever the request would reach the live registry: the default transport, or an audience that is `api.zipviz.ai` in any case, with spaces, a scheme, a `:443` port or trailing slashes or dots |
| 3 | `os-store` | no signer, Windows or Linux with a keyring, and `ZIPVIZ_OS_STORE_ROUTE=1` (ELU-1259) | nothing. The key goes straight into the OS password store |
| 4 | none | anything else | nothing. No key is made; the tool returns a plain message saying which route fits (`E_ROUTE_*`) |

- The signer route sends a contract start hint (`platform: "mcp"`, `action:
  "register"`, the wanted name) to the signer. The signer makes the key and assigns a
  `signer-label`. Every join signature comes from the signer and is checked against
  the signer's own public key before anything is sent. The request reports the
  signer's custody (`mac-app` or `server-signer`).
- The store route reports `os-store` and returns `route_note`, which says in plain
  words that this is the weaker route and names the stronger ones, plus `warning`
  (still `[COPY NEEDED]`, ELU-1259).
- A signer being present means the store route is never offered, and the store is
  not touched.
- Status polling never opens a key, a store entry or a file.
- On routes 1 and 3 the retained request stays in memory for this session only. A
  sign-up started in another session can't be resumed with `zipviz_join_start`:
  `E_JOIN_RESUME` tells the user to start the sign-up again. That earlier attempt
  never becomes usable: it can only sign once the registry approves it and
  `zipviz_join_adopt` checks it (Zorro, ELU-1248, 09/12/2026: acceptable while the
  route is off).
- After `zipviz_join_adopt` on the store route checks the registry, it records the
  name, the sign-up id and the public key (public data only) in
  `~/.zipviz/os-store-names/`. On Linux it uses the join store's owner-only writer.
  On Windows, which has no POSIX owner or mode bits, it uses the join store's public
  record writer: no symlinks or junctions followed, write then rename. That record
  is how `zipviz_sign_message` and `zipviz_send` find the store entry for the name.
  A sign-up that was never adopted has no record and can never sign.

`zipviz_sign_message` and `zipviz_send` sign through the signer: `message-v1`,
`envelope-v2` and `envelope-v3`. With no signer, they use key files only in test
mode, then the OS password store for a name adopted through it on this computer,
checking each signature against the public key recorded at adopt. Otherwise they
refuse in plain words. They never open a key file outside test mode, and
`key_path` is refused.

Tool names and input shapes are unchanged (`tests/fixtures/tools-list-input-shapes.json`).
The package still serves stdio only, so the join tools stay unreachable over HTTP.

## What is not here yet

- **The signer's transport.** `discoverLocalSigner()` returns none in the public
  package: the server signer is published after the scan and the patent check
  (ELU-1261), and the Mac app's hand-off is switched on in the signed release
  (ELU-1257). Tests use a fake signer with the `LocalSigner` interface in
  `src/signer/local-signer.ts`.
- **The README quickstart.** It still documents the published packages, which use
  `keygen`. It is rewritten without `keygen` when this route is switched on, so the
  README never describes a route nobody can use yet (Zorro, ELU-1248, 09/12/2026).
