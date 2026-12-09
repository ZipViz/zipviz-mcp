# OS password store route (ELU-1259)

Status: built and switched off. It is offered only when `ZIPVIZ_OS_STORE_ROUTE=1`.
The MCP tools (ELU-1248) and the command line (ELU-1249) wire it in; this package
adds no MCP tool for it. Entry: `zipviz-mcp/os-store`. Shared vectors:
[`test-vectors/os-store-route-v1.json`](../test-vectors/os-store-route-v1.json).

## Who it is for

An owner on Windows, or on Linux without admin rights, with no ZipViz signer
installed. The key is made straight into the OS password store, and the sign-up
reports custody `os-store`, so the card shows "OS password store (reported)"
(ELU-1244, ELU-1245). Allowed at launch by Stu's decision 3 on ELU-1238
(09/12/2026): the owner is responsible for their own machine.

## What it does and does not protect

- Any program run by the same user can read the key, the agent included. Against
  a tricked agent this is no stronger than a key file.
- The key is locked away while the user is logged out, and it is not sitting in a
  plain file or in a backup of one.
- No person approves each signature.

## Order of choice

1. A signer is installed: use it. This route is not offered.
2. The route is switched off: stop (`E_ROUTE_OFF`).
3. macOS: stop (`E_ROUTE_MAC_APP`). Macs wait for the Mac app (ELU-1257).
4. Not Linux or Windows: stop (`E_ROUTE_PLATFORM`).
5. No store: stop. Linux with no keyring running (most servers) gives
   `E_ROUTE_NO_KEYRING` and points to the server signer (ELU-1246); Windows gives
   `E_ROUTE_NO_STORE`.
6. Otherwise: this route.

It never falls back to a key file. Every stop says nothing was saved.

## How the store is reached

No new dependency and no native code of ours. Every tool runs by absolute path,
with no shell and a small fixed environment. The secret goes to the tool on its
standard input only: never in a file, an argument or an environment variable.

- **Linux:** the Secret Service through `/usr/bin/secret-tool` (`store` and
  `lookup`). Found only when `secret-tool` is installed and a session bus is
  running.
- **Windows:** Windows has no built-in command that reads a stored secret back
  (`cmdkey` only lists, adds and deletes). The route runs the in-box Windows
  PowerShell 5.1 (`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`,
  `-NoProfile -NonInteractive -EncodedCommand`) with a fixed script that calls
  `CredReadW` and `CredWriteW` in `advapi32` through `Add-Type`. Entries are
  generic credentials, `CRED_PERSIST_LOCAL_MACHINE`, so they stay on this machine
  and do not roam. The read writes the key's bytes straight to the standard output
  stream, not the PowerShell pipeline, so host transcription does not record it.
  Where `Add-Type` is blocked (Constrained Language Mode under AppLocker or WDAC)
  the store counts as unreachable.
- **macOS:** not switched on. The store code is platform-neutral, so a keychain
  driver is one entry in `DRIVERS` and one in `OS_STORE_PLATFORMS`.

Entries are keyed by sign-up id (`ai.zipviz.signing-key` / `<sign-up id>`), so the
key is made before the registry gives a name. An existing entry is never replaced.

## Error codes

| Code | When |
| -- | -- |
| `E_STORE_UNAVAILABLE` | no store tool, or the store cannot be reached, or macOS |
| `E_STORE_REFUSED` | the store is locked, has no entry, or refused |
| `E_STORE_EXISTS` | an entry already exists for this sign-up id |
| `E_STORE_KEY_INVALID` | the store returned something that is not an Ed25519 key |
| `E_STORE_KEY_MISMATCH` | the stored key does not match the registry's key |
| `E_STORE_IDENTITY` | the account is not a sign-up id |

## Not here, by decision

No import, migrate or export (Zorro, ELU-1259, 09/12/2026). The key is always
made in place. Existing key-file agents use the hand-over in ELU-1251 with the
new key made in the store. A wiped store is recovered by a fresh sign-up, or by a
hand-over from a key the owner still holds.

## Warning text

`OS_STORE_WARNING` is `[COPY NEEDED]` until Stu supplies the words. Do not switch
the route on for owners before that.

## Hand-run

On a test machine, after `npm run build`:

```sh
ZIPVIZ_OS_STORE_HAND_RUN=1 node scripts/os-store-hand-run.mjs
```

It makes one key under a fresh sign-up id, runs the route against an in-process
fake registry with a test identity, prints pass/fail lines only, then deletes that
one entry.
