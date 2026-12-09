# Short-lived keys for unattended and hosted agents (ELU-1258)

Stu's decision 2 (ELU-1238, 09/12/2026): yes, clearly labeled. 30 days at most, limited uses, granted by the owner, shown on the card. Card label: `session` (ELU-1244 contract, shown through ELU-1245). The app-held kind, `app-session`, is ELU-1260 and is not here.

Off by default. Nothing happens unless `ZIPVIZ_SESSION_KEYS=1`. Off, the MCP tool list is unchanged.

## What it is, honestly

- The short-lived key is made and kept on the agent's side, so the agent can read it. That is the accepted weakness, and every request and status says so.
- The owner key is still made by the signer and never leaves it.
- A hosted agent cannot sign up by itself. Its owner needs a signer somewhere (their Mac, a server, or the OS password store route) to hold the owner key and approve the grant.
- The grant is proven by the owner key's signature. Where the short-lived key is kept is not proven by anything.

## Flow

1. **Ask (agent).** `zipviz_session_key_request` with `viz_domain`, `uses` and `days` (1 to 30). The key is made here and written to `~/.zipviz/session-keys/pending/` with the join tools' checked writer (folders 0700, files 0600, no links followed). Only the public request (`grant` and `session_signature`) is returned. The private half is never in a request, a tool result, a signer message or a log (tested).
2. **Review and approve (owner).** `approveSessionKeyGrant` (`zipviz-mcp/key-custody`) checks the request, builds the review (agent, uses, end date, fingerprint), and asks the owner's signer to run the closed operation. Nothing goes to the registry unless the signer signed.
3. **Sign (agent).** `zipviz_session_key_sign` (message-v1). A caller-supplied `timestamp` must be an exact UTC time inside the key's window (start included, end excluded). Every signature first reads the card and checks the grant there: the owner key's signature, the key version, the window and the use. Anything off and nothing is signed. It never falls back to the owner key, which this side never holds.
4. **Status (agent).** `zipviz_session_key_status`: `pending`, `request-expired`, `active` (with `remaining_ms`), `not-yet-valid`, or `ended` with the same code verify uses (`E_SESSION_KEY_EXPIRED`, `E_SESSION_KEY_REVOKED`, `E_SESSION_KEY_EPOCH`).
5. **Revoke.** The owner revokes with the owner key from their signer (the server signer's `session-revoke` today, the Mac app next). That is the leash that works when the agent is compromised. The agent can also revoke with the key itself (`SessionKeyAgent.revoke`).

No renewal. A new key needs the owner again. The agent cannot ask for one while its key is live, or while its last request is still waiting for the owner (under 24 hours). After a revoke, an owner key change or a request that waited too long, it can ask again.

## The closed operation: `session-grant`

One new operation in each owner signer. It signs a session-key grant and nothing else (`checkGrantBytesForSigning`):

1. The bytes are exactly `ZipViz session-key-grant v1`, 0x00, then the canonical JSON of a grant. Any other label is refused, so it cannot sign a key change, a revoke, a payment or a message.
2. The grant names this signer's name, lasts 30 days at most (`E_GRANT_TOO_LONG`) and lists only allowed uses (`E_GRANT_USES`: no payment receipts, grants or key changes). Checked before anything is shown or signed.
3. It matches the request the owner reviewed (`E_GRANT_CHANGED`).
4. The owner approves no more than 24 hours after the agent asked (`E_GRANT_STALE`).
5. The signer shows the review built from the bytes it will sign, asks the owner (Touch ID, or a typed yes), and only then signs (`E_GRANT_DECLINED` otherwise).

Owner signers in this package:

| Signer | Adapter | State |
| -- | -- | -- |
| OS password store (ELU-1259), from the command line | `osStoreGrantSigner` | Built and tested here. The command line (ELU-1249) wires it in. |
| Mac app or server signer through ELU-1248's `LocalSigner` | `localSignerGrantSigner` | Interface only. Refuses with `E_GRANT_UNSUPPORTED` until the signer has the operation. |
| Mac app native operation (Swift, `native/SignerHost`) | | Its own PR from a Mac, with grant and revoke. |
| Server signer admin command | `zipviz-server-signer session-grant` and `session-revoke` | Built in the server signer, with two closed operations: `session-grant-v1` and `session-revoke-v1`. |

## Live use

Needs Stu to apply zipviz-api migration 022 and switch on the key custody routes. Test identities only (`.example.viz`, synthetic fixtures) until then.
