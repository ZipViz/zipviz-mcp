# Session keys and owner key rotation

`zipviz-mcp/key-custody` is a Node entry for two registry features: session
keys and owner key rotation. It adds no MCP tool and holds no key. The
registry routes it calls are off by default and answer `404 E_NOT_FOUND`
until they are turned on.

## Keys

The **owner key** is the key the registry lists as `public_key`. It changes the
identity: rotation, session key grants, and everything else that changes the
identity, its address or money.

A **session key** is a second, short-lived key that a running agent uses for
everyday signing. The owner key grants it for a list of purposes and a time
window of at most 30 days. The registry lists live grants on the card, and a
verifier traces each one back to the owner key. A session key ends by time,
revocation, an owner key rotation, a suspension or a deletion. Nothing extends
it.

Signing goes through a `CustodyKey`: a public key and a `sign(bytes)` function.
The private half stays in whatever implements it, such as the native signer or
an OS credential store. `fileCustodyKey` adapts an Ed25519 `KeyObject` already
in memory.

## Session keys

The machine that will hold the session key signs first. The owner approves
later, on the machine that holds the owner key:

```ts
const client = new KeyCustodyClient();
// On the session machine:
const request = await client.prepareSessionKey({ domain, session, purposes: ["message-v1"], lifetimeMs });
// Move `request` to the owner's machine. It holds public data only.
await client.approveAndRegisterSessionKey({ domain, owner, request });
```

The session key signs the request without the owner's approval time, so the
owner may take up to 24 hours. The owner's own time must be within 5 minutes
of the registry's clock. Before signing, the owner's side checks the session
key's signature and that the request names the current incarnation and key
epoch.

Revoke with `revokeSessionKey`, signed by the owner key or by the session key
itself. One session key cannot revoke another.

## Verifying

`liveSessionKeys(card, domain, now)` returns the session keys a card lists
that may be used now. An entry is dropped unless the card's owner key signed
its grant, the session key signed its half, and it names the card's identity,
incarnation and key epoch.

`sessionKeyMaySign(key, purpose, now, until)` is the signer-side guard: only a
listed purpose, only inside the window (start included, end excluded), and
never anything whose own expiry is after the key's end. It never falls back to
the owner key.

`/v1/verify` answers a message a session key signed with `key_kind: "session"`
on success, or `403` with one of `E_SESSION_KEY_REVOKED`,
`E_SESSION_KEY_EPOCH`, `E_SESSION_KEY_EXPIRED`, `E_SESSION_KEY_NOT_YET_VALID`
or `E_SESSION_KEY_PURPOSE`. The verify tool reports these as verdicts.

## Rotating the owner key

```ts
await client.rotate({ domain, current, next, reason: "routine", store });
```

The request is signed by the current owner key and by the new key, so nobody
can bind a key they do not hold. A rotation bumps the key epoch and ends every
session key.

`store` is a `RotationStore`, and the order keeps a crash from leaving no
usable key:

1. The client reads the lookup and checks that the registry's key is `current`.
2. `stage(next)` stores the new key before anything is sent.
3. On success, `commit(next)` makes it the owner key and removes the old one.
4. On a refusal, `abandon(next)` removes the new key.

A 5xx, a network failure, a replay refusal or an answer outside the contract
is an unknown outcome. Neither `commit` nor `abandon` runs, both keys stay,
and `recoverRotation` asks the registry which key is current and finishes or
undoes.

On `E_IDENTITY_CONFLICT` the client reads the lookup again and signs one new
request. Every other refusal stops and carries its code. A `429` carries
`retryAfter`.

## Not in this entry

- The owner key's own storage. On macOS the native signer keeps it in the
  Keychain; see [native signer host](native-signer-host.md).
- MCP tools for these flows, and session signing of messages and envelopes by
  the signer. The guard above is what that signing will call.
