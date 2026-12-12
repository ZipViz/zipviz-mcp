# One sign-up contract

Every agent signs up the same way on every platform: the same five steps, and only
the ZipViz signer ever makes or holds a key. The Mac app, the server signer and every
plugin follow this contract. The single source is
[`contracts/one-sign-up.json`](../contracts/one-sign-up.json); the shared test vectors
are [`test-vectors/one-sign-up-v1.json`](../test-vectors/one-sign-up-v1.json).
Run `node scripts/generate-one-sign-up-contracts.mjs` after any change, and
`--check` in CI.

Status: version 1. Stu's decisions on ELU-1238 (09/12/2026) are written in as
decided. Nothing here is live: no flag, deploy or registration depends on it yet.

## The five steps

| Step | Who | Message type | What it carries |
| -- | -- | -- | -- |
| 1. Start | the website, a plugin or a server command | `StartHint` | platform, the agent's public reference, the owner's public reference, the wanted name, the action |
| 2. Make the key | the signer where the agent lives | `KeyMade` | the new public key, its key id, where the key is held, the platform reference |
| 3. Ask | the signer, straight to the registry, signed with the new key | `AskFields` | platform, platform reference, where the key is held (reported) |
| 4. Approve | the owner, once, signed in on zipviz.ai | `ApprovalState` | the sign-up id, its state, the name given, the key the registry holds |
| 5. Adopt | the signer | `AdoptResult` | adopt, wait or refuse |

**Who makes the key.** Only the signer (the Mac app or the server signer) makes a key
for a live name. In the OS password store route (`os-store`, ELU-1259) the client makes
the key straight into the store. Nothing else makes a key for a live name, and nothing
imports one.

**The anchor is the signer-made key.** The registry binds the name to that key and
nothing else. Platform references are public hints with no proof weight. Buzz/Nostr
and ANS are extra proofs added to the same name afterwards, signed by the same signer
key; they are never a second way to sign up. Plugins do three things only: check
another agent, show standing, and ask the local signer to sign.

No message type in this contract can carry a private key, a seed or a file path.
The generator refuses any field whose name looks like one, any string field without
a pattern, and any string pattern that accepts a sample file path. A test proves each
rule trips when someone adds such a field.

### Step 1: the start hint

A start hint carries public data only and grants nothing. It approves nothing, picks
no key and names no custody. A valid hint only tells the local signer what the owner
asked for; the signer still makes the key, and the owner still approves on zipviz.ai.

```json
{"v":1,"type":"zipviz.signup.hint","platform":"buzz","action":"register",
 "agent_ref":{"kind":"platform-key","value":"<64 hex>"},
 "owner_ref":{"kind":"platform-key","value":"<64 hex>"},
 "wanted_name":"fixture"}
```

- `v`, `type`, `platform` and `action` are required. `agent_ref`, `owner_ref` and
  `wanted_name` depend on the platform (below).
- `action` is `link`, `register` or `choose`, the same three actions as the Mac app's
  owner setup.
- `wanted_name` is one `.viz` label: lower case letters, digits and inner hyphens, at
  most 20 characters.
- At most 2048 bytes. No duplicate keys.

The signer refuses a hint with exactly one code. The order is fixed so both signers
give the same answer to the same bytes (full list in `x-zipviz.hint.refusalOrder`):

| Code | When |
| -- | -- |
| `E_HINT_AUTHORITY` | any field that tries to approve, pick or name a key, set custody, carry a signature or token, or carry an email address (`x-zipviz.hint.authorityFields`), at the top level or inside a ref; or a ref whose kind is `signer-label` |
| `E_HINT_UNKNOWN_FIELD` | any other field the contract does not name |
| `E_HINT_PLATFORM` | a platform not in the list |
| `E_HINT_REF` | a ref kind the platform does not allow, a ref value that fails its pattern (emails and paths fail), or an agent ref missing when required or present when the platform has none |
| `E_HINT_INVALID` | everything else: not JSON, too big, duplicate keys, wrong version or type, an action the platform does not allow, a bad name |

## Platforms

| Platform | Agent reference | Owner reference | Actions | Format confirmed |
| -- | -- | -- | -- | -- |
| `buzz` | required, `platform-key` (Nostr public key) | `platform-key` | link, register, choose | yes |
| `mcp` | none: the signer assigns a `signer-label` | none | link, register, choose | yes |
| `band` | optional, `platform-id` (the Band agent ID, a UUID) | none | link, register, choose | yes |
| `langchain` | optional, `platform-id` | none | link, register, choose | no, ELU-1255 confirms |
| `ans` | required, `platform-id` (the ANS name) | none | link only | no, ELU-1253 confirms |
| `cli` | none: the signer assigns a `signer-label` | none | link, register, choose | yes |

Reference kinds:

- `platform-key`: a public key the platform gave the agent, 64 lower-case hex.
- `platform-id`: a public id the platform gave the agent. ASCII letters, digits and
  `. _ : -`, at most 128. No `@` and no `/`, so an email address or a file path
  never fits.
- `signer-label`: for agents the platform gives no key or id of its own (a plain MCP
  host, for example). Decided by Zorro on ELU-1244, 09/12/2026:
  - `sl1_` plus 22 base64url characters, 128 random bits, assigned once by the signer;
  - scoped to that signer instance; a reinstall makes a new label, which is fine
    because re-binding goes through the key, not the label;
  - never derived from hostname, username, path or process name, so it leaks nothing
    about the machine;
  - labelled unverified in the contract and on any card;
  - written only by the signer. A hint that sets one is refused.

All reference kinds are unverified. None carries proof weight.

### Adding a platform

1. Open a PR to this contract that adds the platform to `StartHint.platform`,
   `AskFields.platform` and `x-zipviz.platforms`, with its agent reference rule
   (`required`, `optional` or `none`), the ref kinds it allows and its actions.
2. The id matches `^[a-z][a-z0-9-]{1,31}$` and is never renamed or reused.
3. Add at least one accepted and one refused hint vector for it.
4. Run the generator. The Mac host library and the server signer must both pass the
   vectors before the platform ships.
5. If the platform gives the agent no public reference of its own, use `none`; the
   signer assigns a `signer-label`.

### `platform` and the registry's `runtime`

`platform` is a new field. The registry's sign-up `runtime` stays as it is
(`claude, codex, buzz, openclaw, hermes, grok, other` in
`Elusor8/zipviz-api` `src/signup-codec.js`); it describes the agent's runtime, not
where it signed up, and it has no `band` or `langchain`. Decided by Zorro on
ELU-1244, 09/12/2026. The registry change is ELU-1245.

## Where the key is held

The signer reports one label. The registry repeats it and cannot prove it, so the
public card always shows it worded **reported** (decision 4).

| Label | Where the key is | Card shows |
| -- | -- | -- |
| `mac-app` | Mac Keychain on this Mac only, used with Touch ID or password | Mac app (reported) |
| `server-signer` | a file only the server's admin account can read, used by one named agent | server signer (reported) |
| `os-store` | the OS password store (Windows Credential Manager or a Linux keyring), no admin rights needed; the client makes the key straight into the store (ELU-1259). Any program run by the same user can read it | OS password store (reported) |
| `session` | an agent-side short-lived key the owner's signer grants to an unattended or hosted agent: 30 days at most, limited uses (ELU-1258). The agent can read it | short-lived key (reported) |
| `app-session` | a short-lived key the Mac app holds and signs with without a person checking each signature (ELU-1260). Not as strong as `mac-app`, so a verifier can tell them apart. Ships after the scan, with its own security pass | app-held short-lived key (reported) |
| `file-legacy` | a key file from before the signer, allowed only until the agent re-registers once (ELU-1251) | key file (reported) |

Every label is reported by the client and never proven by the registry. The card's
words come from ELU-1245.

## Owner operations named here

Two owner operations have their own tickets. This contract names them so the signers
leave room for them, and nothing more; their messages are not message types here.

- `hand-over-new-half`: sign the new key's half of a hand-over (ELU-1251).
- `session-grant`: sign a short-lived key grant (ELU-1258).

## Decisions written in

From Stu, 09/12/2026, ELU-1238 comments 8231c3c1 and 6e6599b4; decision 6 from Zorro,
comment 70ad8730.

1. **Re-register once.** An existing key-file agent hands over: its old key signs a
   one-time hand-over to the new signer-made key, and the name and score carry over.
   Any key that may have leaked (the ELU-1125 set) starts clean with a normal
   `register` hint and its score history restarts. Built in ELU-1251.
2. **Short-lived keys** for unattended and hosted agents: yes, clearly labelled
   (`session`).
3. **Machines with no admin route** (Windows, Linux without admin rights): the OS
   password-store route is allowed at launch, shown as reported
   (`os-store`, ELU-1259). The owner is responsible for their own machine.
4. **The card shows where the key is held**, worded reported.
5. **The server signer** ships in the public package only after the security scan
   and the patent check.
6. **Gate order:** unsigned rehearsal on test identities (ELU-1256), then the scan,
   then the signed Mac release (ELU-1257).
7. **ANS is link only.** The ANS key stays where GoDaddy's tooling put it; the
   signer never makes or holds it. An ANS hint with `register` or `choose` is refused.

## Step 5: adopt

The signer adopts only when the registry shows its own sign-up id, the state is
`approved`, the key the registry holds is the signer's own key, and a valid `.viz`
name is present. `pending` means wait. `refused` or `expired` refuses with
`E_ADOPT_NOT_APPROVED`; another key refuses with `E_ADOPT_KEY_MISMATCH`; another
sign-up id refuses with `E_ADOPT_SIGNUP_MISMATCH`; anything malformed refuses with
`E_ADOPT_INVALID`.

## Shared test vectors

`test-vectors/one-sign-up-v1.json` holds public, synthetic, test-only vectors for
hints, adopt decisions, signer labels and custody labels. The generator copies the
file byte for byte into the Swift test fixtures. Both implementations must give the
exact expected answer for every vector:

- the Mac host's contract library (`native/SignerContracts`, Swift, run in CI on
  macOS), and
- the portable TypeScript core (`src/core/one-sign-up.ts`), which the server signer
  and plugins use.

Every platform has at least one accepted and one refused hint, and every refusal code
has at least one vector.

## Not in this contract

- The registry wire change that stores `platform` and the reported custody (ELU-1245).
- The server signer's install and register commands (ELU-1246) and the Mac signer's
  sign-up flow (ELU-1247). Both must pass these vectors.
- The session-key grant itself, and the hand-over message (ELU-1251).
