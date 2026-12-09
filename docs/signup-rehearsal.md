# Sign-up rehearsal on test identities

This rehearsal shows the one sign-up design working end to end before the security
scan, on test identities, with a record anyone can read. Each route runs the same
steps: **start, the signer makes the key, approve, adopt, sign, verify on the other
machine, and a tampered message fails.**

Step 1 (this runbook) runs every route the public package can run today against a
**fake registry on the loopback address (127.0.0.1)**, started by the rehearsal
itself. Nothing leaves the machine. There is no live mode and no option to name a
registry.

## Rules

- Test identities and synthetic fixtures only. The join tools accept only the
  registry's sign-up zone, so each run uses synthetic `rh-<base>-<random>.z.viz`
  names with a fresh five-character random suffix. They are never registered, and
  every record says so (`names`).
- The run aborts unless the registry is the loopback fake: every request is checked
  first (plain `http`, `127.0.0.1` or `[::1]`, an explicit port, nothing else), and
  the check runs before any tool is connected. Each request must stay on that
  origin (a plain absolute path only), and redirects are never followed.
- The owner address is the synthetic `owner@rehearsal.example`. It goes into the
  signed start request only, and the log search proves it never reaches a record or
  a log.
- **A run against the live registry, or any new test-name registration, needs the
  CTO's explicit OK on the ticket first.** It would be a separate change: this
  script has no way to reach a real registry.
- No deploys, flags, real keys or secrets. The route switches are passed to the
  tools directly inside the rehearsal; the environment switches stay off.

## Run it

```sh
npm ci --ignore-scripts
node scripts/signup-rehearsal.mjs list
node scripts/signup-rehearsal.mjs dry-run --out /tmp/zipviz-signup-rehearsal
node scripts/signup-rehearsal.mjs verify --input /tmp/zipviz-signup-rehearsal/server-signer-mcp/transfer.json
```

`dry-run` takes a new folder and refuses one that exists, to keep earlier evidence.
`--route <id>` runs one scripted route. Each route runs in its own process with
`HOME` set to a fresh, empty folder, which is deleted afterwards.

What a run writes, per route: `record.json` (public data only), `run.log`, and for
signing routes `transfer.json` (the public half: name, public key from the fake
registry's card, message, timestamp, signature) and `verify.log`. Plus `summary.json`
for the whole run.

## How each route is built

| Part | What runs | What stands in |
| -- | -- | -- |
| MCP tools | The real `zipviz_join_*` and `zipviz_sign_message` tools from `createClientServer` | |
| Signer (Mac app, server signer) | | A stand-in in its own process (`scripts/rehearsal/signup-signer-double.mjs`). Keys live in its memory only and die with it |
| OS password store | The real `OsStore` code | A fake Linux keyring in memory |
| Registry | Real HTTP requests from the join tools, to the loopback address only | A fake on `127.0.0.1` that checks each signed start, gives a name, and is told when the owner approves |
| Other machine | A fresh Node process that reads only `transfer.json` | One physical machine |

## Checklist

Tick each line from the run's files. A line that fails stops the run with a nonzero
exit.

### Every signing route

- [ ] `start`: the join tool returns an approval link, a code and a key fingerprint,
      and reports the expected route and where the key is held.
- [ ] `make-key`: the key the registry holds is the one the signer (or the store)
      made. Nothing imported.
- [ ] `approve`: the fake owner approves and status shows the name live.
- [ ] `adopt`: adopt checks the registry and ties the name to that key.
- [ ] `sign`: `zipviz_sign_message` signs through the signer or the store, and the
      signature matches the card's key.
- [ ] `verify`: a fresh process verifies `transfer.json` with public data only.
- [ ] `tampered`: the same signature on a changed message fails.
- [ ] `keyFilesUnderZipvizKeys` is 0.

### Routes

| Route | Status | Checks beyond the common list |
| -- | -- | -- |
| `server-signer-mcp` | scripted | Reports `server-signer`. Plain MCP host: the signer assigns a `signer-label` |
| `mac-signer` | scripted | Reports `mac-app`, through the MCP tools. The native core is `mac-native-core` |
| `os-store-linux` | scripted | Reports `os-store`. The only file written is the public name record under `~/.zipviz/os-store-names` |
| `fresh-start` | scripted | A key that may have leaked: a new sign-up makes a new key, and the old key's signature does not verify as the new name |
| `no-signer` | scripted | No signer and no store: refused with `E_ROUTE_*`, no request to the registry, no file written |
| `server-signer-real` | rehearsed privately: passed (private ref `f56f19ba`) | The real server signer is private until the security scan. Same steps against a loopback fake registry, in a container with no network; the record stays private. This public run keeps the stand-in |
| `mac-native-core` | pending | Needs macOS with Swift: an unsigned local build of the native sign-up core with memory-only ports, with the Buzz plugin |
| `server-band-langchain` | pending | Server route with Band or LangChain, whichever adapter reaches main first |
| `os-store-windows` | pending | Needs a Windows test machine agreed first |
| `short-lived-key` | scripted | See below |
| `hand-over` | pending | Key file signs a one-time hand-over to a signer-made key; name kept. The hand-over change is not merged yet, in either repository |
| `buzz-link` | scripted | See below |
| `ans-link` | pending | Checked by the registry, which is not in this repository. The public contract vectors already refuse an ANS `register` or `choose` |
| `zipviz-join` | pending | `zipviz join` from the command line, in the zipviz-cli repository, against the same fake registry shape |

### Short-lived key (`short-lived-key`)

A hosted agent that can't hold a signer. The owner signs up through the OS password
store route (the owner signer this package can run), then:

- [ ] `request`: the agent asks for a one-day `message-v1` key with
      `zipviz_session_key_request`. Only the public request leaves the agent.
- [ ] `grant`: the owner reviews it (agent, uses) and approves with a typed yes,
      through the closed grant operation. The fake registry checks the owner key's
      signature, the key's proof of possession, the epoch and the age.
- [ ] `sign`: `zipviz_session_key_sign` signs after checking the grant on the card.
- [ ] `verify`: a fresh process checks the signature against a live grant on the
      card snapshot (`checkedAgainst: "card grant"`), not just a public key.
- [ ] `tampered`: a changed message fails.
- [ ] `ended`: two days later, signing refuses with `E_SESSION_KEY_EXPIRED` and
      status says `ended`.
- [ ] `session.ownerKeyNeverOnAgent` is `true`: no file on the agent side holds the
      owner key in any encoding. `session.agentKeyFiles` counts the short-lived key
      the agent keeps (the accepted weakness), and the log search covers it.

### Buzz Link (`buzz-link`)

After a Mac-route sign-up, the real plugin-side flow (`runNostrLink`) adds a
co-signed Nostr proof to the same name:

- [ ] `challenge`: the plugin and then the signer each read the fixed statement
      from the fake registry and check it.
- [ ] `agent-half`: the Buzz stand-in signs the agent's half once.
- [ ] `signer-half`: the signer stand-in signs the `.viz` half in its own process,
      with an operation that only signs a link statement naming its own name and key.
- [ ] `linked`: the fake registry checks both halves and the link is active,
      generation 1, on the same key as the sign-up (`link.sameKeyAsSignUp`).
- [ ] `verify`: a fresh process checks both halves from the stored evidence
      (`checkedAgainst: "both halves"`).
- [ ] `tampered`: the same evidence with a changed generation fails.

### The whole run (`summary.json`)

- [ ] `result` is `passed`.
- [ ] `leakScan.privateKeyMatches` and `leakScan.ownerEmailMatches` are 0. The search
      covers every file the run wrote. It looks for each private key the run made
      (hex, base64, base64url, PKCS#8), including each key the fake keyring stored,
      any `PRIVATE KEY` block, and the owner address.
- [ ] `leakScan.selfTestTripped` is `true`: the search is first shown to catch a
      planted key and address (a planted PEM marker when the run made no key,
      as with `no-signer` alone).
- [ ] `unproven` lists what this run cannot show (below).

## Still unproven

- The real Mac Keychain and Touch ID, and a signed, notarized, installed Mac app.
- The real server signer in public: it stays private until the security scan and the
  patent check, so the public server route used a stand-in. It was rehearsed
  privately (above).
- A real Linux desktop keyring and Windows Credential Manager.
- The live registry, real owner approval on zipviz.ai and real names. The registry
  was a loopback fake on this machine.
- Two physical machines.
- For the short-lived key: a grant approved from the Mac app or the server signer, and
  revoking a key.
- For Buzz Link: the agent half's BIP-340 signature (synthetic here, and the fake
  registry does not check it), the real Buzz host, the native Mac signer's link
  operation, and revoking a link.
- The pending routes above.

## Recorded dry run

[`rehearsal/signup/`](rehearsal/signup/) holds one recorded dry run per scripted
route and the summary, from Linux with the loopback fake registry. To refresh them, run
`dry-run` into a new folder and copy each `<route>/record.json` to
`docs/rehearsal/signup/<route>.json` and `summary.json` alongside. The tests check
that these files hold public data only.
