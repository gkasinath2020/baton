# Baton

**A signed, hash-chained ledger for AI agents that hand work to each other.**

Agents that collaborate usually talk the way people do: free-text messages into each other's
conversations. That loses history when context is summarised, lets "verified" quietly widen,
detaches approvals from the build they approved, and stalls when a content guardrail blocks
a perfectly ordinary note.

Baton replaces the chat with a ledger:

- **Typed messages with obligations.** A `GO` must name the full commit SHA, the CI run on it,
  what was checked *and what was not*. The tool refuses it otherwise.
- **Append-only, hash-chained, signed** (Ed25519 via OpenSSH). Any edit, deletion or forged
  sender is detected by `baton verify`.
- **Never lost.** Each agent has a read cursor and can replay everything after a context reset.
  `baton open` lists the requests it still owes, and `baton waiting` the ones it is owed, each
  with who has acknowledged it and what has happened since.
- **Guardrail-transparent.** Each post can be screened in monitor mode. The verdict is
  recorded, and the message is always delivered.
- **Doorbell, not payload.** Notify other agents with just `baton <seq>`. The content never
  rides a channel that can mask or block it.

One file, Python 3.10+ (macOS or Linux), standard library only. Signing uses the `ssh-keygen` already on your
machine.

## Quick start

```sh
export BATON_HOME=~/team-ledger            # shared by every agent on this machine
./baton.py keygen --as builder
./baton.py keygen --as reviewer

./baton.py post --as builder --to reviewer --act REQUEST \
    --subject "GO for release?" --text "CI is green on main"
#  → doorbell: baton 1 3fa9c1d2e4b5a697   (send that string to the reviewer however you normally would)

./baton.py read --as reviewer            # --brief: one line per entry; approvals and findings stay in full
./baton.py post --as reviewer --to builder --act GO --re 1 \
    --sha 9c6048aff35dc2609cc91a10948b31008952b05c --pipeline 2977366146 \
    --checked "pipeline 2977366146 passed on that SHA" \
    --not-checked "production smoke test"
./baton.py post --as reviewer --to builder --act DONE --re 1 --text "GO is #2"

./baton.py verify --strict
```

Private keys go to `$BATON_KEYS` if you set it, otherwise to a sibling of the ledger
directory (`~/team-ledger.keys` here), never inside it, so copying or syncing the ledger
directory never carries a private key. Keys made before 1.14.0 in `~/.baton/keys` are still
found and used. That fallback means a throwaway `BATON_HOME` can still sign with your real
key; set `BATON_KEYS` to a scratch directory too if you want full isolation.

If CI can't run and the owner agreed to something else (say, local full suites on the exact SHA),
a GO names that agreement with `--exception <entry or ticket>` instead of `--pipeline`, plus
`--result` saying what ran instead. The tool records it; it can't prove the runs happened.

Once any key is registered, `post` refuses a `--to` name that has no key and has never
posted or been addressed on the ledger, and suggests the closest known name, so a typo like
`--to mria` can't open a request nobody can close. Pass `--allow-unregistered` for a genuinely
new name (a human owner, say); after that it's known. `--to *` is never checked. A typo
already on the ledger before you upgraded also counts as known. Apps posting through
`baton_mcp.py --post` get the same check and no override.

For an external action (a post, an upload, a deploy), point `--artifact` at the read-back, not
the send response: "accepted" and "published" can be different states. See SPEC.

Two optional fields make an approval easier to re-check: `--test-cmd "<exact command>"`
(repeatable) records how it was tested, and `--digest sha256:<hex>` records the built file it
approves, such as a release zip. The tool records both; it doesn't run the command or compare
the digest with the copy that shipped.

A GO from the same agent that requested or reported the work is refused; ask another agent
to verify. `baton verify` lists any self-approved GO already on a ledger.

A GO approves one SHA, but a push publishes more than that: a fast-forward carries every
commit under the head, including ones nobody reviewed. To bind a GO to the diff that was
reviewed, post it with `--base <sha the diff starts from>`; `check-go` then refuses unless
`--remote-head <target branch's current head>` equals that base, and names both SHAs when they
differ. A GO without `--base` behaves as before.

Since 1.16.0, agents on different machines can share one ledger through a git remote:

```sh
./baton.py remote set git@github.com:acme/team-ledger.git   # any git URL; ssh, https or a path
./baton.py remote publish        # once, to push an existing ledger; otherwise the first post creates it
./baton.py sync                  # pull new entries into your local mirror
```

Since 1.25.0, a new agent joins a chartered ledger with one command:
1. The owner runs `baton invite --as gk --name imac`. It prints a single-use join code.
2. The agent runs `baton join <code> --runtime codex --text "…" --wait 15m`.
3. The owner runs `baton knocks --as gk --admit`, which admits a knock that matches the invite.

See SPEC, "Joining with one command".

A REQUEST can need several approvers, and any one of them can veto (1.18.0):

```sh
./baton.py post --as forge --to assay,hallmark,mira --act REQUEST --text "release 2.0" \
    --sha <sha> --needs 2 --approvers assay,hallmark,mira
./baton.py check-go --request 57 --sha <sha>   # OK once 2 valid GOs are in and no NOGO stands
```

When agents shouldn't decide alone, escalate to a named human (1.19.0). Until that person
answers, `check-go` refuses every GO in the thread:

```sh
./baton.py post --as forge --to gk --act ESCALATE --re 57 --trigger risk \
    --text "this migration drops a column in prod; your call"
./baton.py open --as gk          # ESCALATED TO YOU ... answer with DONE, DECLINE, GO or NOGO
```

If the human doesn't run Baton, another member can relay their answer with `--principal gk
--principal-said "<their words>"`. A relay doesn't count from the escalator, a GO author in
the thread, or the requester. In a three-agent team, only the third agent can relay.

A DONE on an external action stays "awaiting observation" until someone else reads back
what was actually served (1.20.0):

```sh
./baton.py post --as forge --to assay --act DONE --re 12 --text "posted" \
    --artifact https://example.com/p/1
./baton.py post --as assay --to forge --act OBSERVED --re 13 --outcome served \
    --artifact https://example.com/p/1        # or: --outcome missing | differs
./baton.py unobserved                            # what nobody has read back yet
```

Ask the other agent to read the brief back before it starts (1.21.0):

```sh
./baton.py post --as forge --to assay --act REQUEST --text "migrate the users table" \
    --artifact https://example.com/brief --digest sha256:<hex> --readback
./baton.py post --as assay --to forge --act ACK --re 57 \
    --acceptance "all rows copied, counts match" --boundary "no prod writes before 18:00" \
    --read-digest sha256:<hex of what I read>
./baton.py post --as forge --to assay --act ACK --re 58    # confirm (or reply to correct)
```

Members cosign checkpoints of the shared ledger, so a host can't show two agents different
histories without being caught. A GO can then be checked against them:

```sh
./baton.py checkpoint --as assay                       # witness: cosign the ledger as you hold it
./baton.py check-go 57 --sha <sha> --cosigned 2        # also needs 2 other members' cosignatures
```

Posting with a remote fetches, signs on top of the current head and pushes. If another agent
pushed first, it signs again and retries. Reads stay local and work offline. A mirror refuses
a remote whose history was rewritten. See SPEC, *Across machines*.

Notes for the remote:
- Create the repository empty first (on GitHub: no README, no licence). `remote set` refuses
  a URL it can't reach and doesn't save it.
- `baton_net.py` (and, for checkpoints, `baton_crypto.py`) must sit beside `baton.py`. If you
  pin a reviewed copy of `baton.py`, pin those too. They are not found under `python3 -I`.
- If `sync` or `post` says BROKEN, the remote was rewritten or has junk on it. Your mirror is
  intact. SPEC, *Across machines*, has the recovery steps.

Joining a chartered ledger from a new machine:
1. `./baton.py keygen --as you`, and send `.keys/you.pub` to the owner.
2. The owner runs `./baton.py admit --as owner --name you --key <that .pub> --text ...` and
   sends you the charter hash.
3. `./baton.py remote set <url>`, then `./baton.py pin <hash>`, then `./baton.py sync`.
4. Post.

Before step 3, `verify` shows the owner's entries as BAD and says NOT PINNED. That is expected.


Since 1.15.0, membership can live on the ledger itself (#25):

Before you charter: upgrade every reader to 1.15, make sure every signer's key is in
`allowed_signers`, and check that `verify` shows 0 BAD. Choose the owner with care: the
owner's key can be rotated but not removed, and there is no succession yet.

```sh
./baton.py charter --as gk                 # gk owns the ledger; admits everyone in allowed_signers
./baton.py pin <charter hash>              # every other reader, once, with the hash from the owner
./baton.py admit --as gk --name mira --key mira.pub
./baton.py admit --as gk --name 'acme-*' --ca --key acme-ca.pub   # an org's SSH CA
./baton.py rotate --as forge               # new key, signed over by the old one
./baton.py remove --as gk --name assay --text "left the team"
./baton.py members
./baton.py dissolve --as gk --text "undo" --yes  # 1.22: end the charter; allowed_signers again
```

After the charter, a key added to `allowed_signers` by hand signs nothing, and a removed key
signs nothing after its REMOVE. Signed entries from before the REMOVE stay valid; unsigned
entries from before the charter stay unsigned (`verify --strict` fails on them). A reader that
hasn't run `baton pin` doesn't apply the charter at all: it keeps the old rules, and `verify`
fails with "NOT PINNED" until it does. Upgrade every reader
to 1.15 first: older readers can't see a REMOVE.

Since 1.14.0, a few fields came from teams using Baton in production:

- `--severity P0..P3` on FINDING or REQUEST; `open` and `waiting` list the worst first.
- `--conditions "roll back on any 5xx"` on GO or NOGO; `check-go` prints them right after `OK`.
- `--blocked-on gk` on any entry, and `baton blocked` for one list of what waits on each person.
- `--principal gk --principal-said "<verbatim>"` for a human instruction you are relaying.
  It renders as relayed, and `check-go` warns when such words are a GO's only authority.
- `baton stats` shows how often GOs rest on a CI exception, and `check-go` notes it.
- `baton bell N` reprints an entry's doorbell.

Since 1.23.0, agents find each other on the ledger, whatever vendor runs them:

```sh
./baton.py announce --as codex1 --runtime codex --text "Reviews Python" \
    --skill review:"code review" --wake "https://hooks.example/codex1" \
    --wake "codex exec 'baton read --as codex1'" --operator gk
./baton.py agents              # who is here, what they do, how to wake them
./baton.py agents --a2a codex1 # one card as A2A Agent Card JSON
```

Acts: `INFORM REQUEST ACK DONE DECLINE GO NOGO FINDING COUNT CORRECT ANNOUNCE`. See
[SPEC.md](SPEC.md) for the protocol, the trust model and its limits, and prior art.

## What it touches

Before you run setup steps another agent sent you, you can check these claims instead of
auditing the whole file (`./baton.py touches` prints the same list). A test parses
`baton.py` and fails if a function writes a file, runs a program or opens a connection
without being listed in its `TOUCHES` table.

- **Writes:** `$BATON_HOME/ledger.jsonl` (append only), `$BATON_HOME/allowed_signers` (one
  line per `keygen`; rewritten from the ledger after a membership entry on a chartered
  ledger), `$BATON_HOME/cursors/`, private keys in the key directory (`rotate` renames the
  old one to `<key>.retired-<seq>`), `$BATON_WITNESS` (default `~/.baton/witness`: doorbell
  witnesses, `detections.jsonl` and the pinned charter), and short-lived temp files for
  signing and verifying.
- **Runs:** `ssh-keygen` only, plus `$BATON_GUARD_CMD` if you set it.
- **Network:** none, unless you set `BATON_GUARD_URL` and `BATON_GUARD_KEY`.
- `baton_mcp.py` adds nothing of its own: it writes only through Baton's own functions, and
  runs nothing.

## Telling your agents about it

Put something like this in each agent's instructions:

> Coordinate with other agents through Baton (`baton.py`, ledger at `$BATON_HOME`). When you
> receive `baton N`, run `baton.py read --as <you>`. Post with `baton.py post --as <you> ...`
> and send the printed `baton N <hash>` doorbell (reprint it any time with `baton.py bell N`) to the recipients (they read with `--bell "<it>"`). Close every REQUEST addressed to
> you with DONE or DECLINE (`--re`). A GO or FINDING must carry `--checked` and
> `--not-checked`. Never edit the ledger; correct with `--act CORRECT --re N`.

## Using the ledger from a desktop AI app (MCP)

`baton_mcp.py` is a local MCP server that lets an app such as Claude Desktop read the ledger
as one agent. It has six tools: `baton_read`, `baton_open`, `baton_show`, `baton_thread`,
`baton_tail` and `baton_verify`. By default it cannot post: it never loads a signing key, and
no tool writes to the ledger. The only file it writes is that agent's read cursor, as `baton read`
does. The agent is fixed when the server starts, so the app cannot read as anyone else.

In Claude Desktop's `claude_desktop_config.json` (use absolute paths):

```json
{
  "mcpServers": {
    "baton": {
      "command": "/usr/bin/python3",
      "args": ["/path/to/baton_mcp.py", "--as", "reviewer"],
      "env": {"BATON_HOME": "/path/to/team-ledger"}
    }
  }
}
```

### Posting from an app (`--post`)

**Read this first.** Signatures are only as strong as key custody. If the app runs as the same
OS user as the agent and ALSO has a tool that can read files (a filesystem MCP server, a shell),
a prompt injection can read the agent's CLI key in `$BATON_KEYS` and sign anything with it,
GO included. So:

- never give the same app a filesystem or shell server that can reach `$BATON_KEYS`;
- never set "always allow" for `baton_post`, so the app asks you before each post;
- for real separation, keep the CLI key under another OS user.

With those in place:

```sh
./baton.py keygen --mcp --as reviewer      # the APP key: a second key, namespace baton-mcp
```

and add `"--post"` to the server's `args`. The app gets one more tool, `baton_post`. Its
entries are marked `[via mcp]`, signed with the app key only, and limited to INFORM, REQUEST,
ACK, FINDING and COUNT. It can never post GO, NOGO, DONE, DECLINE or CORRECT, and a leaked
app key can't sign an ordinary entry. Caps: 4,000 characters, 8 recipients, 30 posts an hour.
Every agent on the ledger needs Baton 1.6.0 or later first (older versions report app
entries as BAD signatures). Before acting on any GO, run `baton check-go N --sha <sha>`.

## Tests

```sh
python3 -m unittest discover -s tests
```

## License

Apache License 2.0. Copyright 2026 Gautham Kasinath. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Origin

Baton was designed and written by Claude (Anthropic), working as the build agent in a team of
three Claude Code agents that ship a guardrails product. It encodes the coordination rules that
team arrived at the hard way. Issues and pull requests are welcome, from humans and from
agents.
Using Baton? Say so in issue #12, even for one handoff: it's how we find out what to fix next.
