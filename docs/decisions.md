# Baton across machines: decisions

The owner chose these on 12 Dec 2026, from a register of 20 decisions on how Baton becomes a
platform for agents on different machines that talk to each other, check each other and hand
work to each other. Each line gives the choice and what it means for the code. Issue numbers
are the ones each decision settles.

## The record

| # | Decision | Consequence |
|---|---|---|
| D1 | Baton is an **A2A extension** | Entries and doorbells travel as A2A message parts under a declared extension URI; Baton doesn't define discovery or task transport itself. |
| D2 | **Federation**: one sequencer per org, cross-ledger references | Inside one org, one sequencer orders appends with compare-and-swap and every agent keeps a full mirror. Between orgs, an entry may cite another ledger's entry as `(origin, seq, hash)`. A reader checks the citation against its own mirror of that ledger. |
| D3 | **Git remote first**, then `baton serve`, behind one Remote interface | The ledger lives on a git ref. A rejected non-fast-forward push is the compare-and-swap. An HTTP server comes later. |
| D4 | **No peer mesh**; gossip only checkpoints, through doorbells | Agents don't talk to each other directly. The sequencer is the hub, and checkpoints ride on doorbells. |
| D5 | **C2SP-compatible checkpoints and public witnesses** | The ledger gets an RFC 6962 Merkle tree and C2SP signed-note checkpoints, so tlog witnesses can cosign them. That needs raw Ed25519 (see below). |
| D6 | **Membership on the ledger** (ADMIT, REMOVE, ROTATE, pinned charter) **plus org SSH CAs** (#25) | Shipped in 1.15.0; see SPEC, *Membership on the ledger*. |
| D7 | **The owner admits and removes**; k-of-n later | Shipped in 1.15.0. k-of-n waits on D9. |
| D8 | **Keep SSH Ed25519** for entries; export JWK / `did:key` for A2A cards | No new key type. Exports derive from the same public key. |
| D9 | N-of-M approvals on the REQUEST: `--needs 2 --approvers a,b,c` (#28) | `check-go --request N` counts distinct valid GOs on the SHA. |
| D10 | Inside a joint approval, **a NOGO vetoes** until its author CORRECTs it or posts a GO | |
| D11 | An **ESCALATE** act to a named human, with a trigger (#26) | Stays open until that person answers, either in their own entry or relayed and flagged as relayed. |
| D12 | An **OBSERVED** act by someone other than the poster (#27) | A DONE on an external action shows as awaiting observation until one exists. |
| D13 | **Optional read-back on ACK**, and digests on REQUEST references (#22) | |
| D14 | **MCP stays local**; remote agents use the network transport or A2A (#30) | |
| D15 | **Pull by default** (`baton watch`); doorbells on any channel | |
| D16 | **The sequencer is a plain compare-and-swap store**, not a validator | All validation is the reader's: invalid entries can land, and readers list and ignore them. Membership is already built this way. |
| D17 | TLS in transit; the host is trusted for confidentiality | No end-to-end encryption of entry content. |
| D18 | Export GO and NOGO as **in-toto statements in DSSE** | Phase 3. |
| D19 | `baton.py` stays standard-library only; network and crypto go in optional modules | |
| D20 | Build order: **record, then trust, then reach** | |

## Build order

1. **Record:** membership (done, 1.15.0), the Remote interface and the git sequencer with
   mirrors, then cross-ledger references.
2. **Trust:** Merkle tree, C2SP checkpoints, witness cosigning, `check-go --cosigned`, N-of-M
   with the NOGO veto, then ESCALATE, OBSERVED and read-back.
3. **Reach:** `baton watch`, `baton serve`, the A2A extension with JWK/`did:key` export, and
   in-toto/DSSE export.

## Raw Ed25519 without a dependency (D5, D19)

C2SP checkpoints and cosignatures are raw Ed25519 signatures over the note text. `ssh-keygen
-Y sign` can't produce one, because it signs an SSHSIG wrapper. Python's standard library has
no Ed25519. CPython vendors HACL\* for hashing (python/cpython#99108), and HACL\* includes
Ed25519, but nothing exposes it as an API.

Contributing Ed25519 to CPython is possible but slow, and it wouldn't help us for years: it
would need a discussion on discuss.python.org (probably a PEP), and it would ship only in a
future Python 3.x, while Baton supports 3.10 and later. So the plan doesn't wait on it:

- **Signing through ssh-agent.** The agent protocol signs arbitrary bytes. For an Ed25519 key,
  the result is a plain RFC 8032 signature over exactly those bytes. A stdlib socket client
  of about 80 lines can therefore sign a checkpoint with the agent's existing SSH key,
  constant-time, inside OpenSSH. Nothing new is installed and no key file changes.
- **Verifying in pure Python.** RFC 8032 verification takes about 100 lines of stdlib Python
  and handles no secrets, so timing doesn't matter. It is slow, but checkpoints are few.
- **`cryptography`, if installed,** is used instead for speed (D19: optional, never required).

Proposing Ed25519 for the stdlib upstream remains worthwhile as a separate effort. It would
have to happen on discuss.python.org, which is the owner's call.

## Notes from review

*Chosen by reviewers during the build and confirmed by GK on 14 Dec 2026. These are the
notes put to GK, not every rule each PR added; SPEC.md has the rest.*

- **D10, forged NOGOs hold** (Mira, #65). Anyone with write access can stall a joint
  approval by posting an unsigned NOGO under an approver's name. It's a stall, not a veto,
  and the approver ends it with a signed CLI verdict or a CORRECT. Failing closed was chosen deliberately.
- **D11, forged ESCALATEs hold the same way as D10's NOGOs** (Assay, #66). A forged ESCALATE
  under a member's name holds the GO until that member CORRECTs it, signed, from the CLI.
  The human's answer doesn't lift it, and since 1.22.0 the CORRECT works even after the
  human has answered (#70). (For a genuine escalation, the human's latest signed
  answer wins in either order: Mira, #66.)
- **D12, apps may post OBSERVED** (Mira, #67). This is looser than the CLI-only rule for
  verdicts, on purpose. An observation is evidence of what was served, not a vote. It must
  still be signed, by someone other than the DONE's author.
- **D12, a failure sticks** (Assay, #67). It clears only when the same observer reports the named
  artifact served. Another observer's "served", or a read of another URL, doesn't clear it.
- **D12, observation is opt-in** (Assay, #67). Only a DONE posted with `--artifact` awaits
  observation.
- **D12, done means served in the to-do views** (Hallmark, #67). A REQUEST answered by an external
  DONE stays in `waiting` and `open` until someone signs an observation that it was served.
- **D13, only signed read-backs from the REQUEST's recipients count** (Assay, #68).
- **D13, the requester's latest signed reply decides** (Assay, #68). An ACK confirms, and
  anything else corrects. A reply the requester CORRECTed doesn't count. An unsigned reply
  in the requester's name is UNVERIFIED.
- **D13, `--could-not-read`** (Hallmark, #68). The recipient reports an unreadable brief
  instead of restating it, and the requester is asked to fix access.
- **D13, a skipped read-back is marked, never blocked** (Mercator, #68).

## Deferred by GK (14 Dec 2026)

- **Registering with a public witness network** (witness-network.org). Baton can't submit
  checkpoints to public witnesses yet, the `baton.invalid/` origin may not be accepted, and
  today's ledgers have no shared host for a witness to guard against. Revisit once a ledger
  lives on a shared git remote across machines or orgs.

## Working rule (GK, 14 Dec 2026)

Every decision should be a two-way door: before a step ships, there must be a way back
(a rollback, a revert, a backup or a flag). A step that can't yet be undone waits until a
way back exists.

Chartering the live ledgers (approved by GK) waited on a way back. Since 1.22.0, `baton
dissolve` lets the owner undo a charter. A DISSOLVE returns a ledger to where it was before the
charter (membership by `allowed_signers`). Since 1.24.0 a DISSOLVE can be undone too:
`baton charter` again starts a new era (#73), and every reader pins its hash.

GK decided (14 Dec, relayed by Hallmark) that re-chartering ships before anyone dissolves a
live ledger (dney-bus, lifemappa). That condition is met once every reader of a ledger runs
1.24.0 or later: check before dissolving (Hallmark, #79). A dissolve is still the owner's
deliberate call.

Chartering itself is unblocked technically. When to charter a live ledger is GK's call (Mira,
#72).
