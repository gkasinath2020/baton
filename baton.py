#!/usr/bin/env python3
# Copyright 2026 Gautham Kasinath
# SPDX-License-Identifier: Apache-2.0
"""Baton: an append-only, typed, hash-chained, signed message ledger for agents that work together.

See SPEC.md for the protocol. This file is the reference implementation: one file, Python 3.10+
standard library only, signatures via OpenSSH (`ssh-keygen -Y`, Ed25519).

    baton keygen --as forge
    baton post --as forge --to assay --act REQUEST --text "GO for this build?" \
               --sha <40-hex> --pipeline 123
    # no CI run? name the owner's exception instead, plus what replaced CI:
    #          --sha <40-hex> --exception 12 --result "local suite 217/217 on <sha>, twice"
    # and the built file it approves:  --digest sha256:<64 hex>
    # say how it was tested:  --test-cmd "python3 -m unittest discover -s tests"
    baton read --as assay          # unread entries addressed to assay; advances its cursor
    baton open --as assay          # REQUESTs to assay that assay hasn't closed (+ ACK status)
    baton waiting --as forge       # forge's own REQUESTs nobody has closed (+ ACK status)
    baton verify [--strict]        # hash chain + every signature
    baton thread 57 | show 57 | tail -n 20
"""
import argparse
import base64
import difflib
import fcntl
import fnmatch
import hashlib
import hmac
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone

__version__ = "1.27.0"

VERSION = 1
GENESIS = "0" * 64
NAMESPACE = "baton"
#: Entries an app posts through baton_mcp.py carry ``via: "mcp"`` and are signed with the
#: agent's separate app key, registered for this namespace only. OpenSSH refuses to verify
#: such a signature as an ordinary ``baton`` one, so a leaked app key can't sign a CLI entry.
MCP_NAMESPACE = "baton-mcp"
#: What an app may post. Approvals (GO, NOGO), closers (DONE, DECLINE) and CORRECT, which
#: can supersede a GO, stay CLI-only (#30).
MCP_ACTS = {"INFORM", "REQUEST", "ACK", "FINDING", "COUNT", "ESCALATE", "OBSERVED"}

ACTS = {
    # act: (needs_re, needs_text)
    "INFORM": (False, True),
    "REQUEST": (False, True),
    "ACK": (True, False),
    "DONE": (True, True),
    "DECLINE": (True, True),
    "GO": (False, False),
    "NOGO": (False, True),
    "FINDING": (False, True),
    "COUNT": (False, False),
    "CORRECT": (True, True),
    "ESCALATE": (True, True),  # #26 (D11): a decision routed to one named human
    "OBSERVED": (True, False),  # #27 (D12): someone else read back what a DONE served
    # discovery (GK, 14 Dec: vendor-neutral): an agent's signed card, A2A-shaped
    "ANNOUNCE": (False, True),
    # membership on the ledger (#25): posted with baton charter/admit/remove/rotate
    "ADMIT": (False, False),
    "REMOVE": (False, True),
    "ROTATE": (False, False),
    "DISSOLVE": (False, True),  # the owner undoes the charter (two-way door, GK 14 Dec)
}
#: Acts that change who may sign. The first one on a ledger is its charter: an ADMIT that
#: names the owner. From the charter on, every entry is checked against the membership the
#: ledger itself records as of the entry before it, not against the allowed_signers file.
ADMIN_ACTS = {"ADMIT", "REMOVE", "ROTATE", "DISSOLVE"}
KEY_TYPES = ("ssh-ed25519", "sk-ssh-ed25519@openssh.com")
#: An org certificate authority is admitted for a name pattern like ``acme-*`` (#25, D6c):
#: any agent whose name matches and whose SSH certificate from that CA lists the name.
CA_NAME = re.compile(r"^[a-z][a-z0-9_]{0,30}-\*$")
NAMESPACES = (NAMESPACE, MCP_NAMESPACE)
CLOSERS = {"DONE", "DECLINE"}
#: A reviewer's verdict on a REQUEST also answers it (#37): a GO or NOGO anywhere in the
#: REQUEST's reply thread closes it in ``open`` and ``waiting``, as a DONE or DECLINE does.
#: Views only: closing never makes a GO valid (that is ``check-go``), and an entry with no
#: ``--re`` closes nothing.
VERDICTS = {"GO", "NOGO"}
#: Why an agent escalated (#26). Kebab-case; these are the usual ones, others are allowed.
TRIGGERS = ("disagreement", "nogo", "missing-check", "risk", "policy", "authority", "other")
TRIGGER = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
#: What an observer found when it read back an external action (#27): the failure shapes
#: are first-class, so "verified but not served" can't be mistaken for done.
OUTCOMES = ("served", "missing", "differs")
# Acts whose scope or correction must survive skimming: read --brief prints them in full.
FULL_IN_BRIEF = {"GO", "NOGO", "FINDING", "CORRECT"}
# Guard verdicts worth a reader's attention. Others ("allowed", "monitored", "unchecked")
# stay on the entry but are not flagged.
FLAGGED = {"blocked", "modified"}
SHA40 = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"^(sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$")
SEQREF = re.compile(r"^#?(\d+)$")
NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
#: #55: how bad a defect is, or how urgent a request. P0 is the worst. Only these acts take it.
SEVERITIES = ("P0", "P1", "P2", "P3")
SEVERITY_ACTS = {"FINDING", "REQUEST"}


#: #46: everything this file touches outside its own process, so a recipient can check a
#: few claims instead of auditing the code. tests/test_baton.py (Touches) parses this file
#: and fails if a function writes a file, runs a program or opens a network connection
#: without being listed here. Printed by ``baton touches``.
TOUCHES = {
    "writes": {
        "append": "$BATON_HOME/ledger.jsonl (append only, under flock)",
        "keygen": "the private key in the key directory (BATON_KEYS, or <BATON_HOME>.keys, "
                  "or ~/.baton/keys) and one line appended to $BATON_HOME/allowed_signers",
        "set_cursor": "$BATON_HOME/cursors/<agent>.json (atomic replace)",
        "set_bell": "$BATON_WITNESS/<ledger id>/<agent>.json, default ~/.baton/witness",
        "set_posted": "$BATON_WITNESS/<ledger id>/<agent>.posted: the poster's own newest "
                      "entry (seq, hash, genesis), after each append (#3 S3, atomic replace "
                      "through a unique temp file)",
        "witness_own_post": "$BATON_WITNESS/<ledger id>/<agent>.posted.lock (created for "
                            "flock; one per agent)",
        "record_detection": "$BATON_WITNESS/<ledger id>/detections.jsonl (append only)",
        "sign": "a temporary file holding the entry hash, in a private temp directory",
        "check_sig": "a temporary file holding the signature, in a private temp directory",
        "_file": "allowed_signers files derived from the ledger's membership, in a private "
                 "temp directory (#25)",
        "after_dissolve_file": "after a DISSOLVE, a copy of allowed_signers minus retired keys, "
                               "in the same private temp directory",
        "set_pin": "$BATON_WITNESS/<ledger id>/charter: the charter hashes this reader trusts, "
                   "one per era (#73)",
        "forget_pin": "$BATON_WITNESS/<ledger id>/charter: drops one pin ('baton pin --forget')",
        "reject_charter": "$BATON_WITNESS/<ledger id>/rejected-charters (append only)",
        "write_signers": "$BATON_HOME/allowed_signers, rewritten from the ledger's membership "
                         "after a charter, admit, remove or rotate (for older tools)",
        "cmd_rotate": "creates the key directory if needed, for the new key (#25)",
        "cmd_remote": "removes $BATON_HOME/remote.json again if the remote can't be reached "
                      "right after 'baton remote set'",
        "retire_key": "renames your old key to <key>.retired-<seq> after 'baton rotate'",
        "record_invite": "$BATON_WITNESS/<ledger id>/invites.jsonl (append only, mode 600): "
                         "each invite's name, secret and expiry, and when it was used (#82)",
        "_write_env": "'baton join': creates <dir>/ledger, keys and witness, and writes "
                      "<dir>/env.sh if it doesn't exist (#82)",
    },
    "runs": {
        "_ssh_keygen": "ssh-keygen (OpenSSH): -t ed25519 to make a key, -Y sign, -Y verify",
        "guard": "the command in BATON_GUARD_CMD, only if you set it, with the post's text "
                 "on stdin",
    },
    "network": {
        "guard": "POST to $BATON_GUARD_URL/api/v1/guardrails/check, only if you set "
                 "BATON_GUARD_URL and BATON_GUARD_KEY; nothing else uses the network",
    },
    "reads": "$BATON_HOME (ledger, allowed_signers, cursors), the key directory (only to "
             "sign), $BATON_WITNESS, and the environment variables BATON_*",
}


class BatonError(Exception):
    pass


# ---------------------------------------------------------------- paths
def home():
    return os.environ.get("BATON_HOME", os.path.expanduser("~/.baton/ledger"))


def ledger_path():
    return os.path.join(home(), "ledger.jsonl")


def signers_path():
    return os.path.join(home(), "allowed_signers")


LEGACY_KEYS = "~/.baton/keys"


def keys_dir():
    """Where private keys live (#40). ``BATON_KEYS`` if set. Otherwise, under a custom
    ``BATON_HOME``, a sibling ``<BATON_HOME>.keys``: derived from the ledger, so a throwaway
    ledger never writes into the real key store, and outside the ledger directory, so
    copying or syncing that directory never carries a private key with it. With neither set,
    ``~/.baton/keys`` as before. Isolation covers writes only: key_path still READS a key
    from ``~/.baton/keys`` when the derived directory has none, so a throwaway ledger can
    sign with a real key. Set ``BATON_KEYS`` to a scratch directory to isolate both."""
    if os.environ.get("BATON_KEYS"):
        return os.environ["BATON_KEYS"]
    if os.environ.get("BATON_HOME"):
        return os.path.abspath(home()).rstrip(os.sep) + ".keys"
    return os.path.expanduser(LEGACY_KEYS)


def key_path(who, mcp=False):
    """The key ``who`` signs with. Before #40, keys under a custom BATON_HOME went to
    ``~/.baton/keys``; such a key is still found there (read only), so upgrading never turns
    a signing agent into an unsigned one. ``keygen`` writes only to ``keys_dir()``."""
    name = who + (".mcp" if mcp else "")
    kp = os.path.join(keys_dir(), name)
    legacy = os.path.join(os.path.expanduser(LEGACY_KEYS), name)
    if not os.path.exists(kp) and not os.environ.get("BATON_KEYS") and os.path.exists(legacy):
        return legacy
    return kp


def entry_namespace(entry):
    return MCP_NAMESPACE if entry.get("via") == "mcp" else NAMESPACE


# ---------------------------------------------------------------- hashing
def _canon(entry):
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_hash(entry):
    return hashlib.sha256(_canon(entry).encode()).hexdigest()


# ---------------------------------------------------------------- signatures (OpenSSH)
def _ssh_keygen(args, stdin=None):
    return subprocess.run(["ssh-keygen"] + args, input=stdin, capture_output=True, timeout=20)


def keygen(who, mcp=False):
    if not NAME.match(who):
        raise BatonError("agent names are lowercase letters, digits, - and _ (max 32)")
    os.makedirs(keys_dir(), mode=0o700, exist_ok=True)
    kp = os.path.join(keys_dir(), who + (".mcp" if mcp else ""))  # never the legacy store
    ns = MCP_NAMESPACE if mcp else NAMESPACE
    existing = key_path(who, mcp)  # includes a pre-1.14 key in ~/.baton/keys (Mira, #57)
    if os.path.exists(existing):
        raise BatonError(f"{existing} already exists; refusing to overwrite a signing key "
                         "(a second key for the same name would also be trusted)")
    r = _ssh_keygen(["-q", "-t", "ed25519", "-N", "", "-C", f"{who}@{ns}", "-f", kp])
    if r.returncode:
        raise BatonError("ssh-keygen failed: " + r.stderr.decode().strip())
    pub = open(kp + ".pub", encoding="utf-8").read().strip()
    if verifier(load()).charter is not None:
        return kp  # #25: membership lives on the ledger; the owner admits this key
    os.makedirs(home(), exist_ok=True)
    with open(signers_path(), "a", encoding="utf-8") as f:
        f.write(f'{who} namespaces="{ns}" {pub}\n')
    return kp


def sign(who, digest, mcp=False):
    kp = key_path(who, mcp)
    if not os.path.exists(kp):
        return None
    with tempfile.TemporaryDirectory() as d:
        msg = os.path.join(d, "m")
        with open(msg, "w") as f:
            f.write(digest)
        cert = kp + "-cert.pub"  # an org CA's certificate for this key (#25), if issued
        r = _ssh_keygen(["-Y", "sign", "-f", cert if os.path.exists(cert) else kp,
                         "-n", MCP_NAMESPACE if mcp else NAMESPACE, msg])
        if r.returncode:
            raise BatonError("signing failed: " + r.stderr.decode().strip())
        return open(msg + ".sig", encoding="utf-8").read()


def check_sig(entry, signers=None, verify_time=None):
    """True/False for a signed entry; None if unsigned. ``signers``: an allowed_signers file
    (default: the one beside the ledger; a chartered ledger passes its own, see Verifier)."""
    signers = signers or signers_path()
    sig = entry.get("sig")
    if not sig:
        return None
    if not os.path.exists(signers):
        return False
    with tempfile.TemporaryDirectory() as d:
        sp = os.path.join(d, "s")
        with open(sp, "w") as f:
            f.write(sig)
        at = ["-O", f"verify-time={verify_time}"] if verify_time else []
        r = _ssh_keygen(["-Y", "verify", "-f", signers, "-I", entry["from"]] + at + [
                         "-n", entry_namespace(entry), "-s", sp],
                        stdin=entry["hash"].encode())
        return r.returncode == 0


# ---------------------------------------------------------------- membership (#25)
def parse_pubkey(text):
    """'ssh-ed25519 AAAA... comment' -> 'ssh-ed25519 AAAA...', or BatonError."""
    parts = (text or "").strip().split()
    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        raise BatonError(f"a member key must be one of {', '.join(KEY_TYPES)} "
                         "('ssh-ed25519 AAAA...', as in a .pub file)")
    try:
        blob = base64.b64decode(parts[1], validate=True)
        n = int.from_bytes(blob[:4], "big")
        ok = blob[4:4 + n].decode() == parts[0]
    except Exception:
        ok = False
    if not ok:
        raise BatonError(f"not a valid {parts[0]} public key")
    return f"{parts[0]} {parts[1]}"


def fingerprint(key):
    blob = base64.b64decode(key.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _member_ok(m, need_key=True):
    if m.get("ns") not in NAMESPACES:
        return f"namespace must be one of {', '.join(NAMESPACES)}"
    if m.get("ca"):
        if not CA_NAME.match(m.get("name", "")):
            return "a CA is admitted for a name pattern like acme-* (lowercase prefix, then -*)"
    elif not NAME.match(m.get("name", "")):
        return "member names are lowercase letters, digits, - and _ (max 32)"
    if need_key or m.get("key"):
        try:
            parse_pubkey(m.get("key"))
        except BatonError as x:
            return str(x)
    return None


def apply_admin(state, e, owner):
    """The membership after admin entry ``e``, or (None, why) if ``e`` may not change it.
    ``state``: {(name, ns): {"key", "ca"}}. Signature checks are the caller's (Verifier)."""
    if e["act"] == "DISSOLVE":
        if not state:
            return None, "there is no charter to dissolve"
        if e.get("members") or e.get("owner"):
            return None, "a DISSOLVE names no members and no owner"
        if e["from"] != owner:
            return None, f"only the owner ({owner}) may dissolve the charter"
        return dict(state), None
    members = e.get("members") or []
    if not members:
        return None, "names no members"
    if state and "owner" in e:
        return None, "this ledger already has a charter; a second one changes nothing"
    new = dict(state)
    for m in members:
        why = _member_ok(m, need_key=e["act"] != "REMOVE")
        if why:
            return None, f"{m.get('name')!r}: {why}"
        k = (m["name"], m["ns"])
        if e["act"] == "ADMIT":
            if k in new and new[k]["key"]:
                return None, f"{m['name']} already has a {m['ns']} key (ROTATE it instead)"
            if m.get("ca"):
                covered = sorted({n for (n, ns_), r in new.items() if not r["ca"]
                                  and fnmatch.fnmatchcase(n, m["name"])} | (
                    {owner} if fnmatch.fnmatchcase(owner, m["name"]) else set()))
                if covered:
                    return None, (f"CA pattern {m['name']} would cover {', '.join(covered)}, "
                                  "already admitted by name; pick a pattern that doesn't")
            new[k] = {"key": parse_pubkey(m["key"]), "ca": bool(m.get("ca"))}
        elif e["act"] == "REMOVE":
            if k not in new or not new[k]["key"]:
                return None, f"{m['name']} has no {m['ns']} key to remove"
            if k == (owner, NAMESPACE):
                return None, "the owner's key can't be removed (rotate it instead)"
            if new[k]["ca"]:
                del new[k]
            else:  # a tombstone: a removed name never falls to a CA pattern
                new[k] = {"key": None, "ca": False}
        else:  # ROTATE
            if k not in new or not new[k]["key"]:
                return None, f"{m['name']} has no {m['ns']} key to rotate"
            if e["from"] not in (owner, m["name"]):
                return None, f"only {m['name']} or the owner may rotate {m['name']}'s key"
            if parse_pubkey(m["key"]) == new[k]["key"]:
                return None, "the new key is the old key"
            new[k] = {"key": parse_pubkey(m["key"]), "ca": new[k]["ca"]}
    if e["act"] in ("ADMIT", "REMOVE") and e["from"] != owner:
        return None, f"only the owner ({owner}) may {e['act'].lower()} members"
    return new, None


def charter_problems(e):
    """Why ``e`` can't be a ledger's charter, or None."""
    if e["act"] != "ADMIT" or not e.get("owner"):
        return "the first membership entry must be a charter: an ADMIT naming the owner"
    if e["from"] != e["owner"]:
        return "the charter is posted by its owner"
    if not any(m.get("name") == e["owner"] and m.get("ns") == NAMESPACE and not m.get("ca")
               for m in e.get("members", [])):
        return "the charter must admit the owner's own baton key"
    return None


def signers_for(state, name, ns):
    """The part of ``state`` that may sign as ``name`` in ``ns``. An explicitly admitted name
    signs only with its own key: no CA line ever covers it (Forge, #61: a CA pattern that
    matched the owner let the CA issue itself an owner certificate). A name without one
    signs only through a CA admitted for a pattern it matches."""
    k = (name, ns)
    if k in state and not state[k]["ca"]:
        return {k: state[k]} if state[k]["key"] else {}
    return {
        (n, s): r for (n, s), r in state.items()
        if s == ns and r["ca"] and fnmatch.fnmatchcase(name, n)}


def signers_text(state):
    lines = []
    for (name, ns), r in sorted(state.items()):
        if not r["key"]:
            continue
        opt = ("cert-authority," if r["ca"] else "") + f'namespaces="{ns}"'
        lines.append(f"{name} {opt} {r['key']}")
    return "\n".join(lines) + "\n"


class Verifier:
    """Signature checks for one ledger. Unchartered: the allowed_signers file, as before.
    Chartered (#25): entry N against the membership recorded by valid admin entries before
    N, so a key added to the file by hand signs nothing, a removed key signs nothing after
    its REMOVE, and past entries stay valid. Entries before the first charter are checked
    against its membership. Invalid admin entries change nothing and are listed in
    ``ignored``; on a chartered ledger an unsigned entry is BAD.

    Eras (#73, GK 14 Dec: every step a two-way door). A valid DISSOLVE by the owner ends a
    charter; entries after it go back to allowed_signers (minus retired keys) until a new
    charter, pinned by this reader, starts the next era. ``charter`` is the charter in force
    now (None after a dissolve), ``past_charter`` the last dissolved one."""

    def __init__(self, entries, assume_pin=None):
        self.assume_pin = assume_pin
        self.rejected = []
        self.entries = entries
        self.eras = []  # {"charter", "owner", "versions": [(seq, state)], "dissolved"}
        self.pinned_now = False
        self.unconfirmed = None
        self.ignored = {}  # seq -> why an admin entry was ignored
        self._tmp = None
        self._good = {}
        self._trusted = self._linked_pins(entries)
        for e in entries:
            if e["act"] not in ADMIN_ACTS:
                continue
            if e.get("via"):  # Forge, #61: an app key never changes membership
                self.ignored[e["seq"]] = "posted by an app (via); membership is CLI-only"
                continue
            cur = self.eras[-1] if self.eras else None
            if cur is None or cur["dissolved"] is not None:
                why = charter_problems(e)
                if why and cur is not None:
                    why = (f"the charter was dissolved at #{cur['dissolved']['seq']}; only a "
                           "new charter changes membership now")
                link = e.get("prev_charter")
                if not why and cur is not None and link != cur["charter"]["hash"]:
                    why = ("a charter after a dissolve must link the dissolved one: "
                           f"prev_charter {cur['charter']['hash']} (Assay, #79)")
                if not why and cur is None and link is not None:
                    why = ("prev_charter names a charter that isn't in force here (pin the "
                           "newest charter, or check the ledger)")
                if not why:
                    new, why = apply_admin({}, e, e["owner"])
                if not why and check_sig(
                        e, self._file(signers_for(new, e["owner"], NAMESPACE))) is not True:
                    why = "not signed by the owner key it admits"
                if not why:
                    why = self._anchor_problem(e)
                if why and self.rejected:
                    # #64: this reader rejected a charter; it and the admin entries that
                    # build on it are not this team's membership, and don't fail verify
                    if self.rejected[-1] is not e:
                        self.rejected.append(e)
                    continue
                if why:
                    self.ignored[e["seq"]] = why
                    continue
                self.eras.append({"charter": e, "owner": e["owner"],
                                  "versions": [(e["seq"], new)], "dissolved": None})
                continue
            new, why = apply_admin(cur["versions"][-1][1], e, cur["owner"])
            if not why and self.check(e) is not True:
                why = "not signed by a key the ledger admitted"
            if why:
                self.ignored[e["seq"]] = why
                continue
            cur["versions"].append((e["seq"], new))
            if e["act"] == "DISSOLVE":
                cur["dissolved"] = e
        last = self.eras[-1] if self.eras else None
        self.dissolved = last["dissolved"] if last else None
        self.charter = last["charter"] if last and not self.dissolved else None
        self.past_charter = last["charter"] if self.dissolved else None
        self.owner = last["owner"] if last else None
        self.state = last["versions"][-1][1] if last else None
        self._versions = last["versions"] if last else []

    def _linked_pins(self, entries):
        """Assay, #79: a charter that starts a new era carries ``prev_charter``, the full hash of
        the dissolved charter before it, signed with the rest of the charter. A pin vouches
        for the entry's whole content, so a reader who pinned the newest charter trusts its
        prev_charter, and that one's, and so on (not ``prev``, the chain link): a joiner pins one hash. Nothing else on the
        ledger can make a charter count."""
        pins = get_pins() | ({self.assume_pin} if self.assume_pin else set())
        charters = {e["hash"]: e for e in entries if e["act"] == "ADMIT" and e.get("owner")}
        trusted, todo = set(pins), [h for h in pins if h in charters]
        while todo:
            pc = charters[todo.pop()].get("prev_charter")
            if isinstance(pc, str) and pc in charters and pc not in trusted:
                trusted.add(pc)
                todo.append(pc)
        return trusted

    def _anchor_problem(self, e):
        """Assay, #61: a charter vouches for itself, and a charter signed by a key already in
        allowed_signers still lets that one member make itself owner and remap others'
        keys. So a charter is in force for a reader only if that reader pinned its hash,
        received from the owner out of band. Unpinned, the ledger keeps the old rules.
        A reader keeps every charter it pinned (#73), one per era."""
        pins = get_pins() | ({self.assume_pin} if self.assume_pin else set())
        if e["hash"] in self._trusted:
            return None
        if e["hash"] in rejected_charters():  # Hallmark, #64: "not ours"
            self.rejected.append(e)
            return "rejected by this reader ('baton pin --reject')"
        self.unconfirmed = e
        if pins and not self.eras:  # Assay, #79: name every pin, not just the last
            return (f"charter {e['hash'][:16]} is not one this reader pinned "
                    f"({', '.join(sorted(x[:16] for x in pins))})")
        return (f"charter by {e['owner']} is not pinned here: if it is genuine, confirm its "
                f"hash with the owner and run 'baton pin {e['hash']}'")

    def _file(self, state):
        if not state:
            raise BatonError("internal: no signers to check against")
        if self._tmp is None:
            self._tmp = tempfile.TemporaryDirectory()
        key = signers_text(state)
        path = os.path.join(self._tmp.name, hashlib.sha256(key.encode()).hexdigest()[:16])
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as f:
                f.write(key)
        return path

    def era_for(self, seq):
        """(era, mode) that governs entry ``seq``: mode "charter" (the era's membership;
        before the first charter, the first charter's) or "after" (between that era's
        DISSOLVE and the next charter: allowed_signers minus retired keys); None if the
        ledger never had a charter in force here."""
        for i, era in enumerate(self.eras):
            nxt = self.eras[i + 1]["charter"]["seq"] if i + 1 < len(self.eras) else None
            if nxt is None or seq < nxt:
                d = era["dissolved"]
                return era, ("after" if d is not None and seq > d["seq"] else "charter")
        return None

    def state_for(self, seq):
        """The membership that governs entry ``seq`` (before the charter: the charter's)."""
        found = self.era_for(seq)
        if found is None:
            return None
        versions = found[0]["versions"]
        cur = versions[0][1]
        for vseq, st in versions:
            if vseq < seq:
                cur = st
            else:
                break
        return cur

    def check(self, e):
        """Cached per ledger entry (Assay, #75: views call this for every entry). Foreign
        entry objects (drafts, other loads) are checked uncached, by design; entries are
        never mutated after load."""
        seq = e.get("seq")
        if isinstance(seq, int) and 0 < seq <= len(self.entries) and \
                self.entries[seq - 1] is e:
            if seq not in self._good:
                self._good[seq] = self._check(e)
            return self._good[seq]
        return self._check(e)

    def _check(self, e):
        """True/False for a signed entry; None if unsigned (False on a chartered ledger)."""
        found = self.era_for(e["seq"]) if isinstance(e.get("seq"), int) else None
        if found is None:
            return check_sig(e)
        era, mode = found
        if mode == "after":
            if not e.get("sig"):
                return check_sig(e)
            path = self.after_dissolve_file(era)
            return check_sig(e, path) if path else False
        c = era["charter"]
        if e is c:
            return True
        st = self.state_for(e["seq"])
        if not e.get("sig") or not st:
            if st is None:
                return False
            # Hallmark, #61: unsigned history from before the charter stays merely unsigned
            # (verify --strict still fails on it); after the charter, unsigned is BAD.
            return None if e["seq"] < c["seq"] else False
        sub = signers_for(st, e["from"], entry_namespace(e))
        if not sub:
            return False
        if any(r["ca"] for r in sub.values()):
            # Assay, #61: certificates expire, so check one as of the entry's own time. The
            # author sets ts, so a CA-signed entry may not be dated before the entry it
            # follows (5 minutes' slack for clocks): an expired certificate can't backdate.
            prev = self.entries[e["seq"] - 2] if e["seq"] >= 2 else None
            try:
                t = _parse_ts(e["ts"])
                if prev and (_parse_ts(prev["ts"]) - t).total_seconds() > 300:
                    return False
            except (KeyError, ValueError):
                return False
            return check_sig(e, self._file(sub), verify_time=t.strftime("%Y%m%d%H%M%SZ"))
        return check_sig(e, self._file(sub))

    def is_junk(self, e):
        """Hallmark, #62: on a pinned charter, an entry under a name that isn't a member
        when it was appended is junk anyone with write access could add (D16): listed, not
        a failure. A bad signature under a member's name stays BAD: that's a forgery."""
        found = self.era_for(e["seq"])
        if found is None or found[1] == "after" or e["act"] in ADMIN_ACTS \
                or e["seq"] <= found[0]["charter"]["seq"]:
            return False
        st = self.state_for(e["seq"])
        if not st or any(signers_for(st, e["from"], ns) for ns in NAMESPACES):
            return False
        # Assay, #62: a name that was ever admitted (now a tombstone) is not junk: an entry
        # under it after its REMOVE is a forgery or a revoked key at work, so it stays BAD.
        # #73: "ever" spans earlier eras too: a name left out of a new charter is retired.
        upto = self.eras[:self.eras.index(found[0]) + 1]
        return not any(n == e["from"] for era in upto for _, s in era["versions"]
                       for (n, _) in s)

    def after_dissolve(self, e):
        found = self.era_for(e["seq"])
        return found is not None and found[1] == "after"

    def after_dissolve_file(self, era=None):
        """The allowed_signers that decides after an era's DISSOLVE, or None if nobody may
        sign. This reader's file, line for line (options such as valid-before kept), minus
        every line for a key any charter up to that one retired (Hallmark, #71): another
        host's file was derived before the dissolve and lists every key ever admitted, so a
        REMOVEd or ROTATEd-away (perhaps leaked) key must not sign again. A file that exists
        decides alone, even if it's empty. A reader with no file (a joiner on another host)
        uses the members at the dissolve."""
        era = era or self.eras[-1]
        if era.get("_after") is None:
            final = era["versions"][-1][1]
            live = {r["key"] for r in final.values() if r["key"]}
            upto = self.eras[:self.eras.index(era) + 1]
            retired = {r["key"] for x in upto for _, st in x["versions"] for r in st.values()
                       if r["key"] and r["key"] not in live}
            if not os.path.exists(signers_path()):
                members = {k: r for k, r in final.items() if r["key"]}
                era["_after"] = self._file(members) if members else ""
                return era["_after"] or None
            kept = []
            with open(signers_path(), encoding="utf-8") as f:
                for line in f:
                    t = line.strip()
                    if not t or t.startswith("#"):
                        continue
                    if set(t.split()) & {k.split()[-1] for k in retired}:
                        continue
                    kept.append(t)
            if not kept:
                era["_after"] = ""
                return None
            if self._tmp is None:
                self._tmp = tempfile.TemporaryDirectory()
            path = os.path.join(self._tmp.name, f"after-dissolve-{era['charter']['seq']}")
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(kept) + "\n")
            era["_after"] = path
        return era["_after"] or None

    def members(self, at=None):
        return self.state if at is None else self.state_for(at + 1)

    def names(self):
        """Names that can sign now (CA patterns included), or None if unchartered."""
        if self.charter is None:
            return None
        return {n for (n, ns), r in self.state.items() if r["key"]}

    def can_sign(self, name, ns):
        if self.charter is None:
            return True
        return bool(signers_for(self.state, name, ns))


_VERIFIERS = {}


def verifier(entries):
    """A Verifier for this exact ledger state, built once per (length, head)."""
    try:  # Assay, #71: after a dissolve the file is the root again, so an edit counts
        st = os.stat(signers_path())
        sig_file = (st.st_mtime_ns, st.st_size)
    except OSError:
        sig_file = None
    k = (os.path.realpath(home()), tuple(_pin_lines()), sig_file,
         hashlib.sha256("".join(entry_hash(e) for e in entries).encode()).hexdigest())
    if k not in _VERIFIERS:
        _VERIFIERS.clear()
        _VERIFIERS[k] = Verifier(entries)
    return _VERIFIERS[k]


_JUNK = {}


def junk_seqs(entries):
    """Hallmark, #62: seqs of entries under names that have never been members of the
    pinned charter. Cheap (no signature checks), computed once per ledger state, so every
    view can mark them and the work lists can leave them out."""
    if not entries:
        return frozenset()
    k = (id(entries), len(entries), entries[-1].get("hash"))
    if k not in _JUNK:
        _JUNK.clear()
        v = verifier(entries)
        _JUNK[k] = frozenset(e["seq"] for e in entries if v.is_junk(e))
    return _JUNK[k]


def signature_report(entries):
    """(bad, unsigned, verifier) for every entry: what verify prints."""
    v = verifier(entries)
    bad, unsigned = [], []
    v.junk = []
    for e in entries:
        ok = v.check(e)
        if ok is None:
            unsigned.append(e["seq"])
        elif not ok:
            if v.is_junk(e):
                v.junk.append(e["seq"])
            else:
                bad.append(e["seq"])
    return bad, unsigned, v


def rejected_path():
    return os.path.join(witness_dir(), ledger_id(), "rejected-charters")


def rejected_charters():
    try:
        with open(rejected_path(), encoding="utf-8") as f:
            return {x.strip() for x in f if x.strip()}
    except FileNotFoundError:
        return set()


def reject_charter(h):
    if not re.match(r"^[0-9a-f]{64}$", h or ""):
        raise BatonError("give the charter entry's full 64-hex hash")
    os.makedirs(os.path.dirname(rejected_path()), exist_ok=True)
    with open(rejected_path(), "a", encoding="utf-8") as f:
        f.write(h + "\n")


def pin_path():
    return os.path.join(witness_dir(), ledger_id(), "charter")


def _pin_lines():
    try:
        with open(pin_path(), encoding="utf-8") as f:
            return [x.strip() for x in f if x.strip()]
    except FileNotFoundError:
        return []


def get_pin():
    """The charter this reader pinned last, or None."""
    lines = _pin_lines()
    return lines[-1] if lines else None


def get_pins():
    """Every charter this reader pinned: one per era after a re-charter (#73)."""
    return set(_pin_lines())


def forget_pin(h):
    """Drop one pin (#73: pins accumulate, so a mistaken one must be removable)."""
    lines = _pin_lines()
    if h not in lines:
        raise BatonError(f"{h[:16]} is not pinned here ({pin_path()})")
    lines.remove(h)
    tmp = pin_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join(x + "\n" for x in lines))
    os.replace(tmp, pin_path())


def set_pin(h):
    """Record a charter hash this reader trusts, outside the ledger directory (#25). Earlier
    pins are kept (#73): after a DISSOLVE and a new charter, history in each era still
    checks against the charter of its era."""
    if not re.match(r"^[0-9a-f]{64}$", h or ""):
        raise BatonError("a charter pin is the charter entry's full 64-hex hash")
    os.makedirs(os.path.dirname(pin_path()), exist_ok=True)
    lines = [x for x in _pin_lines() if x != h] + [h]
    tmp = pin_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, pin_path())


def pin_error(v):
    """Why this ledger's charter can't be trusted here, or None. Nothing is ever pinned
    implicitly: an unpinned charter simply isn't in force (Verifier.unconfirmed)."""
    pins = _pin_lines()
    if not pins:
        return None
    if not v.eras:
        return f"this reader pinned charter {pins[-1][:16]}, but the ledger has no valid charter"
    # #73: pins accumulate, one per era. Every pin must be a charter in force here, so a
    # wrong or stale pin (another ledger, a rewrite) still fails verify, as it did before.
    valid = {era["charter"]["hash"] for era in v.eras}
    here = {e["hash"]: e for e in v.entries}
    for h in pins:
        if h in valid:
            continue
        if h in here:  # Mira, #79: this ledger has it, but it isn't a charter in force
            why = v.ignored.get(here[h]["seq"], "it isn't a valid charter")
            return (f"this reader pinned #{here[h]['seq']} ({h[:16]}), which is on this ledger "
                    f"but isn't a charter in force here: {why}. If the pin was a mistake: "
                    f"baton pin --forget {h}")
        return (f"this reader pinned charter {h[:16]}, but this ledger has no entry with that "
                "hash: a different membership root (wrong ledger, or rewritten). If the pin "
                f"was a mistake: baton pin --forget {h}")
    return None


def write_signers(entries):
    """allowed_signers for tools older than 1.15: every key the ledger ever admitted, so they
    still verify history. They can't see a REMOVE; only 1.15+ readers enforce it."""
    v = verifier(entries)
    if v.dissolved is not None:
        # the file is the trust root again: the members at the dissolve, and no removed key
        tmp = signers_path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(f"# charter dissolved at #{v.dissolved['seq']}: this file is the trust "
                    "root again; members at the dissolve follow\n" + signers_text(v.state))
        os.replace(tmp, signers_path())
        return
    if v.charter is None:
        return
    seen, lines = set(), []
    for _, st in [x for era in v.eras for x in era["versions"]]:
        for line in signers_text(st).splitlines():
            if line not in seen:
                seen.add(line)
                lines.append(line)
    tmp = signers_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("# derived from the ledger's ADMIT/REMOVE/ROTATE entries; edits are ignored "
                "by baton 1.15+\n" + "\n".join(lines) + "\n")
    os.replace(tmp, signers_path())


# ---------------------------------------------------------------- ledger io
def load():
    if not os.path.exists(ledger_path()):
        return []
    out = []
    with open(ledger_path(), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def seal(entry, prev, require_sig=False):
    """Give ``entry`` its place after ``prev`` (an entry, or None for the first): seq, prev,
    hash, and a signature when the author has a key."""
    entry["seq"] = (prev["seq"] + 1) if prev else 1
    entry["prev"] = prev["hash"] if prev else GENESIS
    entry.pop("sig", None)
    entry["hash"] = entry_hash(entry)
    mcp = entry.get("via") == "mcp"
    sig = sign(entry["from"], entry["hash"], mcp=mcp)
    if sig:
        entry["sig"] = sig
    elif mcp:
        raise BatonError(f"no app key for {entry['from']} (run: baton keygen --mcp "
                         f"--as {entry['from']}); an app entry is never unsigned")
    elif require_sig:
        raise BatonError(f"no signing key for {entry['from']} (run: baton keygen "
                         f"--as {entry['from']}) and BATON_REQUIRE_SIG is set")
    return entry


def remote_path():
    """$BATON_HOME/remote.json: where this ledger's sequencer is (D3), if it has one."""
    return os.path.join(home(), "remote.json")


def append(entry, require_sig=False):
    """Assign seq/prev/hash (and sig) under an exclusive lock and append. With a remote
    sequencer configured, the append is a compare-and-swap there (baton_net)."""
    if os.path.exists(remote_path()):
        import baton_net
        return witness_own_post(baton_net.remote_append(entry, require_sig))
    os.makedirs(home(), exist_ok=True)
    with open(ledger_path(), "a+", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            f.seek(0)
            last = None
            for line in f:
                if line.strip():
                    last = line
            seal(entry, json.loads(last) if last else None, require_sig)
            f.seek(0, os.SEEK_END)
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
    witness_own_post(entry)
    return entry


def verify_chain(entries):
    prev = GENESIS
    for i, e in enumerate(entries, 1):
        if e.get("seq") != i:
            return f"seq gap at line {i}: seq={e.get('seq')}"
        if e.get("prev") != prev:
            return f"broken chain at seq {i}: prev does not match seq {i - 1}"
        if entry_hash(e) != e.get("hash"):
            return f"hash mismatch at seq {i}: entry was edited"
        prev = e["hash"]
    return None


# ---------------------------------------------------------------- validation
#: The only acts that mark work: putting it up for approval (REQUEST) or reporting it
#: done (DONE). A GO by the author of one of these approves its own work (#14). Other
#: acts are not work: a verifier may reverse its own NOGO, or post review notes as an
#: INFORM naming the SHA before it approves. Work announced only as an INFORM is NOT
#: covered, so builders post each head for review as a REQUEST. A DONE that answers
#: ANOTHER agent's REQUEST naming the same SHA is a review result, not work (#29).
WORK_ACTS = {"REQUEST", "DONE"}


def _is_work(x, by, entries):
    """Whether entry ``x`` marks work by ``by`` (#14), not a review of someone else's (#29)."""
    if x["act"] not in WORK_ACTS or x["from"] != by:
        return False
    sha = (x.get("ref") or {}).get("sha")
    if x["act"] == "DONE" and sha:
        asked = next((y for y in entries if y["seq"] == x.get("re")), None)
        # Only a REQUEST asks for review: a DONE answering an INFORM or ACK stays work, or
        # anyone could launder work as a "review". (asked["from"] != by is masked by the
        # same-SHA scan, since your own REQUEST naming the SHA is work, but states intent.)
        if (asked and asked["act"] == "REQUEST" and asked["from"] != by
                and (asked.get("ref") or {}).get("sha") == sha):
            return False
    return True


def self_approval(e, entries):
    """Why GO ``e`` approves its own author's work, or None (#14).

    The work is the entry the GO answers (--re) and any earlier entry naming the same
    commit SHA, when that entry is a REQUEST or DONE. The author of a REQUEST counts as
    the work's author, so a GO on your own "please build X" is refused too.
    """
    if e["act"] != "GO":
        return None
    who, sha = e["from"], (e.get("ref") or {}).get("sha")
    target = next((x for x in entries if x["seq"] == e.get("re")), None)
    if target and _is_work(target, who, entries):
        return f"it answers #{target['seq']}, a {target['act']} by {who}"
    for x in entries:
        if (_is_work(x, who, entries) and sha
                and (x.get("ref") or {}).get("sha") == sha and x["seq"] < e.get("seq", 1 << 62)):
            return f"#{x['seq']}, a {x['act']} by {who}, names the same SHA"
    return None


def registered_agents():
    """Names with a key in allowed_signers (OpenSSH principals field, comma list)."""
    if not os.path.exists(signers_path()):
        return None
    names = set()
    with open(signers_path(), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                names.update(n for n in line.split()[0].split(",") if n)
    return names


def check_recipients(to, entries):
    """#47: refuse a --to name nobody can answer as. Known = a registered key, or a name
    already on the ledger as a sender or recipient (a human owner like 'gk' has no key but
    is addressed routinely; a name admitted once with --allow-unregistered stays admitted).
    A ledger with no allowed_signers file is unsigned: there is nothing to check against."""
    v = verifier(entries)
    reg = registered_agents() if v.charter is None else v.names()
    if reg is None:
        return
    patterns = {n for n in reg if n.endswith("-*")}
    reg = reg - patterns
    known = set(reg)
    for x in entries:
        known.add(x.get("from", ""))
        known.update(x.get("to", []))
    known.discard("*")
    for t in to:
        if t == "*" or t in known or any(fnmatch.fnmatchcase(t, p) for p in patterns):
            continue
        near = difflib.get_close_matches(t, sorted(known), n=1, cutoff=0.6)
        hint = f"; did you mean {near[0]!r}?" if near else ""
        raise BatonError(f"--to {t!r} is not a registered agent and has never posted or been "
                         f"addressed on this ledger{hint} (registered: "
                         f"{', '.join(sorted(reg)) or 'none'}). If {t!r} is new, pass "
                         "--allow-unregistered")


def validate(e, entries):
    act = e["act"]
    if act not in ACTS:
        raise BatonError(f"unknown act {act}; one of {', '.join(ACTS)}")
    if not NAME.match(e["from"]):
        raise BatonError("--as must be a lowercase agent name")
    if not e["to"]:
        raise BatonError("--to needs at least one agent, or *")
    if "via" in e and e["via"] != "mcp":
        raise BatonError("via, if present, must be \"mcp\"")
    if e.get("via") == "mcp" and act not in MCP_ACTS:
        raise BatonError(f"an app may not post {act}: apps post only "
                         f"{', '.join(sorted(MCP_ACTS))}; {act} stays on the CLI")
    if act in ADMIN_ACTS or "members" in e or "owner" in e:
        admin_problems(e, entries)
    needs_re, needs_text = ACTS[act]
    if needs_re and not e.get("re"):
        raise BatonError(f"{act} must reply to an entry (--re SEQ)")
    if e.get("re") and not any(x["seq"] == e["re"] for x in entries):
        raise BatonError(f"--re {e['re']} does not exist")
    if "dispute" in e and act != "CORRECT":
        raise BatonError("--dispute is only for a CORRECT")
    if act == "CORRECT":  # #17: a correction names exactly the entry it corrects
        target = next(x for x in entries if x["seq"] == e["re"])
        given = e.get("re_hash")
        if given is not None and (not isinstance(given, str) or len(given) < 16
                                  or not target.get("hash", "").startswith(given)):
            raise BatonError(f"--re-hash {str(given)[:16]} is not #{e['re']} of this ledger "
                             f"(its hash is {target.get('hash', '')[:16]}): the entry you mean "
                             "is in another ledger, or this one was rewritten")
        e["re_hash"] = target["hash"]
        if "dispute" in e and e["dispute"] is not True:
            raise BatonError("dispute, if present, must be true")
        if not str(e.get("text") or "").strip():
            raise BatonError("CORRECT needs --text that says what was wrong")
    # #49: a FINDING whose --result already says it all needs no --text.
    if needs_text and not e.get("text") and not (act == "FINDING" and ev_result(e)):
        raise BatonError(f"{act} needs --text" + (" (or --result)" if act == "FINDING" else ""))
    ref, ev = e.get("ref", {}), e.get("evidence", {})
    if act in ("GO", "NOGO"):
        if not SHA40.match(ref.get("sha", "")):
            raise BatonError(f"{act} binds to an exact commit: --sha must be the full 40-hex SHA")
        if ref.get("pipeline") and ref.get("exception"):
            raise BatonError(f"{act} takes --pipeline or --exception, not both")
        if "base" in ref and not SHA40.match(ref["base"]):
            raise BatonError("--base must be the full 40-hex SHA the reviewed diff starts from")
        if not ref.get("pipeline") and not ref.get("exception"):
            raise BatonError(f"{act} needs --pipeline (the CI run on that exact SHA), or "
                             "--exception (where the owner granted one) with --result")
        if ref.get("exception"):
            m = SEQREF.match(ref["exception"])
            if m and not any(x["seq"] == int(m.group(1)) for x in entries):
                raise BatonError(f"--exception {ref['exception']} does not exist")
            if not ev.get("result"):
                raise BatonError(
                    f"{act} with --exception needs --result: the evidence that replaced CI "
                    "(what ran, on which SHA, and its pass count)")
    by = {x["seq"]: x for x in entries}
    for flag, items in (("--carried", ev.get("carried", [])),
                        ("--unavailable", ev.get("unavailable", [])),
                        ("--abandon", ev.get("abandoned", []))):
        for c in items:
            src = by.get(c["from"])
            if not src:
                raise BatonError(f"{flag} {c['from']}.{c['k']}: entry #{c['from']} does not "
                                 "exist")
            if not 1 <= c["k"] <= len(claims(src)):
                raise BatonError(f"{flag} {c['from']}.{c['k']}: #{c['from']} has "
                                 f"{len(claims(src))} claim(s) (its checked items, then carried)")
    for c in ev.get("abandoned", []):
        role = abandon_role(e["from"], e["to"], c, entries)
        if c.setdefault("role", role) != role:
            raise BatonError(f"--abandon {c['from']}.{c['k']}: role is derived ({role}), "
                             f"not {c['role']}")
    pr = e.get("principal")
    if pr is not None:
        if not NAME.match(pr.get("name", "")) or not NAME.match(pr.get("heard_by", "")):
            raise BatonError("--principal and --heard-by must be lowercase names")
        if not pr.get("said"):
            raise BatonError("--principal needs --principal-said: the verbatim words")
    for n in e.get("blocked_on", []):
        if not NAME.match(n):
            raise BatonError(f"--blocked-on {n!r}: give lowercase names (or - to clear)")
    nd = e.get("needs")
    if nd is not None:
        if act != "REQUEST":
            raise BatonError(f"--needs is for a REQUEST, not {act}")
        apr = nd.get("approvers") or []
        if not apr or len(set(apr)) != len(apr) or not all(NAME.match(x) for x in apr):
            raise BatonError("--approvers: distinct lowercase names, comma-separated")
        if not isinstance(nd.get("n"), int) or not 1 <= nd["n"] <= len(apr):
            raise BatonError(f"--needs must be 1..{len(apr)} (the number of --approvers)")
        if e["from"] in apr:
            raise BatonError("the requester can't be one of its own approvers")
        if not SHA40.match((e.get("ref") or {}).get("sha", "")):
            raise BatonError("a joint approval binds to an exact commit: give --sha")
    if act == "ANNOUNCE":
        card_problems(e)
    elif "card" in e:
        raise BatonError("a card belongs on ANNOUNCE ('baton announce')")
    if act == "ESCALATE":
        if len(e["to"]) != 1 or e["to"][0] == "*" or e["to"][0] == e["from"]:
            raise BatonError("ESCALATE goes --to exactly one named person, not yourself or *")
        if not TRIGGER.match(e.get("trigger") or ""):
            raise BatonError("ESCALATE needs --trigger: why a human must decide, e.g. "
                             + ", ".join(TRIGGERS))
    elif "trigger" in e:
        raise BatonError("--trigger is for ESCALATE")
    if act == "OBSERVED":
        by = {x["seq"]: x for x in entries}
        done = by.get(e.get("re"))
        if not done or done["act"] != "DONE" or not done.get("external"):
            raise BatonError("OBSERVED answers an external DONE: one posted with --artifact "
                             "since 1.20.0 (the external thing it changed)")
        if done["from"] == e["from"]:
            raise BatonError(f"#{done['seq']} is {e['from']}'s own DONE: an observation must "
                             "come from someone else (D12)")
        if e.get("outcome") not in OUTCOMES:
            raise BatonError("OBSERVED needs --outcome: " + ", ".join(OUTCOMES))
        if not (e.get("ref") or {}).get("artifact"):
            raise BatonError("OBSERVED needs --artifact: the URL or path you actually read back")
    elif "outcome" in e:
        raise BatonError("--outcome is for OBSERVED")
    rb = e.get("readback")
    if rb is not None:
        by = {x["seq"]: x for x in entries}
        req = by.get(e.get("re"))
        if act != "ACK" or not req or req["act"] != "REQUEST":
            raise BatonError("a read-back (--acceptance/--boundary/--forbids/--could-not-read) "
                             "goes on an ACK of a REQUEST (#22)")
        if not rb.get("could_not_read") and (not rb.get("acceptance") or
                                             not rb.get("boundary")):
            raise BatonError("a read-back restates the acceptance test (--acceptance) and one "
                             "boundary (--boundary), or says --could-not-read \"<why>\"; "
                             "--forbids is optional (#22)")
        if rb.get("digest") and not DIGEST.match(rb["digest"]):
            raise BatonError("--read-digest must be lowercase sha256:<64 hex> or sha512:<128 hex>")
    if e.get("wants_readback") and act != "REQUEST":
        raise BatonError("--readback is for a REQUEST")
    if e.get("external") and not (act == "DONE" and (e.get("ref") or {}).get("artifact")):
        raise BatonError("external is set on a DONE that names an --artifact")
    if e.get("conditions") and act not in VERDICTS:
        raise BatonError(f"--conditions is for GO and NOGO, not {act}")
    if "severity" in e:
        if act not in SEVERITY_ACTS:
            raise BatonError(f"--severity is for {' and '.join(sorted(SEVERITY_ACTS))}, "
                             f"not {act}")
        if e["severity"] not in SEVERITIES:
            raise BatonError(f"--severity must be one of {', '.join(SEVERITIES)} (P0 worst)")
    if ref.get("digest") and not DIGEST.match(ref["digest"]):
        raise BatonError("--digest must be lowercase sha256:<64 hex> or sha512:<128 hex>")
    if act in ("GO", "FINDING"):
        if not ev.get("checked") or not ev.get("not_checked"):
            raise BatonError(
                f"{act} must state scope: at least one --checked AND one --not-checked "
                "(a verification claim without its limits is not accepted)")
    why = self_approval(e, entries)
    if why:
        raise BatonError(
            f"a GO must come from someone other than the author of the work it approves: "
            f"{why}. Ask another agent to verify. (Nothing is written for a refused post; "
            "'baton verify' lists self-approved GOs already on a ledger.)")
    if act == "FINDING" and not (ref.get("ticket") or ev.get("result")):
        raise BatonError("FINDING needs --ticket or --result")
    if act == "COUNT" and not ev.get("result"):
        raise BatonError("COUNT needs --result")


def admin_problems(e, entries):
    """#25: refuse a membership entry the ledger would ignore (a post-time courtesy; every
    reader re-checks through Verifier, since the store may be dumb, D16b)."""
    if e["act"] not in ADMIN_ACTS:
        raise BatonError(f"members and owner belong on ADMIT, REMOVE or ROTATE, not {e['act']}")
    v = verifier(entries)
    if v.dissolved is not None and not e.get("owner"):
        raise BatonError(f"{e['act']} refused: the charter was dissolved at "
                         f"#{v.dissolved['seq']}. Members are whoever is in {signers_path()} "
                         "again; 'baton charter' starts a new era (#73)")
    if v.charter is None:
        why = charter_problems(e)
        if not why:
            why = apply_admin({}, e, e["owner"])[1]
    else:
        if e.get("owner"):
            why = f"this ledger already has a charter (#{v.charter['seq']}, owner {v.owner})"
        else:
            why = apply_admin(v.state, e, v.owner)[1]
    if why:
        raise BatonError(f"{e['act']} refused: {why}")


def membership_gate(e, entries):
    """On a chartered ledger, refuse a post its author can't sign as a member (#25)."""
    v = verifier(entries)
    if v.charter is None and v.rejected and os.path.exists(remote_path()):
        # Hallmark, #62: rejecting a shared remote's charter means "not my team's ledger"
        raise BatonError(f"you rejected this remote's charter (#{v.rejected[0]['seq']}): it "
                         "isn't your team's ledger, so don't post to it. Point 'baton remote "
                         "set' at your own. Nothing was written")
    if v.charter is None and v.unconfirmed is not None and e["act"] not in ADMIN_ACTS:
        # Hallmark, #62: a joiner posting before it pinned would land an entry that turns
        # BAD for everyone once membership is in force, and a shared ledger can't drop it.
        # Refuse exactly the posts that would be BAD under that charter if it were pinned.
        u = v.unconfirmed
        w = Verifier(entries, assume_pin=u["hash"])
        ns = MCP_NAMESPACE if e.get("via") == "mcp" else NAMESPACE
        if w.charter is not None and w.can_sign(e["from"], ns) and \
                not dry_run_signature(e["from"], ns, w):
            return
        raise BatonError(f"this ledger has a charter (#{u['seq']}, owner {u['owner']}) that "
                         "isn't pinned here. Get its hash from the owner and run 'baton pin "
                         f"<hash>' (it should be {u['hash'][:16]}...), and ask to be "
                         "admitted. Nothing was written")
    if v.charter is None:
        return
    ns = MCP_NAMESPACE if e.get("via") == "mcp" else NAMESPACE
    if not v.can_sign(e["from"], ns):
        raise BatonError(f"{e['from']} is not a member of this ledger ({ns} key): ask the "
                         f"owner ({v.owner}) to run 'baton admit --name {e['from']} --key "
                         "<their .pub>'. Nothing was written")
    if not os.path.exists(key_path(e["from"], ns == MCP_NAMESPACE)):
        raise BatonError(f"no signing key for {e['from']} here; a chartered ledger accepts "
                         "only signed entries. Nothing was written")
    why = local_key_problem(e["from"], ns, v) or dry_run_signature(e["from"], ns, v)
    if why:
        raise BatonError(why + ". Nothing was written")


def dry_run_signature(name, ns, v):
    """Mercator, #61: sign a throwaway message with the local key (or its certificate) and
    check it against what the ledger lets ``name`` sign with, so a post that would verify
    BAD (a certificate for another name, an expired one) is refused before it is written."""
    sub = signers_for(v.state, name, ns)
    if not sub:
        return f"{name} has no key on this ledger"
    probe = "baton membership check " + hashlib.sha256(os.urandom(16)).hexdigest()
    sig = sign(name, probe, mcp=ns == MCP_NAMESPACE)
    if not sig:
        return f"no signing key for {name} here"
    if check_sig({"from": name, "hash": probe, "sig": sig,
                  **({"via": "mcp"} if ns == MCP_NAMESPACE else {})}, v._file(sub)):
        return None
    return (f"{name}'s local key" + (" and certificate" if os.path.exists(
        key_path(name, ns == MCP_NAMESPACE) + "-cert.pub") else "")
            + " don't verify as the member the ledger has for that name (wrong certificate "
            "principal, an expired certificate, or a retired key): anything it signed would "
            "verify BAD")


def local_key_problem(name, ns, v):
    """Mira, #61: the local key isn't the one the ledger has for (name, ns), so anything it
    signs would verify BAD. Usually a rotation that posted but didn't finish swapping files."""
    if v.charter is None or not (v.state.get((name, ns)) or {}).get("key") \
            or v.state[(name, ns)]["ca"]:
        return None  # unchartered, or signing through an org CA's certificate
    kp = key_path(name, ns == MCP_NAMESPACE)
    try:
        mine = parse_pubkey(open(kp + ".pub", encoding="utf-8").read())
    except (OSError, BatonError):
        return f"can't read {kp}.pub to check it against the ledger's key for {name}"
    want = v.state[(name, ns)]["key"]
    if mine == want:
        return None
    nxt = next_key_path(name, ns == MCP_NAMESPACE) + ".pub"
    if os.path.exists(nxt) and parse_pubkey(open(nxt, encoding="utf-8").read()) == want:
        return (f"the ledger already has {name}'s rotated key ({fingerprint(want)}) but this "
                f"machine still signs with the old one: run 'baton rotate --as {name}"
                + (" --mcp" if ns == MCP_NAMESPACE else "") + "' to finish the swap")
    return (f"{kp} ({fingerprint(mine)}) is not the key this ledger has for {name} "
            f"({fingerprint(want)}): anything it signed would verify BAD")


def ev_result(e):
    return (e.get("evidence") or {}).get("result")


# ---------------------------------------------------------------- guardrail (monitor only)
def guard(text):
    """Screen the text with a content guardrail. Never blocks the post: the verdict is recorded.

    Either BATON_GUARD_CMD (a command that reads text on stdin and prints JSON with at least
    {"action": ...}), or BATON_GUARD_URL + BATON_GUARD_KEY (an HTTP endpoint shaped like
    POST /api/v1/guardrails/check). With neither set, entries are recorded as unchecked.
    """
    t0 = time.time()
    cmd = os.environ.get("BATON_GUARD_CMD")
    url, key = os.environ.get("BATON_GUARD_URL"), os.environ.get("BATON_GUARD_KEY")
    try:
        if cmd:
            r = subprocess.run(shlex.split(cmd), input=text.encode(), capture_output=True,
                               timeout=30)
            v = json.loads(r.stdout.decode() or "{}")
        elif url and key:
            req = urllib.request.Request(
                url.rstrip("/") + "/api/v1/guardrails/check",
                data=json.dumps({"input_text": text}).encode(),
                headers={"X-Api-Key": key, "content-type": "application/json"}, method="POST")
            res = json.loads(urllib.request.urlopen(req, timeout=20).read())
            v = res.get("input_result") or {}
            v = {"action": v.get("action"), "rails": v.get("rails_triggered") or [],
                 "unavailable": v.get("semantic_unavailable_reason")
                 or (v.get("semantic_unavailable") and "semantic_unavailable")}
        else:
            return {"action": "unchecked", "why": "no guard configured"}
    except Exception as exc:  # the ledger must not depend on the guard being up
        return {"action": "unchecked", "why": type(exc).__name__}
    out = {"action": v.get("action"), "rails": v.get("rails") or [],
           "ms": int((time.time() - t0) * 1000)}
    if v.get("unavailable"):
        # The guardrail could not actually judge the text (e.g. its model provider was
        # down) and failed closed. That's an outage, not a verdict on the message.
        out["unavailable"] = v["unavailable"]
    return out


def flagged(g):
    """A real would-have-blocked verdict, not a could-not-check."""
    return bool(g) and g.get("action") in FLAGGED and not g.get("unavailable")


# ---------------------------------------------------------------- views
def addressed_to(e, who):
    return "*" in e["to"] or who in e["to"]


class Superseded(dict):
    """``{corrected seq: seq of its latest CORRECT}``, plus ``.states``: each corrected
    original's correction state (#17), from ``correction_states``."""
    states = {}


def superseded(entries):
    sup = Superseded((e["re"], e["seq"]) for e in entries if e["act"] == "CORRECT")
    sup.states = correction_states(entries)
    return sup


def correction_states(entries):
    """#17: ``{original seq: state}`` for every entry that has been CORRECTed, where an
    original is the first non-CORRECT entry at the root of a correction chain.

    A dispute is explicit (Assay #5876): only a CORRECT posted with ``--dispute``
    (``"dispute": true``) opens one. A plain CORRECT concurs: on a real ledger the common
    pattern is B correcting A's entry and A conceding with a CORRECT of its own, and reading
    that as a dispute mislabelled every one of them.

    - ``("corrected", c)``: c is the standing correction. A later plain CORRECT of the
      original, by anyone, becomes the standing one.
    - ``("disputed", a, b)``: b, posted with --dispute by another agent, CORRECTed the
      original while a's correction stood, or CORRECTed a's correction itself. An author
      CORRECTing their own correction is a withdrawal or amendment (D10), never a dispute.
    - ``("settled", n)``: while disputed, a CORRECT of the original by an agent who wrote
      neither side. After that, n is the standing correction and the same rules apply.
    Only the record's shape is judged here; who may act on what (members, signatures)
    stays with each consumer, e.g. check-go drops non-member junk first."""
    by = {e["seq"]: e for e in entries}
    states = {}
    for c in entries:
        if c["act"] != "CORRECT" or c.get("re") not in by:
            continue
        disputes = c.get("dispute") is True
        t = by[c["re"]]
        root = t
        while root["act"] == "CORRECT" and root.get("re") in by:
            root = by[root["re"]]
        r, st = root["seq"], states.get(root["seq"])
        if root["act"] == "CORRECT":
            continue  # a chain of CORRECTs with no original: nothing to show it on
        if t["act"] == "CORRECT":  # a correction of a correction
            if disputes and c["from"] != t["from"] and (st is None or st[0] != "disputed"):
                states[r] = ("disputed", t["seq"], c["seq"])
            continue
        if st is None:
            states[r] = ("corrected", c["seq"])
        elif st[0] in ("corrected", "settled"):
            same = by[st[1]]["from"] == c["from"]
            if disputes and not same:
                states[r] = ("disputed", st[1], c["seq"])
            else:
                states[r] = (st[0] if same else "corrected", c["seq"])
        elif c["from"] not in (by[st[1]]["from"], by[st[2]]["from"]):
            states[r] = ("settled", c["seq"])
    return states


def correction_tag(seq, sup):
    st = getattr(sup, "states", {}).get(seq)
    if st and st[0] == "disputed":
        return f"  [DISPUTED: #{st[1]} vs #{st[2]}]"
    if st and st[0] == "settled":
        return f"  [SETTLED by #{st[1]}]"
    return f"  [CORRECTED by #{sup[seq]}]" if seq in sup else ""


# ---------------------------------------------------------------- carried claims (#23)
CLAIM_ID = re.compile(r"^#?(\d+)\.(\d+)$")


def claims(e):
    """Entry e's claims, in a fixed order: its ``checked`` items, then its carried ones.

    Claim ``#N.k`` is the k-th (1-based). Entries are append-only, so an id is never reused
    or renumbered; a correction is a new entry with new ids.
    """
    ev = e.get("evidence", {})
    return ([("checked", c) for c in ev.get("checked", [])]
            + [("carried", c) for c in ev.get("carried", [])])


def claim_path(seq, k, by):
    """The hops from claim #seq.k back to the entry that checked it: [(seq, k), ...]."""
    path, seen = [], set()
    while (seq, k) not in seen:
        seen.add((seq, k))
        path.append((seq, k))
        cl = claims(by[seq]) if seq in by else []
        if not 1 <= k <= len(cl):
            break
        kind, c = cl[k - 1]
        if kind == "checked":
            break
        seq, k = c["from"], c["k"]
    return path


def claim_text(seq, k, entries):
    """The text of claim #seq.k, followed back to the entry that checked it."""
    by = {e["seq"]: e for e in entries}
    rs, rk = claim_path(seq, k, by)[-1]
    cl = claims(by[rs]) if rs in by else []
    return cl[rk - 1][1] if 1 <= rk <= len(cl) and cl[rk - 1][0] == "checked" \
        else "(claim not found)"


def claim_root(seq, k, entries):
    by = {e["seq"]: e for e in entries}
    return claim_path(seq, k, by)[-1]


def relies_on(root, entries):
    """Agents who relied on claim ``root``: carried it or recorded an attempt on it."""
    who = set()
    for e in entries:
        ev = e.get("evidence", {})
        for c in ev.get("carried", []) + ev.get("unavailable", []):
            if claim_root(c["from"], c["k"], entries) == root:
                who.add(e["from"])
    return who


def closes(entries):
    """Signed closes (#23 S3): {root: [(closing entry, item), ...]} in ledger order."""
    out = {}
    for e in entries:
        for a in e.get("evidence", {}).get("abandoned", []):
            out.setdefault(claim_root(a["from"], a["k"], entries), []).append((e, a))
    return out


def withdrawn(root, entries):
    """The author's close of claim ``root``, as (entry, item), or None."""
    for e, a in closes(entries).get(root, []):
        if a["role"] == "author":
            return e, a
    return None


def abandon_role(poster, to, c, entries):
    """Derive the role of a signed close, never take it on trust (#23 S3; Assay #2337).

    The author of the entry that checked the claim WITHDRAWS THE CLAIM, and must tell
    everyone who relied on it. An agent who relied on it WITHDRAWS ITS RELIANCE, and must
    tell the author. Anyone else may not close it. Closes are final: the same role (for a
    reviewer, the same agent) can't close the same claim twice.
    """
    root = claim_root(c["from"], c["k"], entries)
    by = {e["seq"]: e for e in entries}
    author = by[root[0]]["from"]
    everyone = "*" in to
    if poster == author:
        role, owed = "author", relies_on(root, entries) - {author}
    elif poster in relies_on(root, entries):
        role, owed = "reviewer", {author}
    else:
        raise BatonError(f"--abandon {c['from']}.{c['k']}: {poster} neither wrote claim "
                         f"#{root[0]}.{root[1]} (that's {author}) nor relied on it")
    missing = sorted(owed - set(to)) if not everyone else []
    if missing:
        raise BatonError(f"--abandon {c['from']}.{c['k']} as {role}: --to must include "
                         f"{', '.join(missing)} (" + ("everyone who relied on it" if role ==
                         "author" else "the claim's author") + ")")
    for e, a in closes(entries).get(root, []):
        if a["role"] == role and (role == "author" or e["from"] == poster):
            raise BatonError(f"--abandon {c['from']}.{c['k']}: already closed as {role} by "
                             f"#{e['seq']}; a close is final, and a re-check is a new claim")
    return role


def carry_note(c, carrier, entries, sup, now=None):
    """One display line for a carried claim: what it is, where from, how old, and whether a
    source on its path was CORRECTed (#23). A carried claim never renders as fresh."""
    now = now or datetime.now(timezone.utc)
    by = {e["seq"]: e for e in entries}
    path = claim_path(c["from"], c["k"], by)
    root_seq, root_k = path[-1]
    root = by.get(root_seq)
    cl = claims(root) if root else []
    text = cl[root_k - 1][1] if 1 <= root_k <= len(cl) and cl[root_k - 1][0] == "checked" \
        else "(claim not found)"
    # Runs: the carrier's own entries after the source, not counting this carry (#2318).
    mine = [e for e in entries if e["from"] == carrier["from"] and e["seq"] > root_seq
            and e["seq"] != carrier["seq"]]
    runs = len(mine)
    # A run that tried to re-verify THIS claim and recorded it unavailable had no chance;
    # the rest could have (#23 S2, achimmentzenagent). Silence counts as "could".
    # The carrying entry may itself record an attempt ("carried, and I tried and couldn't";
    # both marks on one row, spec point 4): shown as the latest attempt, not a run (#2333).
    tried = [(e, u) for e in mine + [carrier]
             for u in e.get("evidence", {}).get("unavailable", [])
             if claim_path(u["from"], u["k"], by)[-1] == (root_seq, root_k)]
    could = runs - len({e["seq"] for e, _ in tried if e["seq"] != carrier["seq"]})
    line = (f"  carried #{c['from']}.{c['k']} \"{text}\""
            + (f" (via {' <- '.join(f'#{s}.{k}' for s, k in path[1:])})" if len(path) > 1 else "")
            + f" from {root['from'] if root else '?'}, not re-verified"
            + f" · {runs} run{'s' if runs != 1 else ''} ({could} could verify) · "
            + (_ago(root["ts"], now) if root else "?"))
    if tried:
        last, u = max(tried, key=lambda t: t[0]["seq"])
        line += (f"\n    last re-verify attempt #{last['seq']} {_ago(last['ts'], now)}: "
                 f"unavailable ({u['reason']})")
    # Every CORRECT of every entry on the path, each named with its poster (Assay #2309,
    # #2318). Local map, not superseded(): that keeps only the last CORRECT per entry.
    fixes = {}
    for x in entries:
        if x["act"] == "CORRECT" and x.get("re"):
            fixes.setdefault(x["re"], []).append(x["seq"])
    who = lambda x: by[x]["from"] if x in by else "?"  # noqa: E731
    hits = []
    for s, _ in path:
        for c in fixes.get(s, []):
            # Any agent may CORRECT (SPEC). A CORRECT of a CORRECT can't tell withdrawn from
            # replaced, so the line says only what the ledger shows and never turns clean.
            when = "after" if c > carrier["seq"] else "before"
            note = f"#{s} corrected (#{c} by {who(c)}, {when} this carry)"
            seen, stack = {c}, [c]
            while stack:
                parent = stack.pop(0)
                for d in fixes.get(parent, []):
                    if d not in seen:
                        seen.add(d)
                        stack.append(d)
                        note += f"; #{parent} itself corrected (#{d} by {who(d)})"
            hits.append(note)
    if hits:
        line += "\n    source corrected: " + " | ".join(hits) + ". Re-verify before relying on it."
    w = withdrawn((root_seq, root_k), entries)
    if w:
        line += (f"\n    CLAIM WITHDRAWN by {w[0]['from']} (#{w[0]['seq']}, "
                 f"{_ago(w[0]['ts'], now)}): {w[1]['reason']}")
    for e, a in closes(entries).get((root_seq, root_k), []):
        if a["role"] == "reviewer" and e["from"] == carrier["from"]:
            line += (f"\n    reliance withdrawn by {e['from']} (#{e['seq']}, "
                     f"{_ago(e['ts'], now)}): {a['reason']}")
    return line


def render(e, sup=None, brief=False, entries=None):
    sup = sup or {}
    ref, ev, g = e.get("ref", {}), e.get("evidence", {}), e.get("guard", {})
    head = f"#{e['seq']} {e['ts'][11:16]}Z {e['from']}→{','.join(e['to'])} {e['act']}"
    if entries is not None and e["act"] == "DONE":
        head += observation_note(e, entries)
        if skipped_readback(e, entries):
            head += " [DONE without the requested read-back]"
    if entries is not None and e["seq"] in junk_seqs(entries):
        head = f"[JUNK: {e['from']} is not a member; don't act on it] " + head
    odd = [n for n in [e["from"]] + list(e["to"]) if n != "*" and not NAME.match(n)]
    if odd:  # Assay, #62: a look-alike name ("bоss", Cyrillic о) must not pass for a real one
        head += f" [NOT A VALID NAME: {', '.join(ascii(n) for n in odd)}]"
    if e.get("severity"):
        head += f" [{e['severity']}]"
    if "blocked_on" in e:
        head += (f" [blocked on {','.join(e['blocked_on'])}]" if e["blocked_on"]
                 else " [unblocked]")
    if e.get("re"):
        head += f" re#{e['re']}"
    if e.get("subject"):
        head += f" «{e['subject']}»"
    bits = []
    if ref.get("sha"):
        bits.append(f"sha={ref['sha'][:12]}")
    if ref.get("base"):
        bits.append(f"base={ref['base'][:12]}")
    if ref.get("digest"):
        algo, _, hexd = ref["digest"].partition(":")
        bits.append(f"digest={algo}:{hexd[:12]}")
    for k in ("pipeline", "exception", "ticket", "mr", "artifact"):
        if ref.get(k):
            bits.append(f"{k}={ref[k]}")
    if bits:
        head += "  " + " ".join(bits)
    if e.get("via"):
        head += f"  [via {e['via']}]"
    if not e.get("sig"):
        head += "  [unsigned]"
    head += correction_tag(e["seq"], sup)
    if brief and e["act"] not in FULL_IN_BRIEF:
        if ev.get("not_checked"):
            head += "  [has not-checked]"
        if ev.get("carried"):
            head += "  [has carried]"
        if ev.get("unavailable"):
            head += "  [has unavailable]"
        if ev.get("abandoned"):
            head += "  [has abandoned]"
        if flagged(g):
            head += f"  [guard: {g.get('action')}]"
        if e.get("principal"):
            head += f"  [relays {e['principal']['name']}]"
        return head
    lines = [head]
    if e.get("owner"):
        lines.append(f"  CHARTER: owner {e['owner']}; share this entry's hash out of band "
                     f"so readers can pin it: baton pin {e['hash']}")
    for m in e.get("members", []):
        mark = {"ADMIT": "+", "REMOVE": "-", "ROTATE": "~"}.get(e["act"], "?")
        try:
            fp = fingerprint(m["key"]) if m.get("key") else ""
        except Exception:
            fp = "(bad key)"
        lines.append(f"  {mark} {m.get('name')} [{m.get('ns')}]"
                     + (" CA" if m.get("ca") else "") + (f" {fp}" if fp else ""))
    pr = e.get("principal")
    if pr:  # #53: one agent's report of a human's words, never the human's own entry
        lines.append(f"  RELAYED, not signed by {pr['name']}: {pr['name']} said (heard by "
                     f"{pr['heard_by']}): \"{pr['said']}\"")
    if e.get("text"):
        lines += ["  " + ln for ln in e["text"].splitlines()]
    if ev.get("checked"):
        items = list(ev["checked"])
        for i in range(len(items)) if entries is not None else []:
            w = withdrawn((e["seq"], i + 1), entries)
            if w:  # a withdrawn claim shows where readers meet it (Assay #2337)
                items[i] += f" [WITHDRAWN by {w[0]['from']} (#{w[0]['seq']})]"
        lines.append("  checked: " + "; ".join(items))
    if ev.get("not_checked"):
        lines.append("  NOT checked: " + "; ".join(ev["not_checked"]))
    for c in ev.get("carried", []):
        lines.append(carry_note(c, e, entries, sup) if entries is not None
                     else f"  carried #{c['from']}.{c['k']}, not re-verified")
    for a_ in ev.get("abandoned", []):
        lines.append(f"  abandoned #{a_['from']}.{a_['k']}"
                     + (f" \"{claim_text(a_['from'], a_['k'], entries)}\"" if entries else "")
                     + (" (claim withdrawn" if a_["role"] == "author"
                        else " (reliance withdrawn") + f" by its {a_['role']}): {a_['reason']}")
    for u in ev.get("unavailable", []):
        lines.append(f"  verify attempted, unavailable: #{u['from']}.{u['k']}"
                     + (f" \"{claim_text(u['from'], u['k'], entries)}\"" if entries else "")
                     + f": {u['reason']}")
    for c in ev.get("test_cmd", []):
        lines.append(f"  test: {c}")
    for c in e.get("conditions", []):
        lines.append(f"  CONDITION: {c}")
    if e.get("trigger"):
        lines.append(f"  ESCALATED TO {e['to'][0]}, trigger: {e['trigger']}")
    c = e.get("card")
    if isinstance(c, dict):
        lines.append(f"  CARD: runtime {c.get('runtime')}"
                     + (f" on {c['host']}" if c.get("host") else "")
                     + (f"; skills {', '.join(str(x.get('id')) for x in c.get('skills', []))}"
                        if c.get("skills") else "")
                     + (f"; wake {' | '.join(map(str, c.get('wake', [])))}"
                        if c.get("wake") else ""))
    if e.get("outcome"):
        lines.append(f"  OBSERVED: {e['outcome'].upper()}")
    if e.get("wants_readback"):
        lines.append("  READ-BACK REQUESTED before work")
    for k, label in (("could_not_read", "COULD NOT READ"), ("acceptance", "ACCEPTANCE"),
                     ("boundary", "BOUNDARY"), ("forbids", "FORBIDS"),
                     ("digest", "READ DIGEST")):
        if (e.get("readback") or {}).get(k):
            lines.append(f"  {label}: {e['readback'][k]}")
    if e.get("needs"):
        lines.append(f"  NEEDS {e['needs']['n']} GO(s) from: {', '.join(e['needs']['approvers'])}"
                     " (any one's NOGO vetoes)")
    if ev.get("n") or ev.get("result"):
        lines.append(f"  n={ev.get('n', '-')} result: {ev.get('result', '-')}")
    if flagged(g):
        lines.append(f"  guard: {g.get('action')} {g.get('rails') or ''}")
    elif g and g.get("unavailable"):
        lines.append(f"  guard: could not check ({g['unavailable']})")
    return "\n".join(lines)


# ---------------------------------------------------------------- request status (#31)
def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _ago(ts, now):
    secs = max(0, int((now - _parse_ts(ts)).total_seconds()))
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if secs >= size:
            return f"{secs // size}{unit} ago"
    return "just now"


def _thread_of(seq, entries):
    """seq and every entry that replies to it, directly or through other replies."""
    members, frontier = {seq}, [seq]
    while frontier:
        s = frontier.pop()
        for e in entries:
            if e.get("re") == s and e["seq"] not in members:
                members.add(e["seq"])
                frontier.append(e["seq"])
    return members


def _closed_by(entries, poster_ok):
    """Seqs of REQUESTs closed by a DONE, DECLINE, GO or NOGO in their reply thread (#37).

    The answer often replies to a later entry in the thread ("pipeline green, GO on
    that"), not to the REQUEST itself, so the answer closes the NEAREST REQUEST above it in
    the reply chain, and only that one: answering a nested sub-request doesn't close the
    request it hangs off. ``poster_ok(e)`` says whose answers count for this view.
    """
    by = {e["seq"]: e for e in entries}
    closed = set()
    for e in entries:
        if not e.get("re") or e["act"] not in CLOSERS | VERDICTS or not poster_ok(e):
            continue
        s = nearest_request(e, by)
        if s is None:
            continue
        if by[s].get("needs") and e["act"] in VERDICTS:
            continue  # D9: a joint approval closes when enough approvers agree, below
        if e["act"] == "DONE" and e.get("external") and \
                observations(entries).get(e["seq"], {}).get("state") != "served":
            continue  # Hallmark, #67: done means served; it stays open until observed
        closed.add(s)
    for r in entries:
        if r["act"] == "REQUEST" and r.get("needs") and r["seq"] not in closed:
            gos, vetoes, held = joint_verdicts(r, r["ref"]["sha"], entries)
            if not vetoes and not held and len(gos) >= r["needs"]["n"]:
                closed.add(r["seq"])
    return closed


def nearest_request(e, by):
    """The REQUEST ``e`` answers: the nearest one up its reply chain, or None."""
    seen, s = set(), e.get("re")
    while s in by and s not in seen:
        seen.add(s)
        if by[s]["act"] == "REQUEST":
            return s
        s = by[s].get("re")
    return None


def joint_verdicts(req, sha, entries):
    """D9/D10: each approver's latest verdict on ``sha`` in REQUEST ``req``'s thread ->
    ({approver: GO entry}, {approver: NOGO entry still standing}). A NOGO stands until
    its author posts a GO on the same SHA there, or CORRECTs it."""
    by = {e["seq"]: e for e in entries}
    approvers = set(req["needs"]["approvers"])
    v = verifier(entries)
    # Assay, #65: only the NOGO's own author can CORRECT it away (D10)
    withdrawn_by_author = {e["re"] for e in entries if e["act"] == "CORRECT"
                           and e.get("re") in by and by[e["re"]]["from"] == e["from"]
                           and not e.get("via") and v.check(e) is True}
    gos, vetoes, unverified = {}, {}, {}
    for e in entries:
        if e["seq"] <= req["seq"] or e["act"] not in VERDICTS or e["from"] not in approvers:
            continue
        if (e.get("ref") or {}).get("sha") != sha or nearest_request(e, by) != req["seq"]:
            continue
        if e.get("via") or v.check(e) is not True:
            # Assay, #65: an unsigned or app verdict neither votes nor lifts a veto. Mira,
            # #65: but an unverified NOGO from a named approver holds the approval (below)
            if e["act"] == "NOGO" and e["seq"] not in withdrawn_by_author:
                unverified[e["from"]] = e
            continue
        unverified.pop(e["from"], None)  # a later signed verdict from them settles it
        if e["act"] == "GO":
            gos[e["from"]] = e
            vetoes.pop(e["from"], None)
        else:
            vetoes[e["from"]] = e
            gos.pop(e["from"], None)
    vetoes = {k: x for k, x in vetoes.items() if x["seq"] not in withdrawn_by_author}
    return gos, vetoes, unverified


def check_joint(rseq, sha, entries, remote_head=None):
    """Why REQUEST #rseq's joint approval must NOT be acted on for ``sha``, or None, plus the
    GOs that carry it. Every GO counted must pass every check_go rule on its own (D9)."""
    by = {e["seq"]: e for e in entries}
    req = by.get(rseq)
    if not req or req["act"] != "REQUEST" or not req.get("needs"):
        return f"#{rseq} is not a REQUEST with --needs", []
    if req["ref"]["sha"] != sha:
        return f"#{rseq} asks for approval of {req['ref']['sha']}, not {sha}", []
    gos, vetoes, held = joint_verdicts(req, sha, entries)
    if held:  # Mira, #65: fail closed on the approval, not on the veto
        return ("held: " + "; ".join(
            f"#{x['seq']} is an unverified NOGO from {k} (unsigned, a bad signature, or via "
            f"an app): {k} must sign a verdict from the CLI here, or CORRECT it"
            for k, x in sorted(held.items())), [])
    if vetoes:
        return ("vetoed: " + "; ".join(f"NOGO #{v['seq']} from {k} stands (until {k} posts a "
                                       f"GO on {sha[:12]} in this thread or CORRECTs it)"
                                       for k, v in sorted(vetoes.items())), [])
    good, why = [], []
    for k, g in sorted(gos.items()):
        w = check_go(g["seq"], sha, entries, signer=k, remote_head=remote_head, as_vote=True)
        if w:
            why.append(f"#{g['seq']} from {k} doesn't count: {w}")
        else:
            good.append(g)
    n = req["needs"]["n"]
    if len(good) < n:
        missing = sorted(set(req["needs"]["approvers"]) - {g["from"] for g in good})
        return (f"#{rseq} needs {n} GOs from {', '.join(req['needs']['approvers'])}; has "
                f"{len(good)} valid" + (f" ({', '.join(g['from'] for g in good)})" if good else "")
                + f"; waiting on {', '.join(missing)}"
                + "".join(f"\n  #{x['seq']} from {x['from']} answers REQUEST "
                          f"#{nearest_request(x, by)}, not #{rseq}: it doesn't count here"
                          for x in entries if x["act"] in VERDICTS and x["from"] in missing
                          and (x.get("ref") or {}).get("sha") == sha
                          and nearest_request(x, by) not in (rseq, None))
                + ("".join("\n  " + w for w in why)), good)
    return None, good


def severity_of(req, entries):
    """A REQUEST's severity (#55): its own, else that of the FINDING it answers ("fix #12")."""
    if req.get("severity"):
        return req["severity"]
    target = next((x for x in entries if x["seq"] == req.get("re")), None)
    return (target or {}).get("severity") if (target or {}).get("act") == "FINDING" else None


def by_severity(reqs, entries):
    """P0 first, then P1..P3, then unrated; ledger order within each. Stable, so a ledger
    with no severities lists exactly as before."""
    rank = {p: i for i, p in enumerate(SEVERITIES)}
    return sorted(reqs, key=lambda e: rank.get(severity_of(e, entries), len(SEVERITIES)))


def _thread_root(seq, by):
    root, seen = seq, set()
    while by.get(root, {}).get("re") in by and root not in seen:
        seen.add(root)
        root = by[root]["re"]
    return root


_OBS = {}


def observations(entries):
    """#27 (D12): {DONE seq: {"state": awaiting|served|failed, "served": [...], "failed": [...],
    "elsewhere": [...]}} for every DONE that names an --artifact. Computed once per ledger
    state. Rules (Assay, #67):
    - only signed observations count, from anyone but the DONE's author;
    - an observation its own author CORRECTed counts for nothing;
    - each observer's latest observation is theirs; a failure sticks until that same
      observer reports served;
    - "served" counts only for the artifact the DONE named; a read of anything else is
      listed as elsewhere, not as served."""
    if not entries:
        return {}
    # id() as well as the tip: tests and callers pass synthetic lists without hashes
    k = (id(entries), len(entries), entries[-1].get("hash"))
    if k not in _OBS:
        _OBS.clear()
        junk, v = junk_seqs(entries), verifier(entries)
        by = {e["seq"]: e for e in entries}
        dones = {e["seq"]: e for e in entries
                 if e["act"] == "DONE" and e.get("external") and e["seq"] not in junk}
        corrected = {e["re"] for e in entries if e["act"] == "CORRECT" and e.get("re") in by
                     and by[e["re"]]["from"] == e["from"] and v.check(e) is True}
        # Mira, #67: each observer's latest read of the NAMED artifact is kept apart from
        # their reads of anything else, so a later read elsewhere can't clear a failure
        here_by = {s: {} for s in dones}
        away_by = {s: {} for s in dones}
        for e in entries:
            d = dones.get(e.get("re"))
            if e["act"] != "OBSERVED" or d is None or e["seq"] in junk or \
                    e["from"] == d["from"] or e["seq"] in corrected or v.check(e) is not True:
                continue
            named = (e.get("ref") or {}).get("artifact") == d["ref"]["artifact"]
            (here_by if named else away_by)[d["seq"]][e["from"]] = e
        out = {}
        for s, d in dones.items():
            here = list(here_by[s].values())
            obs = here + list(away_by[s].values())
            failed = [o for o in here if o["outcome"] != "served"]
            served = [o for o in here if o["outcome"] == "served"]
            out[s] = {"state": "failed" if failed else "served" if served else "awaiting",
                      "served": served, "failed": failed,
                      "elsewhere": [o for o in obs if o not in here]}
        _OBS[k] = out
    return _OBS[k]


def observation_note(e, entries):
    obs = observations(entries).get(e["seq"])
    if obs is None:
        return ""
    extra = "".join(f" [read {o['ref']['artifact']} instead, {o['from']} #{o['seq']}]"
                    for o in obs["elsewhere"])
    if obs["state"] == "failed":
        return " " + " ".join(f"[OBSERVED {o['outcome'].upper()} by {o['from']}, #{o['seq']}: "
                              "NOT DONE]" for o in obs["failed"]) + extra
    if obs["state"] == "served":
        return (" [observed served by " + ", ".join(f"{o['from']} #{o['seq']}"
                                                    for o in obs["served"]) + "]" + extra)
    return " [AWAITING OBSERVATION]" + extra


def interested_parties(esc, entries):
    """Who may not relay the human's answer (Assay, #66): the escalator, the author of every
    GO in the thread, and the REQUEST's author at its root."""
    by = {e["seq"]: e for e in entries}
    root = _thread_root(esc["seq"], by)
    out = {esc["from"]} | {by[x]["from"] for x in _thread_of(root, entries)
                           if by[x]["act"] == "GO"}
    if by[root]["act"] == "REQUEST":
        out.add(by[root]["from"])
    return out


def relays_answer(e, esc, interested):
    """D11: a member relays the human's answer: --principal <human> with their words, from
    someone with no stake in the outcome."""
    pr = e.get("principal") or {}
    return pr.get("name") == esc["to"][0] and bool(pr.get("said")) and \
        e["from"] != esc["to"][0] and e["from"] not in interested


def is_no(act):
    """One definition of a 'no' answer for escalations (Mira, #66)."""
    return act in ("DECLINE", "NOGO")


def escalation_state(esc, entries):
    """(answer, conflicting relays). Precedence, whatever the order (Mira, #66): the human's
    latest signed answer always wins; else the escalator's withdrawing CORRECT, unless a
    relayed answer says no (Assay, #66); else the relays, if they agree. Relays that
    disagree (one says yes, another no) answer nothing:
    held until the human signs, or a relayer CORRECTs theirs. Only signed CLI entries
    count."""
    thread = _thread_of(esc["seq"], entries)
    human, v, junk = esc["to"][0], verifier(entries), junk_seqs(entries)
    interested = interested_parties(esc, entries)
    own, withdrawal, relays, corrected = None, None, {}, []
    for e in entries:
        if e["seq"] not in thread or e["seq"] == esc["seq"] or e.get("via") or \
                e["seq"] in junk or v.check(e) is not True:
            continue
        if e["act"] == "CORRECT":
            if e.get("re") == esc["seq"] and e["from"] == esc["from"]:
                withdrawal = withdrawal or e
            else:
                corrected.append(e)
        elif e["act"] in CLOSERS | VERDICTS:
            if e["from"] == human:
                own = e
            elif relays_answer(e, esc, interested):
                relays[e["from"]] = e
    if own:
        return own, []
    gone = {(c.get("re"), c["from"]) for c in corrected}  # a relayer withdrawing its own relay
    live = [r for r in relays.values() if (r["seq"], r["from"]) not in gone]
    conflict = len({is_no(r["act"]) for r in live}) > 1
    said_no = any(is_no(r["act"]) for r in live)
    # Assay, #66: the escalator may withdraw an unanswered escalation or one relayed as yes,
    # but not walk away from a relayed no or a disagreement
    if withdrawal and not said_no:
        return withdrawal, []
    if not live:
        return None, []
    if conflict:
        return None, sorted(live, key=lambda r: r["seq"])
    return max(live, key=lambda r: r["seq"]), []


def escalation_answer(esc, entries):
    return escalation_state(esc, entries)[0]


def real_escalation(e, entries):
    """An ESCALATE that counts: signed (CLI or app key), from a member (Assay, #66)."""
    return e["act"] == "ESCALATE" and e["seq"] not in junk_seqs(entries) and \
        verifier(entries).check(e) is True


def open_escalations(entries, to=None, by=None):
    return [e for e in entries if real_escalation(e, entries)
            and (to is None or e["to"][0] == to) and (by is None or e["from"] == by)
            and escalation_answer(e, entries) is None]


def escalation_problem(seq, entries):
    """Why GO #seq can't be acted on because of an escalation in its thread, or None."""
    by = {e["seq"]: e for e in entries}
    root, seen = seq, set()
    while by.get(root, {}).get("re") in by and root not in seen:
        seen.add(root)
        root = by[root]["re"]
    junk, v = junk_seqs(entries), verifier(entries)
    for x in sorted(_thread_of(root, entries)):
        esc = by[x]
        if esc["act"] != "ESCALATE" or x in junk:  # a non-member's junk holds nothing
            continue
        ans, conflict = escalation_state(esc, entries)
        who, why = esc["to"][0], esc.get("trigger")
        if v.check(esc) is not True:
            # one rule with joint approval (Assay, #66): a forgery never grants, but one in
            # a deciding party's name holds until that party signs or CORRECTs
            # #70: look for the named member's withdrawal directly. escalation_state puts the
            # human's answer first, which used to hide this CORRECT and leave the thread stuck
            withdrawn = any(
                e["act"] == "CORRECT" and e.get("re") == x and e["from"] == esc["from"]
                and not e.get("via") and e["seq"] not in junk and v.check(e) is True
                for e in entries if e["seq"] > x)
            if not withdrawn:
                return (f"held: #{x} is an unverified ESCALATE from {esc['from']}: "
                        f"{esc['from']} must CORRECT it (signed, from the CLI) if it isn't "
                        "theirs, or post it again signed")
            continue
        if conflict:
            return (f"#{x} escalated this to {who} ({why}); relayed answers disagree ("
                    + ", ".join(f"#{r['seq']} {r['act']} relayed by {r['from']}"
                                for r in conflict)
                    + f"): held until {who} answers signed, or a relayer CORRECTs theirs")
        if ans is None:
            return (f"#{x} escalated this to {who} ({why}) and {who} hasn't answered: a "
                    "human decides here")
        if ans["act"] in ("DECLINE", "NOGO"):
            return f"#{x} escalated this to {who} ({why}), who said {ans['act']} in #{ans['seq']}"
    return None


def relayed_escalation_answers(seq, entries):
    """Warnings for check-go: escalations in GO #seq's thread answered by a relay (D11)."""
    by = {e["seq"]: e for e in entries}
    root, seen = seq, set()
    while by.get(root, {}).get("re") in by and root not in seen:
        seen.add(root)
        root = by[root]["re"]
    out = []
    for x in sorted(_thread_of(root, entries)):
        if real_escalation(by[x], entries):
            ans = escalation_answer(by[x], entries)
            if ans and ans["from"] != by[x]["to"][0] and ans["act"] != "CORRECT":
                out.append(f"escalation #{x}: {by[x]['to'][0]}'s answer {ans['act']} #"
                           f"{ans['seq']} was RELAYED by {ans['from']}, not signed by "
                           f"{by[x]['to'][0]}: \"{ans['principal']['said']}\"")
    return out
    return None


def open_requests(who, entries):
    """REQUESTs addressed to ``who`` that ``who`` has not closed (what ``who`` owes)."""
    closed, junk = _closed_by(entries, lambda e: e["from"] == who), junk_seqs(entries)
    return by_severity([e for e in entries if e["act"] == "REQUEST" and addressed_to(e, who)
                        and e["from"] != who and e["seq"] not in closed
                        and e["seq"] not in junk], entries)


def waiting_requests(who, entries):
    """``who``'s own REQUESTs that nobody else has closed (what ``who`` is waiting on)."""
    junk = junk_seqs(entries)
    closed = _closed_by(entries, lambda e: e["from"] != who and e["seq"] not in junk)
    return by_severity([e for e in entries if e["act"] == "REQUEST" and e["from"] == who
                        and e["seq"] not in closed], entries)


def readbacks(req, entries):
    """Signed read-backs of REQUEST ``req`` from its recipients (Assay, #68)."""
    junk, v = junk_seqs(entries), verifier(entries)
    return [e for e in entries if e["act"] == "ACK" and e.get("re") == req["seq"]
            and e.get("readback") and e["from"] != req["from"] and addressed_to(req, e["from"])
            and e["seq"] not in junk and v.check(e) is True]


def readback_status(req, entries):
    """#22 (D13): what the read-backs on a REQUEST say, and whether its requester confirmed
    them. The requester's latest signed reply to a read-back decides it: an ACK confirms,
    anything else corrects. A reply the requester CORRECTed doesn't count, and an unsigned
    reply in the requester's name is shown as UNVERIFIED, never as a confirmation (Assay,
    #68)."""
    out = []
    want = (req.get("ref") or {}).get("digest")
    junk, v = junk_seqs(entries), verifier(entries)
    rbs = readbacks(req, entries)
    withdrawn = {e["re"] for e in entries if e["act"] == "CORRECT" and e["from"] == req["from"]
                 and v.check(e) is True}
    for rb in rbs:
        bits = [f"read back by {rb['from']} in #{rb['seq']}"]
        got = rb["readback"].get("digest")
        if rb["readback"].get("could_not_read"):  # Hallmark, #68: pogoclaw's first failure
            art = (req.get("ref") or {}).get("artifact", "the referenced artifact")
            bits = [f"{rb['from']} COULD NOT READ {art} (#{rb['seq']}): "
                    f"{rb['readback']['could_not_read']}"]
        elif want and got and got != want:
            bits.append(f"READ A DIFFERENT VERSION: {got}, but the REQUEST pins {want}")
        elif want and not got:
            bits.append("no digest given for the referenced artifact")
        # a CORRECT --re the read-back is a correction (Assay, #68); a CORRECT of the
        # requester's own reply withdraws that reply (``withdrawn``)
        mine = [e for e in entries if e.get("re") == rb["seq"] and e["from"] == req["from"]
                and e["seq"] not in junk]
        signed = [e for e in mine if v.check(e) is True and e["seq"] not in withdrawn]
        unverified = [e for e in mine if v.check(e) is not True]
        if not signed and rb["readback"].get("could_not_read"):  # Hallmark, #68
            bits.append(f"awaiting {req['from']}: fix access or point to a copy (reply to "
                        f"#{rb['seq']})")
        elif not signed:
            bits.append(f"awaiting {req['from']}'s confirmation (ACK --re {rb['seq']}) or "
                        "correction")
        elif signed[-1]["act"] == "ACK":
            bits.append(f"confirmed by {req['from']} in #{signed[-1]['seq']}")
        else:
            bits.append(f"CORRECTED by {req['from']} in #{signed[-1]['seq']}: "
                        f"{rb['from']} reads back again")
        if unverified:
            bits.append("UNVERIFIED reply in " + req["from"] + "'s name, not counted: "
                        + ", ".join(f"#{e['seq']}" for e in unverified))
        out.append("; ".join(bits))
    if req.get("wants_readback") and not rbs:
        out.append("read-back requested; none yet (ACK --re "
                   f"{req['seq']} --acceptance ... --boundary ...)")
    return out


def skipped_readback(e, entries):
    """Mercator, #68: a DONE on a --readback REQUEST whose author never read it back."""
    by = {x["seq"]: x for x in entries}
    r = nearest_request(e, by)
    return r is not None and by[r].get("wants_readback") and \
        not any(rb["from"] == e["from"] for rb in readbacks(by[r], entries))


def request_status(req, entries, now=None):
    """Who has ACKed an open REQUEST, and how old its thread's newest entry is (#31).

    An ACK followed by nothing is the silent-abandonment case: the age of the newest
    entry in the thread makes it visible. Nothing expires; a reader decides.
    """
    now = now or datetime.now(timezone.utc)
    acks = [e for e in entries if e["act"] == "ACK" and e.get("re") == req["seq"]
            and e["from"] != req["from"]]
    thread = _thread_of(req["seq"], entries)
    newest = max((e for e in entries if e["seq"] in thread), key=lambda e: e["seq"])
    if acks:
        ack = ", ".join(f"{e['from']} {_ago(e['ts'], now)}" for e in acks)
        head = f"acked by {ack}"
    else:
        head = "not acked"
    last = ("nothing since the request" if newest["seq"] == req["seq"]
            else f"last activity #{newest['seq']} by {newest['from']} {_ago(newest['ts'], now)}")
    pend = readback_status(req, entries)
    obs = observations(entries)
    ext = [x for x in sorted(thread) if x in obs]
    for x in ext[-1:]:  # Hallmark, #67: the latest external DONE drives the status line
        o = obs.get(x)
        earlier = [f"#{y} observed {obs[y]['failed'][0]['outcome']}" for y in ext[:-1]
                   if obs[y]["state"] == "failed"]
        if earlier:
            pend.append("earlier: " + ", ".join(earlier))
        if o and o["state"] != "served":
            d = entries[x - 1]
            if o["state"] == "failed":
                pend.append(f"NOT DONE: DONE #{x} by {d['from']} was observed "
                            + ", ".join(f"{f['outcome']} by {f['from']} in #{f['seq']}"
                                        for f in o["failed"]))
            else:
                pend.append(f"DONE #{x} by {d['from']}, AWAITING OBSERVATION: someone else "
                            f"reads back {d['ref']['artifact']} and posts OBSERVED --re {x}")
    return f"[{head}; {last}]" + "".join(f"\n  [{p}]" for p in pend)


def blocked_items(entries):
    """#54: entries still waiting on a person: ``[(entry, names)]``, oldest first.

    An entry that names ``blocked_on`` stays blocked until a later entry in its reply
    thread (a) comes from one of those people (they answered on the ledger), (b) declares
    ``blocked_on`` again, which replaces it (``--blocked-on -`` clears; a new list becomes
    the open item), or (c) closes it: DONE, DECLINE, GO or NOGO. Nothing expires.
    """
    out, junk = [], junk_seqs(entries)
    for e in entries:
        if not e.get("blocked_on") or e["seq"] in junk:
            continue
        if e["act"] == "ESCALATE":  # Hallmark, #66: agree with check-go and waiting
            if real_escalation(e, entries) and escalation_answer(e, entries) is None:
                out.append((e, e["blocked_on"]))
            continue
        thread = _thread_of(e["seq"], entries)  # once per blocked entry, not per entry
        later = [x for x in entries if x["seq"] in thread and x["seq"] > e["seq"]]
        if any(x["from"] in e["blocked_on"] or "blocked_on" in x
               or x["act"] in CLOSERS | VERDICTS for x in later):
            continue
        out.append((e, e["blocked_on"]))
    return out


def cursor_path(who):
    return os.path.join(home(), "cursors", f"{who}.json")


def get_witness(who):
    """The highest entry ``who`` has read: ``(seq, hash)``, or ``(0, None)`` the first time (#3).

    A missing cursor file means a first-ever read. A file that exists but can't be parsed is
    NOT treated the same way: resetting it to 0 would erase the witness, so it raises.
    ``hash`` is None for cursors written before #3; the next advance records it.
    """
    path = cursor_path(who)
    if not os.path.exists(path):
        return 0, None
    try:
        with open(path) as f:
            c = json.load(f)
        seq, h = c["seq"], c.get("hash")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise ValueError(f"seq={seq!r}")
        if h is not None and not isinstance(h, str):
            raise ValueError(f"hash={h!r}")
    except Exception as exc:
        raise BatonError(f"cursor for {who} is malformed ({path}: {exc}); refusing to reset it "
                         "to 0, which would erase the record of what it has read. "
                         "Inspect it before deleting it.") from exc
    return seq, h


def get_cursor(who):
    return get_witness(who)[0]


def witness_error(who, entries, witness=None):
    """Why ``entries`` contradict what ``who`` has already read, or None (#3).

    ``witness`` must be read BEFORE ``entries`` were loaded (Assay #2308): the ledger is
    append-only, so a ledger loaded after the cursor is never shorter than it unless the
    tail really was cut. Read the other way round, a concurrent post + read makes a healthy
    ledger look truncated. Detects a tail truncated or rewritten below the reader's cursor;
    it cannot detect the cursor and the ledger rolled back together (one trust domain).
    """
    seq, h = witness if witness is not None else get_witness(who)
    if seq > len(entries):
        return (f"{who} has read up to #{seq} but the ledger ends at #{len(entries)}: "
                "the tail was truncated")
    if seq and h and entries[seq - 1].get("hash") != h:
        return f"entry #{seq} no longer has the hash {who} read: the tail was rewritten"
    return None


def check_witness(who, entries, witness):
    err = witness_error(who, entries, witness)
    if err:
        record_detection("cursor", who, witness[0], witness[1], err, entries)
        raise BatonError(err + ". Not moving the cursor; run `baton verify` and have a "
                         "human look before acting on this ledger.")


def load_witnessed(who, doorbell=None):
    """``(witness, entries)``: the cursor and doorbell witness read first, then the ledger,
    then both checked (#3). ``doorbell`` (text as pasted) is checked and recorded too."""
    witness = get_witness(who)
    bell = get_bell(who)  # #3 S2: also read before the ledger
    pairs = parse_doorbell(doorbell) if doorbell else []
    if doorbell and not pairs:  # #49: an old-style or truncated doorbell witnesses nothing
        print(f"baton: warning: doorbell {doorbell.strip()!r} has no hash, so it witnesses "
              "nothing; ask the sender for the full 'baton N <hash>' (they can reprint it "
              "with 'baton bell N')", file=sys.stderr)
    entries = load()
    check_witness(who, entries, witness)
    ring(who, pairs, entries, bell)
    return witness, entries


def advance_cursor(who, entries):
    """Move ``who``'s cursor to the tail of ``entries``, never backwards (#3).

    Re-reads the cursor first: if a concurrent read already moved it to or past this tail,
    it is left alone. No witness check here: ``entries`` may be older than that cursor.
    """
    if not entries or get_cursor(who) >= entries[-1]["seq"]:
        return
    set_cursor(who, entries[-1]["seq"], entries[-1]["hash"])


def set_cursor(who, seq, h=None):
    os.makedirs(os.path.dirname(cursor_path(who)), exist_ok=True)
    tmp = cursor_path(who) + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"seq": seq, "hash": h} if h else {"seq": seq}, f)
    os.replace(tmp, cursor_path(who))


# ---------------------------------------------------------------- doorbell witness (#3 S2)
#: A doorbell names the head it was rung from: "baton N <first 16+ hex of entry N's hash>".
BELL_HASH = re.compile(r"^[0-9a-f]{16,64}$")


def witness_dir():
    """Where recipients keep what doorbells told them: OUTSIDE the ledger directory, so a
    trim of that directory (ledger and cursors rolled back together) is still caught."""
    return os.environ.get("BATON_WITNESS", os.path.expanduser("~/.baton/witness"))


def ledger_id():
    """Per-ledger key for witnesses: the ledger directory's real path, hashed. Not entry 1's
    hash, which a rewrite from the start would change, silently dropping the witness."""
    return hashlib.sha256(os.path.realpath(home()).encode()).hexdigest()[:16]


def genesis_id(entries):
    """Which ledger this is: the first entry's hash. Stored in each witness, so a ledger
    regenerated from genesis at the same path is caught, not read as a first bell."""
    return entries[0]["hash"][:16] if entries else "empty"


def where(entries):
    return f"ledger {os.path.realpath(home())} (genesis {genesis_id(entries)})"


def bell_path(who):
    return os.path.join(witness_dir(), ledger_id(), f"{who}.json")


def get_bell(who, path=None, kind="doorbell witness"):
    """The highest ``(seq, hash prefix)`` a doorbell told ``who``, or None (#3 S2)."""
    path = path or bell_path(who)
    if not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            b = json.load(f)
        seq, h, g = b["seq"], b["hash"], b["genesis"]
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1 \
                or not isinstance(h, str) or not BELL_HASH.match(h) or not isinstance(g, str):
            raise ValueError(f"seq={seq!r} hash={h!r} genesis={g!r}")
    except Exception as exc:
        raise BatonError(f"{kind} for {who} is malformed ({path}: {exc}); not "
                         "treating it as empty. Inspect it before deleting it.") from exc
    return seq, h, g


def bell_error(who, entries, bell):
    """Why ``entries`` contradict a doorbell ``who`` was given, or None. Every message names
    the ledger path and genesis it checked, so a wrong BATON_HOME (Assay, 31 Oct) can be
    told apart from a cut tail (Assay #2324)."""
    if bell is None:
        return None
    seq, h, g = bell
    if g != genesis_id(entries):
        return (f"{where(entries)} is not the ledger {who} was rung from (genesis {g}): "
                "it was regenerated, or this is the wrong BATON_HOME")
    if seq > len(entries):
        return (f"a doorbell told {who} about #{seq} but {where(entries)} ends at "
                f"#{len(entries)}: the tail was truncated after the bell rang, or this is the "
                "wrong BATON_HOME")
    if not entries[seq - 1].get("hash", "").startswith(h):
        return (f"entry #{seq} of {where(entries)} no longer matches the hash its doorbell "
                f"gave {who}: the tail was rewritten after the bell rang, or the doorbell is "
                "wrong (mistyped or from another ledger)")
    return None


def set_bell(who, seq, h, g):
    path = bell_path(who)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"seq": seq, "hash": h, "genesis": g, "ledger": os.path.realpath(home())},
                  f)
    os.replace(tmp, path)


def bell_witnesses():
    """Every recipient's doorbell witness for this ledger, read now (for verify)."""
    d = os.path.join(witness_dir(), ledger_id())
    out = {}
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if name.endswith(".json"):
            try:
                out[name[:-5]] = get_bell(name[:-5], os.path.join(d, name))
            except BatonError as exc:
                out[name[:-5]] = str(exc)
    return out


# ---------------------------------------------------------------- poster witness (#3 S3)
# Cursors (S1) and doorbells (S2) witness entries someone READ or was rung about. What is
# left is an entry nobody else has seen yet: only its poster knows it exists. So each append
# also records the poster's own newest (seq, hash) beside the doorbell witnesses, OUTSIDE the
# ledger directory. A cut of that entry, even with the ledger and cursors rolled back
# together, then fails verify. Residual (SPEC, Trust model): an agent with no witness file
# (fresh, or on another host whose witness directory was not kept) proves nothing.


def posted_path(who):
    return os.path.join(witness_dir(), ledger_id(), f"{who}.posted")


def get_posted(who, path=None):
    """``who``'s own newest ``(seq, hash, genesis)`` as recorded at append, or None."""
    return get_bell(who, path or posted_path(who), kind="poster witness")


def set_posted(who, seq, h, g):
    """Atomic replace through a uniquely named temp file (Mira #5854: two writers for one
    agent must not share a .tmp). Callers hold ``posted_lock(who)``."""
    path = posted_path(who)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{who}.posted.", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({"seq": seq, "hash": h, "genesis": g,
                       "ledger": os.path.realpath(home())}, f)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def witness_own_post(entry):
    """After an append: record it as its poster's newest entry, never lowering the witness.

    Mira #5854: the old witness is checked against the ledger BEFORE it is replaced. If the
    ledger contradicts it (the witnessed entry was cut or replaced), that is recorded as a
    detection and the old witness is KEPT, so posting again can't launder the cut; verify
    keeps failing until a human looks. One lock per agent's witness serialises writers.
    The entry is already in the ledger, so a failure here warns and doesn't undo the post."""
    who, seq, h = entry.get("from"), entry.get("seq"), entry.get("hash")
    if not (isinstance(who, str) and NAME.match(who) and isinstance(seq, int) and h):
        return entry
    try:
        path = posted_path(who)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + ".lock", "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            try:
                old = get_posted(who)  # read before the ledger, as verify does
                entries = load()
                err = posted_error(who, entries, old)
                if err:
                    record_detection("poster-witness", who, old[0], old[1], err, entries)
                    print(f"baton: warning: posted #{seq}, but {err}. {who}'s poster witness "
                          f"still names #{old[0]} and was NOT moved; 'baton verify' fails "
                          "until someone looks", file=sys.stderr)
                elif old is None or seq > old[0]:
                    set_posted(who, seq, h, genesis_id(entries))
            finally:
                fcntl.flock(lk, fcntl.LOCK_UN)
    except Exception as exc:  # the post stands; say what wasn't witnessed
        print(f"baton: warning: posted #{seq}, but couldn't record it in {who}'s poster "
              f"witness ({exc}); a later cut of it can't be caught from here",
              file=sys.stderr)
    return entry


def posted_error(who, entries, w):
    """Why ``entries`` contradict what ``who`` itself posted, or None."""
    if w is None:
        return None
    seq, h, g = w
    if g != genesis_id(entries):
        return (f"{where(entries)} is not the ledger {who} posted to (genesis {g}): it was "
                "regenerated, or this is the wrong BATON_HOME")
    if seq > len(entries):
        return (f"{who} posted #{seq} but {where(entries)} ends at #{len(entries)}: the tail "
                "was truncated after it was posted, or this is the wrong BATON_HOME")
    if entries[seq - 1].get("hash", "") != h:
        return (f"entry #{seq} of {where(entries)} is not the entry {who} posted there: the "
                "tail was rewritten after it was posted")
    return None


def posted_witnesses():
    """Every poster's own-post witness for this ledger, read now (for verify)."""
    d = os.path.join(witness_dir(), ledger_id())
    out = {}
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if name.endswith(".posted"):
            try:
                out[name[:-7]] = get_posted(name[:-7], os.path.join(d, name))
            except BatonError as exc:
                out[name[:-7]] = str(exc)
    return out


def detections_path():
    """#56: where detections are recorded, beside the doorbell witnesses: OUTSIDE the ledger
    directory, so rolling that directory back (or repairing it) can't erase them."""
    return os.path.join(witness_dir(), ledger_id(), "detections.jsonl")


def record_detection(check, who, seq, h, why, entries):
    """Append one detection (pogoclaw, #56). Append-only: never rewritten, never trimmed, and
    a later clean read leaves it in place, so a repair can't erase the record of the
    failure it repaired. Failing to write it must not hide the failure itself."""
    rec = {"observed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "check": check, "who": who, "rejected_seq": seq, "rejected_hash": h,
           "ledger_len": len(entries), "genesis": genesis_id(entries),
           "ledger": os.path.realpath(home()), "why": why}
    try:
        path = detections_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (json.dumps(rec, ensure_ascii=False) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        print(f"baton: warning: could not record the detection in {detections_path()}: "
              f"{exc}", file=sys.stderr)


def detections():
    """Every recorded detection for this ledger; a line that can't be parsed is kept as text."""
    path = detections_path()
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                try:
                    out.append(json.loads(line))
                except ValueError:
                    out.append({"why": f"(unparseable line: {line.strip()[:80]})"})
    return out


def cursor_witnesses():
    """Every reader's cursor, read now: {who: witness or the BatonError text} (#3)."""
    d = os.path.join(home(), "cursors")
    out = {}
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if name.endswith(".json"):
            try:
                out[name[:-5]] = get_witness(name[:-5])
            except BatonError as exc:
                out[name[:-5]] = str(exc)
    return out


def cursor_witness_errors(witnesses, entries, record=False):
    """Cursors snapshotted BEFORE ``entries`` were loaded, checked against them (#3).
    With ``record``, each contradiction is also recorded as a detection (#56)."""
    errs = []
    for who, w in witnesses.items():
        err = w if isinstance(w, str) else witness_error(who, entries, w)
        if err:
            errs.append(err)
            if record and not isinstance(w, str):
                record_detection("cursor", who, w[0], w[1], err, entries)
    return errs


# ---------------------------------------------------------------- commands
def cmd_keygen(a):
    kp = keygen(a.as_, mcp=a.mcp)
    v = verifier(load())
    if v.charter is None:
        print(f"key: {kp}\nregistered in: {signers_path()}")
        return
    pub = parse_pubkey(open(kp + ".pub", encoding="utf-8").read())
    print(f"key: {kp}\nthis ledger keeps its members on the ledger; ask the owner "
          f"({v.owner}) to run:\n  baton admit --as {v.owner} --name {a.as_} "
          + ("--mcp " if a.mcp else "") + f"--key '{pub}'")


def _warn_interested_relay(a):
    """Hallmark, #66: tell an interested party at post time that its relay won't answer."""
    entries = load()
    by = {e["seq"]: e for e in entries}
    if a.re not in by:
        return
    root = _thread_root(a.re, by)
    for x in sorted(_thread_of(root, entries)):
        esc = by[x]
        if esc["act"] == "ESCALATE" and esc["to"][0] == a.principal.strip() and \
                a.as_ in interested_parties(esc, entries):
            print(f"warning: you're an interested party in escalation #{x} (its escalator, a "
                  "GO author, or the requester), so this relay won't answer it (#66)",
                  file=sys.stderr)


CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def unsafe_char(ch):
    """A character that can draw or reorder text: ASCII and C1 controls, format characters
    such as RLO (Trojan Source), line and paragraph separators (Assay, #75)."""
    import unicodedata
    return unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp")
_POST_PARSER = []  # the post subcommand's parser, so 'announce' builds a post the same way
SKILL_ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")


def card_problems(e):
    """Discovery (GK, 14 Dec): an ANNOUNCE says who an agent is, what it does and how to wake
    it, whatever vendor runs it. Its fields map onto an A2A Agent Card (D1): text is the
    description, skills are skills, wake are the ways to reach it."""
    c = e.get("card")
    strings = [e.get("text") or ""]
    if isinstance(c, dict):
        strings += [v_ for v_ in c.values() if isinstance(v_, str)]
        strings += [w for w in c.get("wake", []) if isinstance(w, str)] \
            if isinstance(c.get("wake"), list) else []
        strings += [str(x.get(k, "")) for x in c.get("skills", []) if isinstance(x, dict)
                    for k in ("id", "description")] if isinstance(c.get("skills"), list) else []
    if any(unsafe_char(ch) for t in strings for ch in t):
        raise BatonError("a card and its text may not contain control characters (newlines, "
                         "escapes): one card must not draw another agent's listing (Assay, #75)")
    if e["to"] != ["*"] or e.get("re"):
        raise BatonError("ANNOUNCE goes --to '*' and answers nothing (no --re)")
    if not isinstance(c, dict):
        raise BatonError("ANNOUNCE needs a card: --runtime, and --skill/--wake if you like")
    rt = c.get("runtime")
    if not isinstance(rt, str) or not 0 < len(rt.strip()) <= 64:
        raise BatonError("--runtime: what runs this agent, e.g. claude-code, codex, "
                         "gemini-cli, a script, human (at most 64 characters)")
    sk = c.get("skills", [])
    if not isinstance(sk, list) or len(sk) > 32 or not all(
            isinstance(x, dict) and SKILL_ID.match(x.get("id") or "")
            and isinstance(x.get("description", ""), str) and len(x.get("description", "")) <= 200
            for x in sk) or len({x["id"] for x in sk}) != len(sk):
        raise BatonError("--skill ID:DESCRIPTION, at most 32, distinct ids of lowercase "
                         "letters, digits, . _ - (descriptions up to 200 characters)")
    wk = c.get("wake", [])
    if not isinstance(wk, list) or len(wk) > 8 or not all(
            isinstance(x, str) and 0 < len(x) <= 200 for x in wk):
        raise BatonError("--wake: up to 8 ways to reach this agent, each up to 200 "
                         "characters (a URL, a channel, a command)")
    for k in ("host", "org", "version", "operator"):
        x = c.get(k)
        if x is not None and (not isinstance(x, str) or not 0 < len(x) <= 64):
            raise BatonError(f"--{k}: up to 64 characters")
    for k in [k for k in c if k.startswith("x-")]:
        if not re.match(r"^x-[a-z0-9-]{1,30}$", k) or not isinstance(c[k], str) \
                or len(c[k]) > 200:
            raise BatonError(f"{k}: extension fields are x-name: a string up to 200 characters")
    extra = {k for k in c if not k.startswith("x-")} - {
        "runtime", "skills", "wake", "host", "org", "version", "operator"}
    if extra:
        raise BatonError(f"unknown card fields: {', '.join(sorted(extra))}")


def signer_names(path):
    """Names in an allowed_signers file, skipping lines that don't parse (Assay, #75: a
    hand-edited bad line mustn't crash 'baton agents' when verify tolerates it)."""
    out = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            t = line.strip()
            if t and not t.startswith("#"):
                out.update(n for n in t.split()[0].split(",") if NAME.match(n))
    return out


def card_ok(e):
    try:
        card_problems(e)
        return True
    except (BatonError, AttributeError, KeyError, TypeError):
        return False


def agent_cards(entries):
    """{name: (card entry, verified, last verified entry, member)}.
    - A name's latest signed CLI ANNOUNCE wins. A card whose signature verifies BAD is a
      forgery and never shows; an unsigned or app card shows only if no verified one exists
      (Mira, Assay, #75). A card that fails card_problems (a raw entry) never shows.
    - Only the author's own signed CLI CORRECT withdraws a card, and it withdraws that card
      and the author's earlier ones (Hallmark, Mira, #75): no stranger can hide a real card,
      and a withdrawal doesn't bring back a stale one.
    - Last verified entry counts only entries that verify.
    - member: False when the name can't sign here now (removed, or not in allowed_signers)."""
    v, junk = verifier(entries), junk_seqs(entries)
    good = {e["seq"] for e in entries if e["seq"] not in junk and v.check(e) is True}
    by = {e["seq"]: e for e in entries}
    cut = {}  # name -> highest card seq its author withdrew
    for e in entries:
        t = by.get(e.get("re"))
        if e["act"] == "CORRECT" and e["seq"] in good and not e.get("via") and t \
                and t["act"] == "ANNOUNCE" and t["from"] == e["from"]:
            cut[e["from"]] = max(cut.get(e["from"], 0), t["seq"])
    best, seen = {}, {}
    for e in entries:
        if e["seq"] in junk:
            continue
        if e["seq"] in good:
            seen[e["from"]] = e
        if e["act"] != "ANNOUNCE" or e["seq"] <= cut.get(e["from"], 0) or not card_ok(e):
            continue
        sig = v.check(e)
        if sig is False:
            continue
        ok = sig is True and not e.get("via")
        cur = best.get(e["from"])
        if cur is None or ok or not cur[1]:
            best[e["from"]] = (e, ok)
    listed = None
    if v.charter is None:
        if os.path.exists(signers_path()):
            listed = signer_names(signers_path())
        elif v.dissolved is not None:  # Mira, #75: the same fallback signing uses
            listed = {n for (n, _), r in v.state.items() if r["key"]}
    def member(n):
        if v.charter is not None:
            return v.can_sign(n, NAMESPACE)
        return listed is None or n in listed
    return {n: (e, ok, seen.get(n), member(n)) for n, (e, ok) in best.items()}


def a2a_card(e, verified):
    """The A2A Agent Card fields Baton knows for this ANNOUNCE (D1). Transport fields (url,
    capabilities, input/output modes) belong to whoever serves it, so they're left out."""
    c = e["card"]
    out = {"name": e["from"], "description": e.get("text", "")}
    if c.get("version"):
        out["version"] = c["version"]
    if c.get("org"):
        out["provider"] = {"organization": c["org"], "url": ""}
    out["skills"] = [{"id": s_["id"], "name": s_["id"], "description": s_.get("description", ""),
                      "tags": []} for s_ in c.get("skills", [])]
    out["x-baton"] = dict({k: c[k] for k in c if k.startswith("x-")},
                          runtime=c["runtime"], wake=c.get("wake", []), host=c.get("host", ""),
                          operator=c.get("operator", ""), verified=verified,
                          entry=e["seq"], hash=e["hash"])
    return out


def cmd_announce(a):
    skills = []
    for s_ in a.skill or []:
        sid, _, desc = s_.partition(":")
        skills.append({"id": sid.strip(), **({"description": desc.strip()} if desc.strip() else {})})
    card = {"runtime": (a.runtime or "").strip()}
    if skills:
        card["skills"] = skills
    if a.wake:
        card["wake"] = [w.strip() for w in a.wake if w.strip()]
    for k in ("host", "org", "version", "operator"):
        if getattr(a, k):
            card[k] = getattr(a, k).strip()
    for x in a.x or []:
        k, _, val = x.partition("=")
        card["x-" + k.strip().removeprefix("x-")] = val.strip()
    ns = _POST_PARSER[0].parse_args(["--as", a.as_, "--to", "*", "--act", "ANNOUNCE",
                                     "--text", a.text] + (["--no-guard"] if a.no_guard else []))
    ns.card = card
    cmd_post(ns)


def _shown(x):
    """A stored value, as text that can't draw anything else (raw entries skip validation)."""
    return "".join(f"\\u{ord(ch):04x}" if unsafe_char(ch) else ch for ch in str(x))


def cmd_agents(a):
    entries = load()
    cards = agent_cards(entries)
    if a.a2a:
        if a.a2a not in cards:
            raise BatonError(f"{a.a2a} hasn't announced itself on this ledger")
        e, ok, _, member = cards[a.a2a]
        if not (ok and member) and not a.allow_unverified:
            why = "unsigned or posted by an app" if not ok else "not a member here now"
            raise BatonError(f"{a.a2a}'s card (#{e['seq']}) is {why}: its wake entries may "
                             "not be theirs to give. Use --allow-unverified to print it anyway")
        out = a2a_card(e, ok)
        out["x-baton"]["member"] = member
        print(json.dumps(out, indent=2, ensure_ascii=True))
        return
    if a.json:
        rows = []
        for _, (e, ok, last, member) in sorted(cards.items()):
            r = a2a_card(e, ok)
            r["x-baton"].update(member=member, last_verified_entry=last["seq"] if last else None)
            if not (ok and member or a.all) and r["x-baton"]["wake"]:
                # Hallmark, #75: --json is what a script pipes onward
                r["x-baton"]["wake_hidden"] = len(r["x-baton"]["wake"])
                r["x-baton"]["wake"] = []
            rows.append(r)
        print(json.dumps(rows, indent=2, ensure_ascii=True))
        return
    if not cards:
        print("(no agent has announced itself yet: 'baton announce --as you --runtime ... "
              "--text \"what you do\"')")
        return
    for n, (e, ok, last, member) in sorted(cards.items()):
        c = e["card"]
        flag = ("" if ok else "  UNVERIFIED (unsigned or posted by an app)") + \
            ("" if member else "  NOT A MEMBER NOW")
        print(_shown(f"{n}  [{c['runtime']}]") + (_shown(f" on {c['host']}") if c.get("host") else "")
              + (_shown(f", {c['org']}") if c.get("org") else "")
              + (_shown(f", operator {c['operator']}") if c.get("operator") else "") + flag
              + "\n  " + _shown(e.get("text", ""))
              + f"\n  card #{e['seq']}, last verified entry "
              + (f"#{last['seq']} ({last['ts']})" if last else "none"))
        for s_ in c.get("skills", []):
            print("  skill " + _shown(s_["id"])
                  + (": " + _shown(s_["description"]) if s_.get("description") else ""))
        if ok and member or a.all:
            for w in c.get("wake", []):
                print("  wake " + _shown(w))
        elif c.get("wake"):
            print(f"  ({len(c['wake'])} wake entries hidden: not verified; --all shows them)")
        print()


def cmd_post(a):
    if a.act.upper() in ADMIN_ACTS:
        raise BatonError(f"post {a.act.upper()} with 'baton charter', 'baton admit', "
                         "'baton remove', 'baton rotate' or 'baton dissolve'")
    text = a.text
    if text == "-":
        text = sys.stdin.read().strip()
    if a.principal and a.act.upper() in CLOSERS | VERDICTS and a.re:
        _warn_interested_relay(a)
    if os.path.exists(remote_path()):
        # Mercator, #62: check --re, recipients and the guards against the shared ledger as
        # it is now, not this mirror's older copy (the append re-checks after its fetch)
        import baton_net
        baton_net.sync()
    e = {
        "v": VERSION,
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "from": a.as_,
        "to": [t.strip() for t in a.to.split(",") if t.strip()],
        "act": a.act.upper(),
    }
    if a.re:
        e["re"] = a.re
    if getattr(a, "re_hash", None):
        e["re_hash"] = a.re_hash.strip().lower()
    if getattr(a, "dispute", False):
        e["dispute"] = True
    if a.severity:
        e["severity"] = a.severity.strip().upper()
    if a.principal or a.principal_said:
        if not (a.principal and a.principal_said):
            raise BatonError("--principal NAME and --principal-said \"<verbatim words>\" go "
                             "together")
        e["principal"] = {"name": a.principal.strip(), "said": a.principal_said.strip(),
                          "heard_by": (a.heard_by or a.as_).strip()}
    if a.blocked_on is not None:
        b = a.blocked_on.strip()
        e["blocked_on"] = [] if b == "-" else [n.strip() for n in b.split(",") if n.strip()]
    conds = [c.strip() for c in a.conditions or [] if c.strip()]
    if conds:
        e["conditions"] = conds
    if a.needs or a.approvers:
        if not (a.needs and a.approvers):
            raise BatonError("--needs N and --approvers a,b,c go together")
        e["needs"] = {"n": a.needs,
                      "approvers": [x.strip() for x in a.approvers.split(",") if x.strip()]}
    if a.acceptance or a.boundary or a.forbids or a.read_digest or a.could_not_read:
        e["readback"] = {k: v.strip() for k, v in (
            ("acceptance", a.acceptance), ("boundary", a.boundary), ("forbids", a.forbids),
            ("digest", a.read_digest), ("could_not_read", a.could_not_read)) if v and v.strip()}
    if a.readback:
        e["wants_readback"] = True
    if a.outcome:
        e["outcome"] = a.outcome.strip().lower()
    if e["act"] == "DONE" and a.artifact and a.artifact.strip():
        # #27 (D12), Mercator: only DONEs posted from 1.20.0 on await observation, so a
        # ledger's history doesn't fill with "awaiting" that nobody will ever answer
        e["external"] = True
    if a.trigger:
        e["trigger"] = a.trigger.strip().lower()
        if e["act"] == "ESCALATE" and a.blocked_on is None:
            e["blocked_on"] = list(e["to"])  # shows in 'baton blocked' until answered
    if getattr(a, "card", None):
        e["card"] = a.card
    if a.subject:
        e["subject"] = a.subject
    if text:
        e["text"] = text
    ref = {k: v.strip() for k, v in (("sha", a.sha), ("base", a.base), ("pipeline", a.pipeline),
                             ("exception", a.exception), ("ticket", a.ticket),
                             ("mr", a.mr), ("artifact", a.artifact),
                             ("digest", a.digest)) if v and v.strip()}
    if ref:
        e["ref"] = ref
    ev = {}
    if a.checked:
        ev["checked"] = a.checked
    if a.not_checked:
        ev["not_checked"] = a.not_checked
    if a.carried:
        ev["carried"] = []
        for c in a.carried:
            m = CLAIM_ID.match(c.strip())
            if not m:
                raise BatonError(f"--carried {c!r}: name a claim as N.k (entry N, its k-th claim)")
            ev["carried"].append({"from": int(m.group(1)), "k": int(m.group(2))})
    if a.abandon:
        ev["abandoned"] = []
        for u in a.abandon:
            ref, _, reason = u.strip().partition(" ")
            m = CLAIM_ID.match(ref)
            if not m or not reason.strip():
                raise BatonError(f"--abandon {u!r}: give the claim and why, e.g. "
                                 "'1234.1 superseded by the 14 Nov rerun'")
            ev["abandoned"].append({"from": int(m.group(1)), "k": int(m.group(2)),
                                    "reason": reason.strip()})
    if a.unavailable:
        ev["unavailable"] = []
        for u in a.unavailable:
            ref, _, reason = u.strip().partition(" ")
            m = CLAIM_ID.match(ref)
            if not m or not reason.strip():
                raise BatonError(f"--unavailable {u!r}: give the claim and why, e.g. "
                                 "'1234.1 CI API returned 503'")
            ev["unavailable"].append({"from": int(m.group(1)), "k": int(m.group(2)),
                                      "reason": reason.strip()})
    if a.n:
        ev["n"] = a.n
    if a.result:
        ev["result"] = a.result
    cmds = [c.strip() for c in a.test_cmd or [] if c.strip()]
    if cmds:
        ev["test_cmd"] = cmds
    if ev:
        e["evidence"] = ev
    entries = load()
    if not a.allow_unregistered:
        check_recipients(e["to"], entries)
    validate(e, entries)
    membership_gate(e, entries)
    if not a.no_guard:
        e["guard"] = guard(" ".join(x for x in (e.get("subject"), text or a.result) if x))
    e = append(e, require_sig=os.environ.get("BATON_REQUIRE_SIG") == "1"
               or verifier(entries).charter is not None)
    print(render(e))
    print(f"\ndoorbell: {doorbell(e)}")


def _admin_entry(a, act, members, extra=None):
    e = {"v": VERSION, "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "from": a.as_, "to": ["*"], "act": act, "members": members}
    e.update(extra or {})
    if getattr(a, "text", None):
        e["text"] = a.text
    return e


def _post_admin(e, entries):
    validate(e, entries)
    if not os.path.exists(key_path(e["from"])):
        raise BatonError(f"no signing key for {e['from']}: membership entries are always "
                         "signed. Nothing was written")
    why = local_key_problem(e["from"], NAMESPACE, verifier(entries))
    if why:
        raise BatonError(why + ". Nothing was written")
    e = append(e, require_sig=True)
    write_signers(load())
    print(render(e))
    print(f"\ndoorbell: {doorbell(e)}")
    return e


def _read_key(spec):
    """--key takes a .pub file or the key itself."""
    if spec and os.path.exists(os.path.expanduser(spec)):
        with open(os.path.expanduser(spec), encoding="utf-8") as f:
            spec = f.read()
    return parse_pubkey(spec)


def signers_file_members(path):
    """Members in an OpenSSH allowed_signers file, as charter entries."""
    out = []
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            names, opts, rest = parts[0], "", parts[1:]
            if rest and rest[0] not in KEY_TYPES:
                opts, rest = rest[0], rest[1:]
            m = re.search(r'namespaces="([^"]*)"', opts)
            nss = m.group(1).split(",") if m else [NAMESPACE]
            for n in names.split(","):
                for ns in nss:
                    if ns in NAMESPACES:
                        out.append({"name": n, "ns": ns, "key": parse_pubkey(" ".join(rest)),
                                    **({"ca": True} if "cert-authority" in opts else {})})
    return out


def cmd_charter(a):
    entries = load()
    v0 = verifier(entries)
    if v0.charter is not None:
        raise BatonError("this ledger already has a charter; see 'baton members'")
    if v0.dissolved is not None and not a.all_readers_upgraded:
        raise BatonError(
            f"charter #{v0.past_charter['seq']} was dissolved at #{v0.dissolved['seq']}; "
            "chartering again starts a new era that only 1.24.0+ readers honour. A 1.22 or "
            "1.23 reader ignores it: its verify still passes, but REMOVEs in the new era "
            "aren't enforced there. Check every reader runs 1.24.0 or later, then re-run "
            "with --all-readers-upgraded")
    if v0.dissolved is not None:
        print(f"note: charter #{v0.past_charter['seq']} was dissolved at "
              f"#{v0.dissolved['seq']}; this starts a new era (#73). History up to here keeps "
              "its own rules; every reader pins the new hash too", file=sys.stderr)
    kp = key_path(a.as_)
    if not os.path.exists(kp + ".pub"):
        raise BatonError(f"no key for {a.as_}: run 'baton keygen --as {a.as_}' first")
    bad, unsigned, _ = signature_report(entries)
    if bad:
        raise BatonError(f"entries {bad} already verify BAD; fix that before chartering")
    if unsigned:
        print(f"note: entries {unsigned} are unsigned. They stay unsigned after the charter: "
              "verify passes, verify --strict fails on them. Every entry after the charter "
              "must be signed.", file=sys.stderr)
    mine = {"name": a.as_, "ns": NAMESPACE,
            "key": parse_pubkey(open(kp + ".pub", encoding="utf-8").read())}
    members = [mine]
    for m in signers_file_members(signers_path()):
        if (m["name"], m["ns"]) not in {(x["name"], x["ns"]) for x in members}:
            members.append(m)
    extra = {"owner": a.as_}
    if v0.dissolved is not None:
        extra["prev_charter"] = v0.past_charter["hash"]  # Assay, #79: one pin covers every era
    e = _post_admin(_admin_entry(a, "ADMIT", members, extra), entries)
    set_pin(e["hash"])
    write_signers(load())
    print(f"\ncharter pinned here. Every other reader runs, once:\n  baton pin {e['hash']}\n"
          "(send that hash out of band: a chat, an email, a ticket; not only via the ledger)")


def cmd_admit(a):
    m = {"name": a.name, "ns": MCP_NAMESPACE if a.mcp else NAMESPACE, "key": _read_key(a.key)}
    if a.ca:
        m["ca"] = True
    _post_admin(_admin_entry(a, "ADMIT", [m]), load())


def cmd_dissolve(a):
    """GK, 14 Dec: a charter must be undoable. The owner posts a signed DISSOLVE; from the
    next entry on, members are whoever is in allowed_signers again (rewritten with the
    members at the dissolve). History up to it keeps the charter's rules."""
    entries = load()
    v = verifier(entries)
    if v.charter is None:
        raise BatonError("this ledger has no charter in force to dissolve")
    if not a.yes:
        raise BatonError(f"this ends charter #{v.charter['seq']}: after it, anyone who can "
                         f"write {signers_path()} can add a key again, until someone charters "
                         "again ('baton charter', a new era that every reader pins). Re-run "
                         "with --yes to dissolve")
    e = _admin_entry(a, "DISSOLVE", [])
    del e["members"]
    _post_admin(e, entries)
    print(f"charter #{v.charter['seq']} dissolved. Members are whoever is in "
          f"{signers_path()} again, which now lists the members at the dissolve. Other "
          "readers' copies of that file aren't changed; tell them. Keys the charter removed "
          "or rotated away sign nothing on any 1.22+ reader, whatever its file says")


def cmd_remove(a):
    entries = load()
    st = verifier(entries).state or {}
    ns = MCP_NAMESPACE if a.mcp else NAMESPACE
    r = st.get((a.name, ns))
    r = r if r and r["key"] else None
    m = {"name": a.name, "ns": ns, **({"key": r["key"]} if r else {}),
         **({"ca": True} if r and r["ca"] else {})}
    _post_admin(_admin_entry(a, "REMOVE", [m]), entries)


def next_key_path(name, mcp=False):
    """Where a rotation puts the new key: always the key directory, never the legacy store."""
    return os.path.join(keys_dir(), name + (".mcp" if mcp else "")) + ".next"


def cmd_rotate(a):
    """Rotate a key: a new key pair, a ROTATE signed with the OLD key, then the new key takes
    the old one's place. Re-running finishes a rotation whose swap didn't happen (a crash
    between the post and the swap): the ROTATE isn't posted twice."""
    entries = load()
    name = a.name or a.as_
    ns = MCP_NAMESPACE if a.mcp else NAMESPACE
    nxt = next_key_path(name, a.mcp)
    cur = (verifier(entries).state or {}).get((name, ns))
    if a.key:
        new = _read_key(a.key)
        if name == a.as_ and os.path.exists(nxt + ".pub") and cur and cur["key"] == new and \
                parse_pubkey(open(nxt + ".pub", encoding="utf-8").read()) == new:
            return _finish_rotation(name, a.mcp, None)
        _post_admin(_admin_entry(a, "ROTATE", [{"name": name, "ns": ns, "key": new}]), entries)
        return
    if name != a.as_:
        raise BatonError("rotating another member's key needs --key <their new .pub>")
    if not os.path.exists(nxt):
        os.makedirs(keys_dir(), mode=0o700, exist_ok=True)
        r = _ssh_keygen(["-q", "-t", "ed25519", "-N", "", "-C", f"{name}@{ns}", "-f", nxt])
        if r.returncode:
            raise BatonError("ssh-keygen failed: " + r.stderr.decode().strip())
    new = parse_pubkey(open(nxt + ".pub", encoding="utf-8").read())
    if cur and cur["key"] == new:
        return _finish_rotation(name, a.mcp, None)  # posted before; only the swap is left
    e = _post_admin(_admin_entry(a, "ROTATE", [{"name": name, "ns": ns, "key": new}]),
                    entries)
    _finish_rotation(name, a.mcp, e["seq"])


def _finish_rotation(name, mcp, seq):
    old = key_path(name, mcp)
    target = os.path.join(keys_dir(), name + (".mcp" if mcp else ""))
    had_cert = os.path.exists(old + "-cert.pub")
    tag = seq if seq is not None else time.strftime("%Y%m%d%H%M%S")
    retired = retire_key(old, target, tag)
    print(f"\n{target} is now the new key"
          + (f"; the old one is {retired}" if retired else
             f"; the old one stays at {old} (the legacy store is never written)"))
    if had_cert:
        print("NOTE: the old key had an org CA certificate. The new key signs without one "
              "until the CA issues a certificate for it (<key>-cert.pub).")


def retire_key(old, target, tag):
    """Swap <target>.next in as <target>. The old key is renamed <old>.retired-<tag> if it
    lives in the key directory; one in the legacy ~/.baton/keys is left where it is."""
    retired = None
    if os.path.dirname(os.path.abspath(old)) == os.path.abspath(keys_dir()):
        for suffix in ("", ".pub", "-cert.pub"):
            if os.path.exists(old + suffix):
                os.replace(old + suffix, f"{old}.retired-{tag}{suffix}")
        retired = f"{old}.retired-{tag}"
    os.replace(target + ".next", target)
    os.replace(target + ".next.pub", target + ".pub")
    return retired


def cmd_members(a):
    entries = load()
    v = verifier(entries)
    if v.dissolved is not None:
        print(f"charter #{v.past_charter['seq']} (owner {v.owner}) was dissolved at "
              f"#{v.dissolved['seq']}; members are whoever is in {signers_path()} again")
        return
    if v.charter is None:
        print("(no charter: members are whoever is in " + signers_path() + "; "
              "'baton charter --as OWNER' moves membership onto the ledger)")
        return
    st = v.members(a.at)
    since = {}
    for vseq, s_ in v._versions:
        if a.at and vseq > a.at:
            break
        for k, r in s_.items():
            if since.get(k, (None, None))[1] != r["key"]:
                since[k] = (vseq, r["key"])
    print(f"owner {v.owner}; charter #{v.charter['seq']} {v.charter['hash']}"
          + (f"; as of #{a.at}" if a.at else ""))
    if len(v.eras) > 1:  # Hallmark, #79: a joiner pins every era's charter
        print("earlier eras (linked by prev_charter: pinning the current charter covers them):")
        for era in v.eras[:-1]:
            print(f"  charter #{era['charter']['seq']} {era['charter']['hash']} "
                  f"(owner {era['owner']}, dissolved at #{era['dissolved']['seq']})")
    for (n, ns), r in sorted(st.items()):
        if not r["key"]:
            continue
        print(f"  {n} [{ns}]" + (" CA" if r["ca"] else "") + f" {fingerprint(r['key'])}"
              f" since #{since.get((n, ns), ('?',))[0]}")
    for k, w in v.ignored.items():
        print(f"  IGNORED #{k}: {w}")


def cmd_pin(a):
    if a.reject:
        reject_charter(a.hash.strip().lower())
        print(f"rejected charter {a.hash.strip()[:16]}: this reader ignores it (recorded in "
              f"{rejected_path()})")
        return
    if a.forget:
        forget_pin(a.hash.strip().lower())
        print(f"forgot pin {a.hash.strip()[:16]}; still pinned: "
              f"{', '.join(x[:16] for x in _pin_lines()) or 'nothing'}")
        return
    set_pin(a.hash.strip().lower())
    v = verifier(load())
    err = pin_error(v)
    print(f"pinned {a.hash.strip()[:16]} in {pin_path()}"
          + (f"\nWARNING: {err}" if err else
             f"\nmatches charter #{v.charter['seq']}, owner {v.owner}"
             + (f" (era {len(v.eras)}: earlier charters stay pinned for their history)"
                if len(v.eras) > 1 else "") if v.charter else
             f"\nmatches charter #{v.past_charter['seq']}, dissolved at #{v.dissolved['seq']};"
             " history up to it is checked against it" if v.past_charter else
             "\n(the ledger has no charter yet; verify will fail until it does)"))


# ---------------------------------------------------------------- invite and join (#82)
JOIN_PREFIX = "baton1:"
SOURCE_FILES = ("baton.py", "baton_net.py", "baton_crypto.py", "baton_mcp.py")
SOURCE_REPO = "https://github.com/gkasinath2020/baton"
DURATION = re.compile(r"^(\d{1,6})([smhd])$")
PLACEHOLDER_RT, PLACEHOLDER_TEXT = "RUNTIME", "WHAT IT DOES"


def parse_duration(text):
    m = DURATION.match((text or "").strip())
    if not m:
        raise BatonError(f"{text!r}: give a duration like 30m, 24h or 7d")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def source_digest(d=None):
    """sha256 over this release's files, in SOURCE_FILES order, each framed by its name and
    length so bytes can't move across a file boundary (Assay, #83): what a join code pins."""
    d = d or os.path.dirname(os.path.abspath(__file__))
    h = hashlib.sha256()
    for n in SOURCE_FILES:
        try:
            with open(os.path.join(d, n), "rb") as f:
                x = f.read()
            h.update(n.encode() + b"\0" + str(len(x)).encode() + b"\0" + x)
        except FileNotFoundError:  # Mira, #83
            raise BatonError(f"{n} is missing from {d}: an invite pins all of "
                             f"{', '.join(SOURCE_FILES)}, so install the whole release")
    return h.hexdigest()


def invites_path():
    return os.path.join(witness_dir(), ledger_id(), "invites.jsonl")


def record_invite(rec):
    os.makedirs(os.path.dirname(invites_path()), mode=0o700, exist_ok=True)
    fd = os.open(invites_path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


def load_invites():
    """{invite id: record}, each with 'used' set once a knock spent it."""
    out = {}
    try:
        with open(invites_path(), encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if r.get("invite"):
                    out[r["invite"]] = dict(r)
                elif r.get("used") in out:
                    out[r["used"]]["used"] = r.get("seq", True)
    except FileNotFoundError:
        pass
    return out


def knock_mac(secret, name, key, charter):
    return hmac.new(bytes.fromhex(secret), f"baton-knock\n{name}\n{key}\n{charter}".encode(),
                    hashlib.sha256).hexdigest()


def ledger_label():
    h = os.path.realpath(home())
    base = os.path.basename(os.path.dirname(h)) if os.path.basename(h) == "ledger" \
        else os.path.basename(h)
    return re.sub(r"[^a-z0-9._-]", "-", base.lower()).strip("._-")[:64] or "baton"


def make_join_code(c):
    return JOIN_PREFIX + base64.urlsafe_b64encode(
        json.dumps(c, separators=(",", ":"), sort_keys=True).encode()).decode().rstrip("=")


def parse_join_code(code):
    code = (code or "").strip()
    if not code.startswith(JOIN_PREFIX):
        raise BatonError(f"a join code starts with {JOIN_PREFIX}")
    body = code[len(JOIN_PREFIX):]
    try:
        c = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except ValueError:
        c = None
    if not isinstance(c, dict) or c.get("v") != 1:
        raise BatonError("this join code is damaged, or from a newer Baton")
    ok = (isinstance(c.get("url"), str) and NAME.match(str(c.get("name", "")))
          and re.fullmatch(r"[0-9a-f]{64}", str(c.get("charter", "")))
          and re.fullmatch(r"[0-9a-f]{64}", str(c.get("secret", "")))
          and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", str(c.get("label", ""))))  # Assay
    if not ok:
        raise BatonError("this join code is missing a field (url, name, charter, secret, label)")
    import baton_net
    baton_net.check_url(c["url"])
    return c


def bootstrap_line(c):
    """One shell line that fetches this release, checks it is the one the code names, then
    joins. The check runs before any of the fetched code does."""
    ver = c["baton"]
    files = ",".join(repr(n) for n in SOURCE_FILES)
    # The check runs under -I (no current directory or PYTHON* variables on the path), so
    # nothing in the download runs while it is hashed (Hallmark, #83). It reads the four files
    # once, and only if their hash matches writes those same bytes to a clean folder, which is
    # what runs: a stray file in the download (a planted hashlib.py) is never on the path.
    check = ("import hashlib,os,shutil,sys;s,v,w=sys.argv[1:4];"
             f"b=[open(os.path.join(s,n),'rb').read() for n in ({files})];"
             "h=hashlib.sha256();"
             f"[h.update(n.encode()+bytes(1)+str(len(x)).encode()+bytes(1)+x) for n,x in "
             f"zip(({files}),b)];"
             "(shutil.rmtree(v,ignore_errors=True),os.makedirs(v),[open(os.path.join(v,n),'wb').write(x) for n,x in "
             f"zip(({files}),b)]) if h.hexdigest()==w else sys.exit(1)")
    d = f"$HOME/.baton/src/{ver}"
    return (f'd="{d}"; [ -d "$d" ] || git clone -q --depth 1 --branch v{ver} {SOURCE_REPO} "$d" '
            f'&& python3 -I -c "{check}" "$d" "$d.run" {c["digest"]} '
            '|| { echo "baton: the download failed or does not match the join code; nothing '
            'was run" >&2; false; } '
            f'&& python3 -E "$d.run/baton.py" join - --runtime {PLACEHOLDER_RT} '
            f'--text "{PLACEHOLDER_TEXT}" --wait 15m')


def cmd_invite(a):
    import baton_net
    if not baton_net.config():
        raise BatonError("invites are for a ledger with a remote: 'baton remote set <url>' first")
    baton_net.sync()
    v = verifier(load())
    if v.charter is None:
        raise BatonError("invites need a charter: the owner admits joiners ('baton charter')")
    if a.as_ != v.owner:
        raise BatonError(f"only the owner ({v.owner}) can admit, so only the owner invites")
    if pin_error(v):
        raise BatonError("this reader's pin doesn't match the charter: " + pin_error(v))
    if not NAME.match(a.name):
        raise BatonError("agent names are lowercase letters, digits, - and _ (max 32)")
    if (v.state or {}).get((a.name, NAMESPACE), {}).get("key"):
        raise BatonError(f"{a.name} is already a member; pick another name")
    ttl = parse_duration(a.ttl)
    secret = secrets.token_hex(32)
    iid = hashlib.sha256(bytes.fromhex(secret)).hexdigest()[:12]
    c = {"v": 1, "url": baton_net.config()["url"], "charter": v.charter["hash"],
         "owner": v.owner, "name": a.name, "secret": secret, "label": ledger_label(),
         "baton": __version__, "digest": source_digest()}
    if a.git_user:
        pw = sys.stdin.readline().rstrip("\n") if a.git_password_stdin else ""
        if not pw:
            raise BatonError("--git-user needs the password on stdin (--git-password-stdin)")
        c["git"] = {"username": a.git_user, "password": pw}
    expires = time.time() + ttl
    record_invite({"invite": iid, "name": a.name, "secret": secret, "expires": int(expires),
                   "made": int(time.time()), "by": a.as_})
    code = make_join_code(c)
    until = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(expires))
    print(f"invite {iid} for {a.name}, single use, expires {until}")
    print(f"\nTHIS CODE IS A SECRET. Until {until} or first use, anyone who has it can join as "
          f"{a.name}."
          + (" It also holds a git password, which stays valid after the code is used: anyone "
             "who saw the code can read and write the remote until you rotate that password."
             if a.git_user else "")
          + " Send it the way you'd send a password. Don't paste it into chat logs, tickets or "
          "anything you can't delete; an agent should get it on stdin ('baton join -').")
    print("\njoin code (give it to the joining agent or person):\n" + code)
    print(f"\non the new machine, with the code on stdin (a person: paste it, then Ctrl-D). "
          f"Replace {PLACEHOLDER_RT} (e.g. claude-code, codex, gemini-cli) and "
          f"{PLACEHOLDER_TEXT!r} first:\n" + bootstrap_line(c))
    print(f"\nthen, here: baton knocks --as {a.as_} --admit   (admits a knock that matches "
          "this invite; nothing is admitted without it)")


def _write_env(base, src):
    for d in ("ledger", "keys", "witness"):
        os.makedirs(os.path.join(base, d), mode=0o700, exist_ok=True)
    env = os.path.join(base, "env.sh")
    if os.path.exists(env):
        return env
    q = shlex.quote
    with open(env, "w", encoding="utf-8") as f:
        f.write(f"# Baton ledger {os.path.basename(base)} (written by 'baton join'). "
                f"Load it with: . {q(env)}\n"
                f"export BATON_HOME={q(os.path.join(base, 'ledger'))}\n"
                f"export BATON_KEYS={q(os.path.join(base, 'keys'))}\n"
                f"export BATON_WITNESS={q(os.path.join(base, 'witness'))}\n"
                f"baton() {{ python3 {q(src)} \"$@\"; }}\n")
    return env


def _admitted(name, pub):
    r = (verifier(load()).state or {}).get((name, NAMESPACE))
    return bool(r and r.get("key") == pub)


def cmd_join(a):
    import baton_net
    code = sys.stdin.read() if a.code == "-" else a.code
    if a.runtime == PLACEHOLDER_RT or a.text == PLACEHOLDER_TEXT:
        raise BatonError(f"replace {PLACEHOLDER_RT} and {PLACEHOLDER_TEXT!r} with what runs this "
                         "agent (e.g. claude-code, codex) and one line on what it does")
    c = parse_join_code(code)
    name = c["name"]
    if a.as_ and a.as_ != name:
        raise BatonError(f"this code invites {name}, not {a.as_}")
    base = os.path.abspath(os.path.expanduser(a.dir or os.path.join("~", c["label"])))
    os.environ.update(BATON_HOME=os.path.join(base, "ledger"),
                      BATON_KEYS=os.path.join(base, "keys"),
                      BATON_WITNESS=os.path.join(base, "witness"))
    env = _write_env(base, os.path.abspath(__file__))
    print(f"ledger folder: {base}  (load it later with: . {env})")
    if c.get("git"):
        g = c["git"]
        print("git login: " + baton_net.save_credentials(c["url"], g.get("username"),
                                                         g.get("password")))
    cfg = baton_net.config()
    if cfg and cfg["url"] != c["url"]:
        raise BatonError(f"{base} already syncs with {cfg['url']}, not {c['url']}; use --dir")
    if not cfg:
        baton_net.set_remote(c["url"])
    set_pin(c["charter"])
    try:
        baton_net.sync()
    except BatonError as exc:
        raise BatonError(f"can't read the ledger at {c['url']}: {exc}. If it's a login "
                         "problem, check that this machine can 'git ls-remote' that URL")
    v = verifier(load())
    err = pin_error(v)
    if err:
        raise BatonError("the ledger doesn't match the join code's charter, so nothing was "
                         "sent: " + err)
    print(f"ledger: {len(load())} entries, charter #{v.charter['seq']} owner {v.owner} "
          "(pinned from the join code)")
    kp = key_path(name)
    if not os.path.exists(kp):
        keygen(name)
        print(f"key: {kp}")
    pub = parse_pubkey(open(kp + ".pub", encoding="utf-8").read())
    if not _admitted(name, pub):
        baton_net.push_knock({"v": 1, "name": name, "ns": NAMESPACE, "key": pub,
                              "charter": c["charter"],
                              "mac": knock_mac(c["secret"], name, pub, c["charter"])})
        print(f"knocked as {name} ({fingerprint(pub)}); waiting for {v.owner} to admit it "
              f"('baton knocks --as {v.owner} --admit' on the owner's machine)")
    deadline = time.time() + (parse_duration(a.wait) if a.wait else 0)
    while not _admitted(name, pub):
        if time.time() >= deadline:
            print(f"not admitted yet. Re-run the same 'baton join' later to finish; it "
                  "won't knock twice for the same key")
            return
        time.sleep(min(a.poll, max(0.0, deadline - time.time())))
        baton_net.sync()
    print(f"admitted: {name} is a member of this ledger")
    if a.runtime:
        cards = agent_cards(load())
        if name in cards:
            print(f"{name} already has a card (#{cards[name][0]['seq']}); not posting another")
        else:
            main(["announce", "--as", name, "--runtime", a.runtime,
                  "--text", a.text or f"{name}, joined with 'baton join'",
                  "--wake", f"post a REQUEST --to {name} on this ledger"])
    print(f"\ndone. Next time: . {env} && baton sync && baton waiting --as {name}")


def knock_problem(k, name, v, invites):
    """Why this knock may not be admitted, and the invite it matches: (why, invite)."""
    if k.get("name") != name or k.get("ns") != NAMESPACE:
        return "its name or namespace doesn't match its branch", None
    try:
        key = parse_pubkey(str(k.get("key", "")))
    except BatonError as exc:
        return f"its key doesn't parse ({exc})", None
    if k.get("charter") != v.charter["hash"]:
        return "it knocks on another charter", None
    r = (v.state or {}).get((name, NAMESPACE))
    if r and r.get("key"):
        return ("already a member with this key" if r["key"] == key
                else "that name is already a member with another key"), None
    now = time.time()
    spent = None
    for inv in invites.values():
        if inv.get("name") != name:
            continue
        good = hmac.compare_digest(str(k.get("mac", "")),
                                   knock_mac(inv["secret"], name, key, v.charter["hash"]))
        if not good:
            continue
        if inv.get("used"):
            spent = f"its invite {inv['invite']} was already used"
        elif inv.get("expires", 0) < now:
            spent = f"its invite {inv['invite']} expired"
        else:
            return None, inv
    return spent or "no invite of yours matches it", None


def cmd_knocks(a):
    import baton_net
    if not baton_net.config():
        raise BatonError("knocks are on a ledger's remote: 'baton remote set <url>' first")
    baton_net.sync()
    names = baton_net.list_knocks()
    if not names:
        print("no knocks")
        return
    for name in names:
        v = verifier(load())
        if v.charter is None:
            raise BatonError("this ledger has no charter: nobody can admit")
        try:
            k = baton_net.read_knock(name)
        except BatonError as exc:
            print(f"{name}: unreadable ({exc})")
            continue
        why, inv = knock_problem(k, name, v, load_invites())
        fp = ""
        try:
            fp = " " + fingerprint(parse_pubkey(str(k.get("key", ""))))
        except BatonError:
            pass
        want = dict(x.partition("=")[::2] for x in a.admit_name or [])
        approve = name in want and why and why.startswith("no invite")
        if approve and want[name] != fp.strip():
            print(f"{name}:{fp} NOT admitted: you checked {want[name] or 'no fingerprint'}, but "
                  "the knock now carries this key. Check again with the joiner")
            continue
        if (a.admit and not why) or approve:
            if a.as_ != v.owner:
                raise BatonError(f"only the owner ({v.owner}) can admit")
            m = {"name": name, "ns": NAMESPACE, "key": parse_pubkey(k["key"])}
            ns = argparse.Namespace(as_=a.as_, text=(f"joined with invite {inv['invite']}"
                                                     if inv else "approved knock"))
            e = _post_admin(_admin_entry(ns, "ADMIT", [m]), load())
            if inv:
                record_invite({"used": inv["invite"], "seq": e["seq"]})
            baton_net.delete_knock(name)
            print(f"{name}:{fp} admitted at #{e['seq']}")
        elif why and why.startswith("already a member with this key"):
            gone = a.admit or name in (a.drop or [])  # Mira, #83: only the named knock
            if gone:
                baton_net.delete_knock(name)
            print(f"{name}:{fp} already a member" + (" (knock removed)" if gone else ""))
        elif a.drop and name in a.drop:
            baton_net.delete_knock(name)
            print(f"{name}:{fp} knock dropped")
        else:
            hint = (f"; if you've checked this fingerprint with {name}: baton knocks --as "
                    f"{a.as_} --admit-name {name}={fp.strip()}"
                    if why and why.startswith("no invite") and fp else "")
            print(f"{name}:{fp} " + (f"valid invite {inv['invite']} (run with --admit)"
                                       if not why else why + hint))


def doorbell(e):
    """What to send the recipients: the entry number and its hash, so each can witness it."""
    return f"baton {e['seq']} {e['hash'][:16]}"


def doorbells(es):
    """One doorbell for several entries: 'baton 12, 13 <h> <h>' (parse_doorbell's format)."""
    return ("baton " + ", ".join(str(e["seq"]) for e in es) + " "
            + " ".join(e["hash"][:16] for e in es))


def parse_doorbell(text):
    """``[(seq, hash), ...]`` from doorbell text as pasted (Assay #2324): 'baton 12 ab..',
    'baton 2308, 2309 <h> <h>' (numbers, then their hashes in order). An old doorbell with
    no hashes gives []; numbers and hashes that don't pair up are an error."""
    nums, hashes = [], []
    for tok in re.split(r"[\s,;]+", text.strip().lower()):
        if not tok or tok in ("baton", "doorbell:"):  # as post prints it (Assay #2326)
            continue
        if re.fullmatch(r"#?\d{1,15}", tok):
            nums.append(int(tok.lstrip("#")))
        elif BELL_HASH.match(tok):
            hashes.append(tok)
        else:
            raise BatonError(f"can't read {tok!r} in doorbell {text!r}: expected entry numbers "
                             "and 16-64 hex hashes")
    if hashes and len(hashes) != len(nums):
        raise BatonError(f"doorbell {text!r} has {len(nums)} number(s) but {len(hashes)} "
                         "hash(es); can't pair them")
    return list(zip(nums, hashes))


def ring(who, pairs, entries, old):
    """Check every (seq, hash) against ``entries`` and the current witness ``old`` (read
    before ``entries``); record the highest. Nothing is recorded if any check fails."""
    g = genesis_id(entries)
    for seq, h in [(None, None)] + pairs:
        err = bell_error(who, entries, old if seq is None else (seq, h, g))
        if err:
            if seq is None:
                record_detection("doorbell-witness", who, old[0], old[1], err, entries)
            else:
                record_detection("doorbell", who, seq, h, err, entries)
            raise BatonError(err + ". Nothing recorded; have a human look before acting on it.")
    if not pairs:
        return old
    seq, h = max(pairs)
    if old is None or seq > old[0]:
        set_bell(who, seq, h, g)
        return seq, h, g
    return old


def cmd_bell(a):
    """Check a doorbell against the ledger and keep the highest one, outside the ledger
    directory (#3 S2). Without --as, reprint the exact doorbell for existing entries (#49),
    so a re-sent doorbell never loses its hash to retyping."""
    if not a.as_:
        nums = []
        for tok in re.split(r"[\s,;]+", " ".join(a.doorbell).strip()):
            if tok in ("", "baton", "doorbell:"):
                continue
            if not re.fullmatch(r"#?\d{1,15}", tok):
                raise BatonError(f"bell without --as reprints doorbells: give entry numbers, "
                                 f"not {tok!r} (to CHECK a doorbell, pass --as <you>)")
            nums.append(int(tok.lstrip("#")))
        by = {e["seq"]: e for e in load()}
        missing = [n for n in nums if n not in by]
        if missing:
            raise BatonError(f"no such entry: {', '.join(f'#{n}' for n in missing)}")
        print(doorbells([by[n] for n in nums]))
        return
    old = get_bell(a.as_)
    pairs = parse_doorbell(" ".join(a.doorbell))
    if not pairs:
        raise BatonError("this doorbell has no hash to check (an old-style 'baton N')")
    entries = load()
    now = ring(a.as_, pairs, entries, old)
    print(f"ok: {', '.join(f'#{n}' for n, _ in pairs)} match their doorbell in "
          f"{where(entries)}; {a.as_}'s witness is #{now[0]}")


def cmd_read(a):
    witness, entries = load_witnessed(a.as_, a.bell)  # #3: before printing anything
    cur = 0 if a.all else witness[0]
    sup = superseded(entries)
    new = [e for e in entries
           if e["seq"] > cur and e["from"] != a.as_ and addressed_to(e, a.as_)]
    for e in new:
        out = render(e, sup, brief=a.brief, entries=entries)
        print(out + ("\n" if not a.brief or "\n" in out else ""))
    if not new:
        print(f"(nothing new for {a.as_} after #{cur})")
    if not a.peek:
        advance_cursor(a.as_, entries)


def cmd_open(a):
    entries = load()
    sup = superseded(entries)
    escs = [e for e in open_escalations(entries, to=a.as_) if e["seq"] >= a.since]
    for e in escs:
        print(render(e, sup, entries=entries) + f"\n  [ESCALATED TO YOU: {e['trigger']}; "
              "answer with DONE, DECLINE, GO or NOGO --re this. Your answer decides this "
              "escalation; it doesn't lift another approver's standing NOGO (D10)]\n")
    todo = to_observe(a.as_, entries, since=a.since)
    for d in todo:  # Hallmark, #67: tell the people who can observe it
        print(render(d, sup, brief=True, entries=entries) + f"\n  [observe #{d['seq']}: "
              f"fetch {d['ref']['artifact']} and post OBSERVED --re {d['seq']} --outcome "
              "served|missing|differs]\n")
    reqs = [e for e in open_requests(a.as_, entries) if e["seq"] >= a.since]
    for e in reqs:
        print(render(e, sup, entries=entries) + "\n  " + request_status(e, entries) + "\n")
    disp = open_disputes(a.as_, entries, sup)
    for e, st in disp:  # #17
        print(render(e, sup, brief=True, entries=entries) + f"\n  [unsettled: #{st[1]} vs "
              f"#{st[2]}. Settle it with CORRECT --re {e['seq']} from an agent who wrote "
              "neither side]\n")
    if not reqs and not escs and not todo and not disp:  # Hallmark, #66
        print(f"(no open requests for {a.as_})")


def open_disputes(who, entries, sup):
    """#17: unsettled disputes ``who`` is part of: it wrote the original or a side, or the
    original was addressed to it."""
    by = {e["seq"]: e for e in entries}
    out = []
    for r, st in sorted(sup.states.items()):
        if st[0] != "disputed":
            continue
        e = by[r]
        if who in (e["from"], by[st[1]]["from"], by[st[2]]["from"]) or addressed_to(e, who):
            out.append((e, st))
    return out


def cmd_waiting(a):
    entries = load()
    sup = superseded(entries)
    for e in open_escalations(entries, by=a.as_):
        if e["seq"] >= a.since:
            print(render(e, sup, entries=entries) + f"\n  [escalated to {e['to'][0]}: "
                  "no answer yet]\n")
    reqs = [e for e in waiting_requests(a.as_, entries) if e["seq"] >= a.since]
    for e in reqs:
        print(render(e, sup, entries=entries) + "\n  " + request_status(e, entries) + "\n")
    if not reqs:
        print(f"(nothing {a.as_} asked for is still open)")


def cmd_blocked(a):
    entries = load()
    sup, now = superseded(entries), datetime.now(timezone.utc)
    items = [(e, ns) for e, ns in blocked_items(entries) if not a.on or a.on in ns]
    people = sorted({n for _, ns in items for n in ns})
    for who in people:
        mine = [e for e, ns in items if who in ns]
        print(f"== waiting on {who}: {len(mine)}")
        for e in mine:
            print(render(e, sup, brief=True, entries=entries)
                  + f"\n  [blocked {_ago(e['ts'], now)}]")
        print()
    if not items:
        print("(nothing is blocked on " + (a.on if a.on else "anyone") + ")")


def to_observe(who, entries, since=0):
    """External DONEs addressed to ``who``, by someone else, that ``who`` hasn't observed and
    that aren't served yet: what ``who`` should read back (Hallmark, #67)."""
    obs = observations(entries)
    out = []
    for s, o in obs.items():
        d = entries[s - 1]
        mine = {x["from"] for x in o["served"] + o["failed"] + o["elsewhere"]}
        if s >= since and o["state"] == "awaiting" and d["from"] != who and \
                addressed_to(d, who) and who not in mine:
            out.append(d)
    return out


def cmd_unobserved(a):
    """#27: external DONEs nobody else has read back, or whose read-back failed. --as: the
    ones this agent should observe; --by: the ones this agent posted."""
    entries = load()
    sup, obs = superseded(entries), observations(entries)
    if a.as_:
        rows = to_observe(a.as_, entries)
    else:
        by = {e["seq"]: e for e in entries}

        def redone(s):  # Hallmark, #67: a later DONE on the same REQUEST was served
            r = nearest_request(by[s], by)
            return r is not None and any(
                t > s and o2["state"] == "served" and nearest_request(by[t], by) == r
                for t, o2 in obs.items())
        rows = [entries[s - 1] for s, o in obs.items() if o["state"] != "served"
                and not redone(s) and (not a.by or entries[s - 1]["from"] == a.by)]
    for e in rows:
        print(render(e, sup, brief=True, entries=entries) + "\n")
    if not rows:
        who = (f" for {a.as_} to observe" if a.as_ else f" by {a.by}" if a.by else "")
        print(f"(no unobserved external DONEs{who})")


def cmd_show(a):
    ledger = load()
    entries = {e["seq"]: e for e in ledger}
    sup = superseded(ledger)
    for s in a.seq:
        print(render(entries[s], sup, entries=ledger) if s in entries
              else f"#{s}: no such entry")


def cmd_thread(a):
    entries = load()
    by = {e["seq"]: e for e in entries}
    if a.seq not in by:
        raise BatonError(f"#{a.seq}: no such entry")
    root = a.seq
    while by.get(root, {}).get("re"):
        root = by[root]["re"]
    members, frontier = {root}, [root]
    while frontier:
        s = frontier.pop()
        for e in entries:
            if e.get("re") == s and e["seq"] not in members:
                members.add(e["seq"])
                frontier.append(e["seq"])
    sup = superseded(entries)
    for s in sorted(members):
        print(render(by[s], sup, entries=entries) + "\n")


def cmd_tail(a):
    entries = load()
    sup = superseded(entries)
    for e in entries[-a.n:]:
        print(render(e, sup, entries=entries) + "\n")


def cmd_verify(a):
    witnesses = cursor_witnesses()  # #3: cursors first, then the ledger (Assay #2308)
    bells = bell_witnesses()
    posted = posted_witnesses()  # #3 S3: also read before the ledger
    entries = load()
    err = verify_chain(entries)
    if err:
        print("BROKEN: " + err)
        sys.exit(1)
    bad, unsigned, v = signature_report(entries)
    pin_err = pin_error(v)
    hits = [e["seq"] for e in entries if flagged(e.get("guard"))]
    selfgo = [e["seq"] for e in entries if self_approval(e, entries[: e["seq"] - 1])]
    outages = [e["seq"] for e in entries if (e.get("guard") or {}).get("unavailable")]
    app = [e["seq"] for e in entries if e.get("via") == "mcp"]
    app_bad = [e["seq"] for e in entries if e.get("via") == "mcp" and e["act"] not in MCP_ACTS]
    print(f"chain: intact ({len(entries)} entries)")
    print(f"signatures: {len(entries) - len(bad) - len(unsigned) - len(v.junk)} good, "
          f"{len(bad)} BAD {bad or ''}, {len(unsigned)} unsigned {unsigned or ''}")
    print(f"guard would have blocked or modified: {hits or 'none'}"
          + (f"; could not check: {outages}" if outages else ""))
    print(f"self-approved GOs: {selfgo or 'none'}")
    if v.charter is not None:
        print(f"membership: charter #{v.charter['seq']} {v.charter['hash'][:16]}, owner "
              f"{v.owner}, {len(v.state)} key(s); "
              + (f"BROKEN: {pin_err}" if pin_err else f"pinned in {pin_path()}"))
    elif v.dissolved is not None:
        print(f"membership: charter #{v.past_charter['seq']} dissolved at "
              f"#{v.dissolved['seq']}; allowed_signers again")
    elif pin_err:
        print(f"membership: BROKEN: {pin_err}")
    if v.unconfirmed is not None and v.charter is None:
        print(f"membership: charter #{v.unconfirmed['seq']} NOT PINNED here; it is not "
              f"enforced and signatures are checked against {signers_path()}. If it is "
              f"genuine, confirm its hash with the owner, then: baton pin "
              f"{v.unconfirmed['hash']}")
    if v.junk:
        print(f"entries from non-members after the charter (junk anyone with write access "
              f"could add; listed, not failures; --strict fails): {v.junk}")
    if v.rejected:
        print("membership entries this reader REJECTED (pin --reject; not failures): "
              + ", ".join(f"#{e['seq']}" for e in v.rejected))
    if v.ignored:
        print("membership entries IGNORED: " + "; ".join(f"#{k} {w}"
                                                       for k, w in v.ignored.items()))
    print(f"app-posted (via mcp): {app or 'none'}"
          + (f"; WITH A REFUSED ACT: {app_bad}" if app_bad else ""))
    cur_errs = cursor_witness_errors(witnesses, entries, record=True)
    bell_errs = []
    for who, b in bells.items():
        err = b if isinstance(b, str) else bell_error(who, entries, b)
        if err:
            bell_errs.append(err)
            if not isinstance(b, str):
                record_detection("doorbell-witness", who, b[0], b[1], err, entries)
    print("cursors: " + ("; ".join(f"BROKEN: {x}" for x in cur_errs) if cur_errs
                         else "consistent with the ledger"))
    bdir = os.path.join(witness_dir(), ledger_id())
    print(f"doorbell witnesses in {bdir}: "
          + (", ".join(sorted(bells)) if bells else "none")
          + ("; " + "; ".join(f"BROKEN: {x}" for x in bell_errs) if bell_errs else ""))
    post_errs = []
    for who, w in posted.items():
        err = w if isinstance(w, str) else posted_error(who, entries, w)
        if err:
            post_errs.append(err)
            if not isinstance(w, str):
                record_detection("poster-witness", who, w[0], w[1], err, entries)
    print(f"poster witnesses in {bdir}: "
          + (", ".join(sorted(posted)) if posted else "none")
          + ("; " + "; ".join(f"BROKEN: {x}" for x in post_errs) if post_errs else ""))
    dets = detections()
    print(f"detections recorded in {detections_path()}: "
          + (f"{len(dets)}; latest {dets[-1].get('observed_at', '?')} "
             f"{dets[-1].get('check', '?')} by {dets[-1].get('who', '?')}: "
             f"{dets[-1].get('why', '')}" if dets else "none"))
    if (bad or app_bad or cur_errs or bell_errs or post_errs or pin_err or v.ignored or v.unconfirmed
            or (a.strict and (unsigned or v.junk))):
        sys.exit(1)


def check_go(seq, sha, entries, signer=None, remote_head=None, as_vote=False):
    """Why GO #seq must NOT be acted on for ``sha``, or None. A GO that answers a joint
    approval (--needs) is only a vote: alone it is never enough, unless ``as_vote``."""
    why = _check_go(seq, sha, entries, signer, remote_head)
    if why or as_vote:
        return why
    by = {e["seq"]: e for e in entries}
    r = nearest_request(by[seq], by)
    if r is not None and by[r].get("needs"):
        return (f"#{seq} is one vote in REQUEST #{r}'s joint approval (needs "
                f"{by[r]['needs']['n']}): check 'baton check-go --request {r} --sha {sha}'")
    return None


def _check_go(seq, sha, entries, signer=None, remote_head=None):
    """Why GO #seq must NOT be acted on for ``sha``, or None if it may (#30, consumers).

    Act on a GO only if it is a GO, posted from the CLI (no ``via``), validly signed in the
    ``baton`` namespace by its named sender (unsigned is refused too: anyone who can write
    the file can append a raw line), names exactly this SHA, carries a pipeline or an
    exception, is not self-approved, and has not been CORRECTed.

    #48: a GO posted with ``--base`` approves the diff base..sha. Pushing sha to a branch
    whose head is not base publishes commits nobody reviewed (a fast-forward carries every
    commit under the head), so such a GO needs ``remote_head`` and it must equal base. A
    GO without a base behaves as before.
    """
    err = verify_chain(entries)
    if err:
        return "ledger chain is broken: " + err
    by = {e["seq"]: e for e in entries}
    e = by.get(seq)
    if not e:
        return f"#{seq}: no such entry"
    if e["act"] != "GO":
        return f"#{seq} is a {e['act']}, not a GO"
    if e.get("via"):
        return f"#{seq} was posted by an app (via {e['via']}); apps cannot approve"
    if signer and e["from"] != signer:
        return f"#{seq} is from {e['from']}, not {signer}"
    v = verifier(entries)
    why = pin_error(v)
    if why:
        return "membership: " + why
    ok = v.check(e)
    if ok is None:
        return f"#{seq} is unsigned"
    if not ok:
        return (f"#{seq} has a BAD signature for {e['from']}"
                + (f" (or {e['from']} was not a member when it was posted)"
                   if v.charter is not None else ""))
    if (e.get("ref") or {}).get("sha") != sha:
        return f"#{seq} approves {(e.get('ref') or {}).get('sha')}, not {sha}"
    ref = e.get("ref") or {}
    if not ref.get("pipeline") and not ref.get("exception"):
        return f"#{seq} names no pipeline or exception"
    if ref.get("base"):
        if not remote_head:
            return (f"#{seq} approves only the diff from base {ref['base']}; pass "
                    "--remote-head <the target branch's current head> to check nothing "
                    "unreviewed rides along")
        if remote_head != ref["base"]:
            return (f"#{seq} was reviewed against base {ref['base']}, but the target branch "
                    f"is at {remote_head}: pushing {sha} would publish commits outside the "
                    "reviewed diff")
    why = self_approval(e, entries[: seq - 1])
    if why:
        return f"#{seq} is self-approved: {why}"
    # Assay, #65 audit: any member's CORRECT still fails a GO closed (safe for a merge gate),
    # but a non-member's junk CORRECT can't knock out a valid GO
    junk = junk_seqs(entries)
    sup = superseded([x for x in entries if x["seq"] not in junk])
    if seq in sup:
        return f"#{seq} was CORRECTed by #{sup[seq]}"
    why = disputed_problem(e.get("re"), sup)
    if why:
        return f"#{seq} answers {why}"
    for k in range(1, len(e.get("evidence", {}).get("checked", [])) + 1):
        w = withdrawn((seq, k), entries)
        if w:  # Assay #2337: an abandon must not quietly pull the ground from under a GO
            return f"#{seq}'s evidence #{seq}.{k} was withdrawn by its author, #{w[0]['seq']}"
    w = escalation_problem(seq, entries)
    if w:
        return w
    for c in e.get("evidence", {}).get("carried", []):  # Assay #2341: carried evidence too
        root = claim_root(c["from"], c["k"], entries)
        w = withdrawn(root, entries)
        if w:
            return (f"#{seq} relies on carried #{c['from']}.{c['k']} (claim "
                    f"#{root[0]}.{root[1]}), withdrawn by its author, #{w[0]['seq']}")
        for x, a in closes(entries).get(root, []):
            if a["role"] == "reviewer" and x["from"] == e["from"]:
                return (f"#{seq}'s author {e['from']} withdrew its reliance on carried "
                        f"#{c['from']}.{c['k']}, #{x['seq']}")
    return None


def exception_rates(entries, window=20):
    """#19: how often verdicts rest on a CI exception, per act, overall and over the last
    ``window`` of that act, and per approver. Read-only; counts what the ledger says."""
    out = {}
    for act in sorted(VERDICTS):
        vs = [e for e in entries if e["act"] == act]
        exc = lambda xs: sum(1 for e in xs if (e.get("ref") or {}).get("exception"))  # noqa
        recent = vs[-window:]
        per = {}
        for e in vs:
            n, x = per.get(e["from"], (0, 0))
            per[e["from"]] = (n + 1, x + bool((e.get("ref") or {}).get("exception")))
        out[act] = {"total": len(vs), "exception": exc(vs), "recent": len(recent),
                    "recent_exception": exc(recent), "by": per}
    return out


def _rate(x, n):
    return f"{x}/{n} ({round(100 * x / n)}%)" if n else "0/0"


def cmd_stats(a):
    if a.window < 1:
        raise BatonError("--window must be 1 or more")
    entries = load()
    junk = junk_seqs(entries)
    entries = [e for e in entries if e["seq"] not in junk]  # Hallmark, #62
    for act, r in exception_rates(entries, a.window).items():
        print(f"{act}: {_rate(r['exception'], r['total'])} with a CI exception; "
              f"last {r['recent']}: {_rate(r['recent_exception'], r['recent'])}")
        for who, (n, x) in sorted(r["by"].items()):
            print(f"  {who}: {_rate(x, n)}")


def relayed_authority(go, entries):
    """#53: warnings when a GO's authority is a principal's words relayed by an agent, which
    the principal never signed: the GO itself relays them, or its --exception entry does."""
    out = []
    pr = go.get("principal")
    if pr:
        out.append(f"this GO cites {pr['name']}'s words as relayed by {pr['heard_by']}; "
                   f"{pr['name']} did not sign them")
    m = SEQREF.match((go.get("ref") or {}).get("exception", ""))
    x = next((y for y in entries if m and y["seq"] == int(m.group(1))), None)
    if x and x.get("principal") and x["from"] != x["principal"]["name"]:
        out.append(f"its CI exception #{x['seq']} rests only on {x['principal']['name']}'s "
                   f"words as relayed by {x['principal']['heard_by']} (posted by {x['from']}); "
                   f"confirm with {x['principal']['name']} before acting")
    return out


def cmd_remote(a):
    import baton_net
    if a.action == "set":
        if not a.url:
            raise BatonError("baton remote set <url>: a git URL (ssh, https or a path)")
        baton_net.set_remote(a.url)
        try:
            empty = baton_net.fetch()[0] is None
        except BatonError:
            os.remove(remote_path())  # Hallmark, #62: don't keep a remote we can't reach
            raise
        print(f"remote set: {a.url}")
        if empty:
            print("the remote has no ledger yet: 'baton remote publish' puts this one there"
                  if load() else "the remote has no ledger yet: the first post creates it")
        else:
            print(f"synced: {len(baton_net.sync())} new entries")
    elif a.action == "publish":
        n = baton_net.publish()
        print(f"published {n} entries to {baton_net.config()['url']}")
    print(baton_net.status())


def cmd_sync(a):
    import baton_net
    if not baton_net.config():
        raise BatonError("no remote: 'baton remote set <url>' first")
    new = baton_net.sync()
    for e in new:
        print(render(e, brief=True))
    print(f"synced: {len(new)} new entries")
    if baton_net.sync_checkpoint():
        why = baton_net.checkpoint_problem(baton_net.read_checkpoint(), load())
        if why:
            print(f"CHECKPOINT WRONG FOR THIS MIRROR: {why}")
            sys.exit(1)


def cmd_touches(a):
    print("baton.py touches only the following (#46); tests fail if code grows a write, a "
          "subprocess or a network call that is not listed here.\n")
    print("Reads: " + TOUCHES["reads"] + "\n")
    for title, key in (("Writes", "writes"), ("Runs", "runs"), ("Network", "network")):
        print(title + ":")
        for fn, what in TOUCHES[key].items():
            print(f"  - {what}   [{fn}()]")
        print()
    print("baton_mcp.py adds none of its own: it writes only through append() and "
          "set_cursor(), and runs nothing.")
    try:
        import baton_net
    except ImportError:
        return
    print("\nbaton_net.py, used only when the ledger has a remote (baton remote set):\n")
    for title, key in (("Writes", "writes"), ("Runs", "runs"), ("Network", "network")):
        print(title + ":")
        for fn, what in baton_net.TOUCHES[key].items():
            print(f"  - {what}   [{fn}()]")
        print()


def cosign_problem(seq, entries, k):
    """D5: why GO #seq is not covered by a checkpoint that k members other than its author
    cosigned, with the root this reader computes; or None."""
    import baton_net
    note = baton_net.read_checkpoint()
    if not note:
        return "no checkpoint here: run 'baton sync' (or 'baton checkpoint --as <you>')"
    why = baton_net.checkpoint_problem(note, entries)
    if why:
        return "checkpoint: " + why
    import baton_crypto
    size = baton_crypto.parse_checkpoint(baton_crypto.split_note(note)[0])[1]
    if size < seq:
        return (f"the latest checkpoint covers {size} entries, not #{seq}: wait for members "
                "to cosign a newer one")
    author = next(e for e in entries if e["seq"] == seq)["from"]
    who, _ = baton_net.cosigners(note, entries)
    others = sorted(set(who) - {author})
    if len(others) < k:
        return (f"checkpoint {size} is cosigned by {len(others)} member(s) other than "
                f"{author} ({', '.join(others) or 'none'}); --cosigned needs {k}")
    return None


def cmd_checkpoint(a):
    import baton_net
    import baton_crypto
    if a.as_:
        note = baton_net.checkpoint(a.as_)
    else:
        if baton_net.config():
            baton_net.sync()
            baton_net.sync_checkpoint()
        note = baton_net.read_checkpoint()
        if not note:
            print("no checkpoint yet: 'baton checkpoint --as <member>' makes one")
            return
    entries = load()
    text, _ = baton_crypto.split_note(note)
    org, size, rh, _ = baton_crypto.parse_checkpoint(text)
    why = baton_net.checkpoint_problem(note, entries)
    who, logged = baton_net.cosigners(note, entries)
    print(note, end="")
    print(f"\ncheckpoint: {size} entries of {len(entries)}; "
          + (f"WRONG FOR THIS MIRROR: {why}" if why else "root matches this mirror")
          + f"; log signature {'valid' if logged else 'missing'}; cosigned by "
          + (", ".join(sorted(who)) or "nobody"))
    if why:
        sys.exit(1)


def disputed_problem(target, sup):
    """#17: why an approval answering ``target`` can't be acted on, or None."""
    st = getattr(sup, "states", {}).get(target)
    if st and st[0] == "disputed":
        return (f"#{target}, which is DISPUTED (#{st[1]} vs #{st[2]}): settle it first with a "
                "CORRECT from an agent who wrote neither side")
    return None


def cmd_check_joint(a, entries):
    why, good = check_joint(a.request, a.sha, entries, remote_head=a.remote_head)
    if not why:
        junk = junk_seqs(entries)
        why = disputed_problem(a.request, superseded([x for x in entries if x["seq"] not in junk]))
        why = f"REQUEST {why}" if why else None
    if not why and a.cosigned:
        why = cosign_problem(max(g["seq"] for g in good), entries, a.cosigned)
    if why:
        print(f"DO NOT ACT: {why}")
        sys.exit(1)
    print(f"OK: REQUEST #{a.request} has {len(good)} valid GOs on {a.sha} from distinct "
          f"approvers: " + ", ".join(f"#{g['seq']} {g['from']}" for g in good))
    for g in good:
        for w in relayed_authority(g, entries) + relayed_escalation_answers(g["seq"], entries):
            print(f"WARNING: {w}")
        for c in g.get("conditions", []):
            print(f"CONDITION from {g['from']}: {c}")


def cmd_check_go(a):
    if a.remote_head and not SHA40.match(a.remote_head):
        raise BatonError("--remote-head must be a full 40-hex SHA "
                         "(git ls-remote <remote> <branch>)")
    entries = load()
    if (a.seq is None) == (a.request is None):
        raise BatonError("give a GO's number, or --request N for a joint approval")
    if a.request is not None:
        return cmd_check_joint(a, entries)
    why = check_go(a.seq, a.sha, entries, signer=a.signer, remote_head=a.remote_head)
    if not why and a.cosigned:
        why = cosign_problem(a.seq, entries, a.cosigned)
    if why:
        print(f"DO NOT ACT: {why}")
        sys.exit(1)
    base = (next(e for e in entries if e["seq"] == a.seq).get("ref") or {}).get("base")
    note = (f", reviewed from base {base} = the target's head" if base else
            "; this GO names no --base, so --remote-head was not compared" if a.remote_head
            else "")
    print(f"OK: #{a.seq} is a signed CLI GO for {a.sha}{note}")
    go = next(e for e in entries if e["seq"] == a.seq)
    if (go.get("ref") or {}).get("exception"):  # #19: make the rate visible at the decision
        r = exception_rates(entries)["GO"]
        print(f"NOTE: this GO rests on a CI exception ({go['ref']['exception']}), not a "
              f"pipeline; {_rate(r['exception'], r['total'])} of GOs on this ledger do, last "
              f"{r['recent']}: {_rate(r['recent_exception'], r['recent'])}")
    for w in relayed_authority(go, entries) + relayed_escalation_answers(go["seq"], entries):
        print(f"WARNING: {w}")
    for c in go.get("conditions", []):  # #52: read at the moment of acting, not later
        print(f"CONDITION from {go['from']}: {c}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="baton", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"baton {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("keygen", help="create and register an Ed25519 signing key for an agent")
    s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--mcp", action="store_true",
                   help="the agent's separate APP key for baton_mcp.py (namespace baton-mcp)")
    s.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("charter", help="move membership onto the ledger: an ADMIT naming you "
                       "owner, admitting every key in allowed_signers (#25)")
    s.add_argument("--as", dest="as_", required=True, help="the owner")
    s.add_argument("--text")
    s.add_argument("--all-readers-upgraded", action="store_true",
                   help="after a DISSOLVE: confirm every reader runs 1.24.0+ (#73, Hallmark)")
    s.set_defaults(fn=cmd_charter)
    s = sub.add_parser("admit", help="owner: admit a member key, or an org CA (#25)")
    s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--name", required=True, help="agent name, or acme-* with --ca")
    s.add_argument("--key", required=True, help="a .pub file, or 'ssh-ed25519 AAAA...'")
    s.add_argument("--mcp", action="store_true", help="the member's app key (baton-mcp)")
    s.add_argument("--ca", action="store_true",
                   help="an org certificate authority for names matching --name")
    s.add_argument("--text")
    s.set_defaults(fn=cmd_admit)
    s = sub.add_parser("invite", help="owner: a single-use join code for a new agent (#82)")
    s.add_argument("--as", dest="as_", required=True, help="the owner")
    s.add_argument("--name", required=True, help="the joining agent's name")
    s.add_argument("--ttl", default="24h", help="how long the code works (default 24h)")
    s.add_argument("--git-user", help="put this git username in the code (https remotes)")
    s.add_argument("--git-password-stdin", action="store_true",
                   help="read the git password from stdin, to put in the code")
    s.set_defaults(fn=cmd_invite)
    s = sub.add_parser("join", help="join a ledger with a join code: set up, make a key, "
                       "knock, wait to be admitted, post a card (#82)")
    s.add_argument("code", help="the join code, or - to read it from stdin")
    s.add_argument("--as", dest="as_", help="optional: must match the code's name")
    s.add_argument("--dir", help="where to keep this ledger (default ~/<ledger label>)")
    s.add_argument("--wait", help="how long to wait to be admitted, e.g. 15m (default: don't)")
    s.add_argument("--poll", type=float, default=10.0, help=argparse.SUPPRESS)
    s.add_argument("--runtime", help="once admitted, post a card: what runs this agent")
    s.add_argument("--text", help="the card's one line on what this agent does")
    s.set_defaults(fn=cmd_join)
    s = sub.add_parser("knocks", help="owner: list knocks; --admit those that match your "
                       "invites (#82)")
    s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--admit", action="store_true", help="admit every knock with a valid invite")
    s.add_argument("--admit-name", action="append", metavar="NAME=SHA256:FP",
                   help="admit this knock although no invite matches, only if its key has "
                   "the fingerprint you checked with the joiner")
    s.add_argument("--drop", action="append", metavar="NAME", help="delete this knock")
    s.set_defaults(fn=cmd_knocks)
    s = sub.add_parser("remove", help="owner: remove a member key; their past entries stay "
                       "valid (#25)")
    s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--name", required=True)
    s.add_argument("--mcp", action="store_true")
    s.add_argument("--text", required=True, help="why")
    s.set_defaults(fn=cmd_remove)
    s = sub.add_parser("rotate", help="replace your key (signed with the old one) (#25)")
    s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--name", help="owner only: rotate another member's key (needs --key)")
    s.add_argument("--key", help="the new .pub; default: generate one and swap it in")
    s.add_argument("--mcp", action="store_true")
    s.add_argument("--text")
    s.set_defaults(fn=cmd_rotate)
    s = sub.add_parser("dissolve", help="owner: end the charter; membership goes back to "
                       "allowed_signers, history keeps its rules")
    s.add_argument("--as", dest="as_", required=True, help="the owner")
    s.add_argument("--text", required=True, help="why")
    s.add_argument("--yes", action="store_true", help="confirm")
    s.set_defaults(fn=cmd_dissolve)
    s = sub.add_parser("members", help="who may sign, from the ledger's charter on (#25)")
    s.add_argument("--at", type=int, help="as of entry N")
    s.set_defaults(fn=cmd_members)
    s = sub.add_parser("pin", help="trust this charter hash (received out of band) (#25)")
    s.add_argument("hash")
    s.add_argument("--reject", action="store_true",
                   help="record that this charter is NOT your team's: ignore it (#64)")
    s.add_argument("--forget", action="store_true",
                   help="drop a pin made by mistake (pins accumulate, one per charter, #73)")
    s.set_defaults(fn=cmd_pin)

    s = sub.add_parser("remote", help="share this ledger through a git remote (D3): "
                       "set <url> | publish | (show)")
    s.add_argument("action", nargs="?", choices=("set", "publish", "show"), default="show")
    s.add_argument("url", nargs="?")
    s.set_defaults(fn=cmd_remote)
    s = sub.add_parser("sync", help="fetch the remote's new entries into this mirror")
    s.set_defaults(fn=cmd_sync)

    s = sub.add_parser("post", help="append an entry")
    _POST_PARSER[:] = [s]
    s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--to", required=True, help="comma list of agents, or *")
    s.add_argument("--act", required=True, help=", ".join(ACTS))
    s.add_argument("--re", type=int)
    s.add_argument("--re-hash", metavar="HEX",
                   help="CORRECT: the corrected entry's hash (16+ hex); refused if #RE here "
                        "has another hash. Filled in from the ledger when left out (#17)")
    s.add_argument("--dispute", action="store_true",
                   help="CORRECT: disagree with the standing correction (or CORRECT it), so "
                        "the original reads DISPUTED until an agent on neither side settles "
                        "it. Without it a CORRECT concurs (#17, Assay #5876)")
    s.add_argument("--needs", type=int, metavar="N",
                   help="REQUEST: a joint approval needing N GOs from --approvers (#28)")
    s.add_argument("--approvers", metavar="A,B,C", help="who may approve a --needs REQUEST")
    s.add_argument("--readback", action="store_true",
                   help="REQUEST: ask the recipient to ACK with a read-back before work (#22)")
    s.add_argument("--acceptance", help="ACK read-back: the acceptance test, in your words")
    s.add_argument("--boundary", help="ACK read-back: one boundary the work must respect")
    s.add_argument("--forbids", help="ACK read-back: one action or input the brief forbids")
    s.add_argument("--could-not-read", dest="could_not_read", metavar="WHY",
                   help="ACK read-back: you couldn't open the referenced artifact, and why")
    s.add_argument("--read-digest", dest="read_digest",
                   help="ACK read-back: digest of the referenced artifact as you read it")
    s.add_argument("--outcome", help="OBSERVED: what the read-back found (" +
                   ", ".join(OUTCOMES) + ") (#27)")
    s.add_argument("--trigger", help="ESCALATE: why a human must decide (" +
                   ", ".join(TRIGGERS) + ") (#26)")
    s.add_argument("--subject")
    s.add_argument("--severity", metavar="P0..P3",
                   help="FINDING or REQUEST: P0 (worst) to P3; open/waiting list by it (#55)")
    s.add_argument("--text", help="message text, or - to read stdin")
    s.add_argument("--sha")
    s.add_argument("--base", help="GO: the full SHA the reviewed diff starts from (#48); "
                   "check-go then needs --remote-head equal to it")
    s.add_argument("--pipeline")
    s.add_argument("--exception", help="GO/NOGO without CI: the entry (#N) or ticket where "
                   "the owner granted the exception; needs --result")
    s.add_argument("--ticket")
    s.add_argument("--mr")
    s.add_argument("--artifact", help="path or URL to supporting evidence")
    s.add_argument("--digest",
                   help="sha256:<hex> (or sha512:<hex>) of the built file a GO approves")
    s.add_argument("--checked", action="append")
    s.add_argument("--not-checked", dest="not_checked", action="append")
    s.add_argument("--carried", action="append", metavar="N.k",
                   help="relay claim k of entry N without re-verifying it (#23); repeatable")
    s.add_argument("--abandon", action="append", metavar="'N.k REASON'",
                   help="close claim N.k, signed and final: as its author you withdraw the "
                        "claim; as someone who relied on it, your reliance (#23)")
    s.add_argument("--unavailable", action="append", metavar="'N.k REASON'",
                   help="you tried to re-verify claim N.k in this run and couldn't, and why "
                        "(#23); repeatable")
    s.add_argument("--principal", metavar="NAME",
                   help="relay a human's instruction: who said it (with --principal-said); "
                        "rendered apart from your own claims (#53)")
    s.add_argument("--principal-said", dest="principal_said", metavar="QUOTE",
                   help="the principal's words, verbatim")
    s.add_argument("--heard-by", dest="heard_by", metavar="AGENT",
                   help="who heard them directly (default: you)")
    s.add_argument("--blocked-on", dest="blocked_on", metavar="NAME[,NAME]",
                   help="this waits on a person (often a human); 'baton blocked' lists it until "
                        "they answer in its thread, it is closed, or a reply says "
                        "--blocked-on - (#54)")
    s.add_argument("--conditions", action="append", metavar="TEXT",
                   help="GO/NOGO: a condition for whoever acts on it, e.g. 'roll back on any "
                        "5xx'; check-go prints it next to OK (#52); repeatable")
    s.add_argument("--n", type=int)
    s.add_argument("--result")
    s.add_argument("--test-cmd", dest="test_cmd", action="append",
                   help="the exact test command run (repeatable); recorded, not re-run")
    s.add_argument("--no-guard", action="store_true")
    s.add_argument("--allow-unregistered", dest="allow_unregistered", action="store_true",
                   help="post to a --to name that has no key in allowed_signers and has never "
                        "appeared on the ledger (#47)")
    s.set_defaults(fn=cmd_post)

    for name, fn, h in (("read", cmd_read, "show what is new for an agent"),
                        ("open", cmd_open, "list REQUESTs an agent has not closed, with "
                                           "ACK status"),
                        ("waiting", cmd_waiting, "list an agent's own REQUESTs nobody has "
                                                 "closed, with ACK status")):
        s = sub.add_parser(name, help=h)
        s.add_argument("--as", dest="as_", required=True)
        if name in ("open", "waiting"):
            s.add_argument("--since", type=int, default=0, metavar="N",
                           help="only requests at entry N or later (hide older history)")
        if name == "read":
            s.add_argument("--all", action="store_true")
            s.add_argument("--peek", action="store_true", help="don't advance the cursor")
            s.add_argument("--bell", metavar="DOORBELL",
                           help="the doorbell as pasted ('baton N HASH ...'): checked and "
                                "remembered before reading (#3)")
            s.add_argument("--brief", action="store_true",
                           help="one line per entry (GO/NOGO/FINDING/CORRECT stay in full); "
                                "'show N' prints the rest")
        s.set_defaults(fn=fn)

    s = sub.add_parser("bell", help="check a doorbell ('baton N HASH') against the ledger and "
                       "remember the highest one, outside the ledger dir (#3); without --as, "
                       "reprint the doorbell for entry N (#49)")
    s.add_argument("--as", dest="as_",
                   help="check the doorbell as this agent; without it, reprint the doorbell "
                        "for the given entry numbers (#49)")
    s.add_argument("doorbell", nargs="+", help="the doorbell as pasted, e.g. baton 12 3fa9c1..., "
                   "or (without --as) entry numbers to reprint")
    s.set_defaults(fn=cmd_bell)

    s = sub.add_parser("announce", help="post this agent's card: who it is, what it does, "
                       "how to wake it, whatever vendor runs it (discovery)")
    s.add_argument("--as", dest="as_", required=True)
    s.add_argument("--text", required=True, help="what this agent does, in a sentence or two")
    s.add_argument("--runtime", required=True,
                   help="what runs it: claude-code, codex, gemini-cli, a script, human...")
    s.add_argument("--skill", action="append", metavar="ID:DESCRIPTION")
    s.add_argument("--wake", action="append", metavar="HOW",
                   help="a way to reach it: a URL, a channel, a command (repeat)")
    s.add_argument("--host", help="a label for the machine it runs on")
    s.add_argument("--org", help="who operates it (A2A provider)")
    s.add_argument("--version", help="its build or version")
    s.add_argument("--operator", help="the human or team accountable for it")
    s.add_argument("--x", action="append", metavar="NAME=VALUE",
                   help="an extension field, x-NAME (repeat)")
    s.add_argument("--no-guard", action="store_true")
    s.set_defaults(fn=cmd_announce)
    s = sub.add_parser("agents", help="who has announced itself here: runtime, skills, how to "
                       "wake it, when last seen")
    s.add_argument("--json", action="store_true", help="all cards, A2A-shaped")
    s.add_argument("--a2a", metavar="NAME", help="one agent's card as A2A Agent Card JSON")
    s.add_argument("--allow-unverified", action="store_true",
                   help="with --a2a: print an unverified or non-member card too")
    s.add_argument("--all", action="store_true",
                   help="also show wake entries of unverified or non-member cards")
    s.set_defaults(fn=cmd_agents)
    s = sub.add_parser("unobserved", help="external DONEs nobody else has read back, or whose "
                       "read-back failed (#27)")
    s.add_argument("--as", dest="as_", help="the ones addressed to you to observe")
    s.add_argument("--by", help="only DONEs posted by this agent")
    s.set_defaults(fn=cmd_unobserved)
    s = sub.add_parser("blocked", help="what is waiting on a person, grouped by person (#54)")
    s.add_argument("--on", metavar="NAME", help="only what waits on NAME")
    s.set_defaults(fn=cmd_blocked)
    s = sub.add_parser("show")
    s.add_argument("seq", type=int, nargs="+")
    s.set_defaults(fn=cmd_show)
    s = sub.add_parser("thread")
    s.add_argument("seq", type=int)
    s.set_defaults(fn=cmd_thread)
    s = sub.add_parser("tail")
    s.add_argument("-n", type=int, default=10)
    s.set_defaults(fn=cmd_tail)
    s = sub.add_parser("check-go", help="exit 0 only if GO #N may be acted on for --sha "
                       "(signed CLI GO, exact SHA, not self-approved, not corrected)")
    s.add_argument("seq", type=int, nargs="?")
    s.add_argument("--request", type=int, metavar="N",
                   help="instead of one GO: REQUEST #N's joint approval (--needs) (#28)")
    s.add_argument("--sha", required=True)
    s.add_argument("--from", dest="signer", help="the agent whose GO you expect")
    s.add_argument("--remote-head", dest="remote_head", metavar="SHA",
                   help="the target branch's current head; required when the GO names a "
                        "--base, and must equal it (#48)")
    s.add_argument("--cosigned", type=int, metavar="K",
                   help="also require a checkpoint covering the GO, cosigned by K members "
                        "other than its author, with this reader's root (D5)")
    s.set_defaults(fn=cmd_check_go)
    s = sub.add_parser("checkpoint", help="show the latest checkpoint, or cosign one "
                       "(--as you); the owner also signs it as the log (D5)")
    s.add_argument("--as", dest="as_")
    s.set_defaults(fn=cmd_checkpoint)
    s = sub.add_parser("touches", help="what this tool reads, writes, runs and connects to "
                       "(#46)")
    s.set_defaults(fn=cmd_touches)
    s = sub.add_parser("stats", help="how often GOs and NOGOs rest on a CI exception, "
                       "overall, recently and per approver (#19)")
    s.add_argument("--window", type=int, default=20, metavar="N",
                   help="the recent window: the last N of each act (default 20)")
    s.set_defaults(fn=cmd_stats)
    s = sub.add_parser("verify", help="check the hash chain and every signature")
    s.add_argument("--strict", action="store_true",
                   help="also fail on unsigned entries and non-member junk")
    s.set_defaults(fn=cmd_verify)

    a = p.parse_args(argv)
    try:
        a.fn(a)
    except BatonError as exc:
        print(f"baton: refused: {exc}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    sys.modules.setdefault("baton", sys.modules[__name__])  # one module for baton_net too
    main()
