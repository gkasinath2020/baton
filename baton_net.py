#!/usr/bin/env python3
# Copyright 2026 Gautham Kasinath
# SPDX-License-Identifier: Apache-2.0
"""baton_net: one Baton ledger for agents on different machines (D2, D3, D16).

Optional, standard library only, plus the ``git`` command. A ledger with a remote keeps its
order on a git ref (``refs/heads/baton``, one commit per entry, the whole ledger in
``ledger.jsonl``). Every agent keeps a full local mirror in ``$BATON_HOME/ledger.jsonl``.

- **Posting is a compare-and-swap.** Fetch the ref, put the entry after the head, sign it,
  and push a commit whose parent is the fetched one. If someone else got there first, git
  rejects the non-fast-forward push; fetch again, re-validate, re-sign and retry. Signatures
  cover seq and prev, so an entry is never moved after signing, only signed again.
- **The store is dumb (D16b).** Git checks nothing about entries. Readers do: a mirror takes
  only an extension of what it already has, with an intact chain; signatures, membership and
  every other rule are checked by ``verify`` and ``check-go`` as for a local ledger.
- **A mirror never accepts a rewrite.** If the remote's history differs from the mirror's (an
  edit, a reorder, a truncation, a force-push), sync refuses, changes nothing, and records a
  detection in the witness directory.

Anyone with push access to the ref can still append junk or force-push a rewrite. Junk is
flagged by readers. A rewrite is caught by every mirror that saw the old history; catching
it for agents that never synced is the job of checkpoints and witnesses (D5).
"""
import json
import os
import random
import re
import subprocess
import time
import urllib.parse

import baton

REF = "refs/heads/baton"
FILE = "ledger.jsonl"
TRACK = "refs/baton/remote"

TOUCHES = {
    "writes": {
        "set_remote": "$BATON_HOME/remote.json (atomic replace)",
        "_cache": "a bare git repository at $BATON_HOME/remote.git (fetched objects)",
        "_mirror": "$BATON_HOME/ledger.jsonl: appends the remote's new entries (under flock)",
        "_lock": "$BATON_HOME/remote.lock (a lock file, empty)",
        "_save_checkpoint": "$BATON_HOME/checkpoint: the latest checkpoint note (atomic replace)",
        "checkpoint": "$BATON_WITNESS/<ledger id>/cosigned-<agent>.json: the last checkpoint "
                      "this agent cosigned (its witness state)",
    },
    "runs": {
        "_git": "git: init --bare, fetch, show, hash-object, mktree, commit-tree, push, "
                "ls-remote; for 'baton join' only, 'git credential approve' (hands the join "
                "code's git login to your credential helper) and, if no helper is set for that "
                "host, 'git config --global credential.<url>.helper store' (#82)",
    },
    "network": {
        "_git": "git fetch and git push to the URL in remote.json, over whatever transport "
                "that URL names (ssh, https, a path); credentials are git's own. 'baton join' "
                "pushes a knock to refs/heads/baton-knock-<name>; 'baton knocks' lists, reads "
                "and deletes those refs (#82)",
    },
}


def config():
    try:
        with open(baton.remote_path(), encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        return None
    check_url(cfg.get("url", ""))  # re-checked on every use: remote.json is just a file
    if cfg.get("ref") not in (REF,):
        raise baton.BatonError(f"remote.json names ref {cfg.get('ref')!r}; only {REF}")
    return cfg


#: Transports git may use for a Baton remote (Assay, #62: a URL like
#: "--upload-pack=<cmd>" or "ext::<cmd>" makes git run a command).
ALLOWED_PROTOCOLS = "file:ssh:https"
_SCP = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[^-][^\s]*$")


def check_url(url):
    """Refuse anything but a local path, file://, ssh:// (or user@host:path) or https://."""
    ok = (url.startswith(("https://", "ssh://", "file://")) or _SCP.match(url)
          or (url.startswith(("/", "./", "../")) and "::" not in url))
    if not ok or url.startswith("-") or any(c in url for c in "\n\r\0"):
        raise baton.BatonError(
            f"remote URL {url!r} is not allowed: give a path, file://, ssh://, "
            "user@host:path or https:// URL")
    return url


def set_remote(url, ref=REF):
    check_url(url)
    os.makedirs(baton.home(), exist_ok=True)
    tmp = baton.remote_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"type": "git", "url": url, "ref": ref}, f)
        f.write("\n")
    os.replace(tmp, baton.remote_path())


def _cache():
    path = os.path.join(baton.home(), "remote.git")
    if not os.path.exists(os.path.join(path, "HEAD")):
        os.makedirs(path, exist_ok=True)
        _git(["init", "--quiet", "--bare", path], bare=False)
    return path


def _git(args, stdin=None, bare=True, who="baton", cwd=None):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL=ALLOWED_PROTOCOLS,
               GIT_AUTHOR_NAME=who, GIT_AUTHOR_EMAIL=f"{who}@baton.invalid",
               GIT_COMMITTER_NAME=who, GIT_COMMITTER_EMAIL=f"{who}@baton.invalid")
    cmd = ["git"] + (["--git-dir", os.path.join(baton.home(), "remote.git")] if bare else [])
    return subprocess.run(cmd + args, input=stdin, capture_output=True, timeout=120, env=env,
                          cwd=cwd)


def fetch():
    """The remote ref's commit and the ledger in it: (commit or None, text, entries)."""
    cfg = config()
    _cache()
    r = _git(["fetch", "--quiet", "--no-tags", "--end-of-options", cfg["url"],
              f"+{cfg['ref']}:{TRACK}"])
    if r.returncode:
        err = r.stderr.decode(errors="replace")
        if "couldn't find remote ref" in err or "could not find remote ref" in err.lower():
            return None, b"", []
        raise baton.BatonError(f"git fetch from {cfg['url']} failed: {err.strip()}")
    commit = _git(["rev-parse", TRACK]).stdout.decode().strip()
    shown = _git(["show", f"{commit}:{FILE}"])
    if shown.returncode:
        raise baton.BatonError(f"the remote ref {cfg['ref']} has no {FILE}: not a Baton ledger")
    text = shown.stdout
    entries = []
    for i, x in enumerate(text.decode("utf-8", errors="replace").splitlines(), 1):
        if not x.strip():
            continue
        try:
            e = json.loads(x)
            if not isinstance(e, dict):
                raise ValueError("not an object")
        except ValueError as exc:  # Assay, #62: junk on the ref must not crash every reader
            raise baton.BatonError(
                f"BROKEN: line {i} of the remote ledger is not a Baton entry ({exc}). Nothing "
                "was changed here. To recover, a member pushes a commit on "
                f"{cfg['ref']} whose {FILE} is their mirror's copy (SPEC, Across machines)")
        entries.append(e)
    return commit, text, entries


def _lock():
    os.makedirs(baton.home(), exist_ok=True)
    f = open(os.path.join(baton.home(), "remote.lock"), "a")
    baton.fcntl.flock(f, baton.fcntl.LOCK_EX)
    return f


def mirror_error(local, remote):
    """Why ``remote`` is not an honest extension of ``local``, or None."""
    err = baton.verify_chain(remote)
    if err:
        return "the remote ledger's chain is broken: " + err
    if len(remote) < len(local):
        return (f"the remote ledger has {len(remote)} entries but this mirror already has "
                f"{len(local)}: the remote was truncated or rolled back")
    for a, b in zip(local, remote):
        if a["hash"] != b["hash"]:
            return (f"entry #{a['seq']} differs between this mirror ({a['hash'][:16]}) and "
                    f"the remote ({b['hash'][:16]}): the remote history was rewritten")
    return None


def _mirror(remote):
    """Append the remote's new entries to the local mirror, or refuse a rewrite."""
    os.makedirs(baton.home(), exist_ok=True)
    with open(baton.ledger_path(), "a+", encoding="utf-8") as f:
        baton.fcntl.flock(f, baton.fcntl.LOCK_EX)
        try:
            f.seek(0)
            local = [json.loads(x) for x in f if x.strip()]
            why = mirror_error(local, remote)
            if why:
                bad = remote[min(len(local), len(remote)) - 1] if remote else {}
                baton.record_detection("remote", config()["url"], bad.get("seq"),
                                       bad.get("hash"), why, local)
                raise baton.BatonError("BROKEN: " + why + ". The mirror was not changed; the "
                                       "detection is recorded (baton verify shows it)")
            new = remote[len(local):]
            f.seek(0, os.SEEK_END)
            for e in new:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
            return new
        finally:
            baton.fcntl.flock(f, baton.fcntl.LOCK_UN)


def sync():
    """Fetch and extend the mirror. Returns the new entries."""
    with _lock():
        commit, _, remote = fetch()
        if commit is None:
            if baton.load():
                raise baton.BatonError("the remote has no ledger yet; publish this one with "
                                       "'baton remote publish'")
            return []
        return _mirror(remote)


def publish():
    """Push this mirror's whole ledger as the remote's first commit."""
    with _lock():
        commit, _, remote = fetch()
        if commit is not None:
            raise baton.BatonError(f"the remote already has a ledger ({len(remote)} entries); "
                                   "run 'baton sync' instead")
        local = baton.load()
        err = baton.verify_chain(local)
        if err:
            raise baton.BatonError("this ledger's chain is broken: " + err)
        with open(baton.ledger_path(), "rb") as f:
            text = f.read()
        if not _push(text, None, f"baton: publish {len(local)} entries", "baton"):
            raise baton.BatonError("someone published first; run 'baton sync'")
        return len(local)


def _push(text, parent, msg, who):
    cfg = config()
    blob = _git(["hash-object", "-w", "--stdin"], stdin=text).stdout.decode().strip()
    tree = _git(["mktree"], stdin=f"100644 blob {blob}\t{FILE}\n".encode()).stdout.decode().strip()
    args = ["commit-tree", tree, "-m", msg] + (["-p", parent] if parent else [])
    commit = _git(args, who=who).stdout.decode().strip()
    r = _git(["push", "--quiet", "--porcelain", "--end-of-options", cfg["url"],
              f"{commit}:{cfg['ref']}"])
    if r.returncode == 0:
        return True
    out = (r.stdout + r.stderr).decode(errors="replace")
    if "rejected" in out or "non-fast-forward" in out or "fetch first" in out \
            or "failed to update ref" in out or "cannot lock ref" in out:
        return False
    raise baton.BatonError(f"git push to {cfg['url']} failed: {out.strip()}")


def remote_append(entry, require_sig=False, tries=30):
    """Append ``entry`` at the remote's head by compare-and-swap; mirror it; return it."""
    draft = {k: v for k, v in entry.items() if k not in ("seq", "prev", "hash", "sig")}
    with _lock():
        for attempt in range(tries):
            commit, text, remote = fetch()
            if commit is None and baton.load():
                raise baton.BatonError("the remote has no ledger yet; publish this one with "
                                       "'baton remote publish' first")
            _mirror(remote)
            e = json.loads(json.dumps(draft))
            baton.validate(e, remote)  # the head may have moved since the caller checked
            baton.membership_gate(e, remote)
            baton.seal(e, remote[-1] if remote else None,
                       require_sig or baton.verifier(remote).charter is not None)
            line = (json.dumps(e, ensure_ascii=False) + "\n").encode("utf-8")
            if text and not text.endswith(b"\n"):
                text += b"\n"
            msg = f"baton {e['seq']} {e['hash'][:16]} {e['act']} by {e['from']}"
            if _push(text + line, commit, msg, e["from"]):
                _mirror(remote + [e])
                entry.clear()
                entry.update(e)
                return entry
            time.sleep(min(2.0, 0.05 * (2 ** min(attempt, 5))) * random.random())
    raise baton.BatonError(f"the remote kept moving: gave up after {tries} tries; nothing "
                           "was written")


# ---------------------------------------------------------------- knocks (#82)
#: A joiner's request to be admitted: a branch per name, outside the ledger's hash chain.
#: Never trusted: 'baton knocks' checks each against the owner's own invite record, and
#: admission is an ordinary owner-signed ADMIT on the ledger.
KNOCK_PREFIX = "refs/heads/baton-knock-"
KNOCK_FILE = "knock.json"
KNOCK_MAX = 4096


def _knock_ref(name):
    if not baton.NAME.match(name or ""):
        raise baton.BatonError(f"{name!r} is not an agent name")
    return KNOCK_PREFIX + name


def push_knock(knock):
    """Put ``knock`` on its name's branch, replacing an earlier knock by the same name."""
    cfg = config()
    _cache()
    text = (json.dumps(knock, sort_keys=True) + "\n").encode()
    blob = _git(["hash-object", "-w", "--stdin"], stdin=text).stdout.decode().strip()
    tree = _git(["mktree"], stdin=f"100644 blob {blob}\t{KNOCK_FILE}\n".encode()
                ).stdout.decode().strip()
    commit = _git(["commit-tree", tree, "-m", f"baton knock {knock['name']}"],
                  who=knock["name"]).stdout.decode().strip()
    r = _git(["push", "--quiet", "--end-of-options", cfg["url"],
              f"+{commit}:{_knock_ref(knock['name'])}"])
    if r.returncode:
        raise baton.BatonError(f"couldn't push the knock to {cfg['url']}: "
                               + r.stderr.decode(errors="replace").strip())


def list_knocks():
    """Names that have a knock on the remote."""
    cfg = config()
    _cache()
    r = _git(["ls-remote", "--heads", "--end-of-options", cfg["url"]])
    if r.returncode:
        raise baton.BatonError(f"git ls-remote {cfg['url']} failed: "
                               + r.stderr.decode(errors="replace").strip())
    out = []
    for line in r.stdout.decode(errors="replace").splitlines():
        ref = line.partition("\t")[2].strip()
        if ref.startswith(KNOCK_PREFIX) and baton.NAME.match(ref[len(KNOCK_PREFIX):]):
            out.append(ref[len(KNOCK_PREFIX):])
    return sorted(out)


def read_knock(name):
    """The knock on ``name``'s branch, as a dict (unchecked: the caller checks it)."""
    cfg = config()
    _cache()
    local = f"refs/baton/knock/{name}"
    r = _git(["fetch", "--quiet", "--no-tags", "--end-of-options", cfg["url"],
              f"+{_knock_ref(name)}:{local}"])
    if r.returncode:
        raise baton.BatonError(f"couldn't fetch {name}'s knock: "
                               + r.stderr.decode(errors="replace").strip())
    shown = _git(["show", f"{local}:{KNOCK_FILE}"])
    if shown.returncode or len(shown.stdout) > KNOCK_MAX:
        raise baton.BatonError(f"{name}'s knock is not a knock (missing or over {KNOCK_MAX} bytes)")
    try:
        k = json.loads(shown.stdout.decode("utf-8"))
    except ValueError:
        k = None
    if not isinstance(k, dict):
        raise baton.BatonError(f"{name}'s knock is not a JSON object")
    return k


def delete_knock(name):
    cfg = config()
    r = _git(["push", "--quiet", "--end-of-options", cfg["url"], ":" + _knock_ref(name)])
    if r.returncode:
        raise baton.BatonError(f"couldn't delete {name}'s knock: "
                               + r.stderr.decode(errors="replace").strip())


def save_credentials(url, username, password):
    """'baton join': give a join code's git login to git's credential helper, so fetch and
    push work without a prompt (Baton runs git with GIT_TERMINAL_PROMPT=0). Returns a note
    on where it went. If no helper is set for this URL, sets git's plain-file 'store' for
    this host only, and says so."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise baton.BatonError("a git login in a join code is only for an https:// remote")
    for v in (username, password):
        if not isinstance(v, str) or not v or any(c in v for c in "\n\r\0"):
            raise baton.BatonError("the join code's git login is malformed")
    base = f"https://{u.hostname}" + (f":{u.port}" if u.port else "")
    note = ""
    # cwd "/": not inside some other repository, whose own credential.helper would be found
    # and run, and would stop the store setup (Assay, #83)
    have = _git(["config", "--get-urlmatch", "credential.helper", url], bare=False, cwd="/")
    if not have.stdout.strip():
        r = _git(["config", "--global", f"credential.{base}.helper", "store"], bare=False,
                 cwd="/")
        if r.returncode:
            raise baton.BatonError("couldn't set a git credential helper: "
                                   + r.stderr.decode(errors="replace").strip())
        note = (f"no git credential helper was set for {base}; set 'store' for that host only. "
                "The password is saved IN PLAIN TEXT in ~/.git-credentials (readable only by "
                "you); set a keychain helper first to avoid this")
    r = _git(["credential", "approve"], bare=False, cwd="/", stdin=(
        f"protocol=https\nhost={u.hostname}" + (f":{u.port}" if u.port else "")
        + f"\npath={u.path.lstrip('/')}\nusername={username}\npassword={password}\n\n"
    ).encode())
    if r.returncode:
        raise baton.BatonError("git credential approve failed: "
                               + r.stderr.decode(errors="replace").strip())
    return note or "saved with your git credential helper (" \
        + have.stdout.decode(errors="replace").strip().splitlines()[-1] + ")"


def status():
    cfg = config()
    if not cfg:
        return "no remote: this ledger is local only"
    local = baton.load()
    return (f"remote: git {cfg['url']} {cfg['ref']}\nmirror: {len(local)} entries"
            + (f", head #{local[-1]['seq']} {local[-1]['hash'][:16]}" if local else ""))


# ---------------------------------------------------------------- checkpoints (D5)
# A checkpoint is a C2SP signed note over the ledger's RFC 6962 Merkle tree (one leaf per
# entry: the entry's 32-byte hash). The owner signs it as the log (key name = origin);
# every member that syncs acts as a witness: it checks the new checkpoint extends the last
# one it cosigned, then adds a cosignature/v1 line. check-go --cosigned k needs k members
# other than the GO's author to have cosigned a checkpoint covering the GO, with the same
# root this reader computes. A host that shows two members different histories can't get
# both to cosign one checkpoint.
CK_REF = "refs/heads/baton-checkpoint"
CK_FILE = "checkpoint"


def origin(entries):
    """The log's origin line: stable for the ledger's life (its first entry's hash)."""
    return "baton.invalid/" + entries[0]["hash"][:32]


def ledger_leaves(entries):
    import baton_crypto as c
    return [c.leaf_hash(bytes.fromhex(e["hash"])) for e in entries]


def cosigner_name(who, org):
    return f"{org}/{who}"


def member_keys(entries):
    """{name: raw Ed25519 public key} for members' baton keys (named, not CA)."""
    import baton_crypto as c
    v = baton.verifier(entries)
    out = {}
    if v.charter is not None:
        items = [(n, r["key"]) for (n, ns), r in v.state.items()
                 if ns == baton.NAMESPACE and r["key"] and not r["ca"]]
    else:
        items = [(m["name"], m["key"]) for m in baton.signers_file_members(baton.signers_path())
                 if m["ns"] == baton.NAMESPACE and not m.get("ca")]
    for n, k in items:
        if k.startswith("ssh-ed25519 "):
            out[n] = c.public_from_ssh(k)
    return out, v.owner


def ck_path():
    return os.path.join(baton.home(), CK_FILE)


def read_checkpoint():
    try:
        with open(ck_path(), encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def _save_checkpoint(note):
    tmp = ck_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(note)
    os.replace(tmp, ck_path())


def _fetch_checkpoint():
    """(commit, note) of the remote checkpoint ref, or (None, None)."""
    cfg = config()
    r = _git(["fetch", "--quiet", "--no-tags", "--end-of-options", cfg["url"],
              f"+{CK_REF}:refs/baton/ck"])
    if r.returncode:
        err = r.stderr.decode(errors="replace").lower()
        if "find remote ref" in err:
            return None, None
        raise baton.BatonError("git fetch of the checkpoint failed: " + err.strip())
    commit = _git(["rev-parse", "refs/baton/ck"]).stdout.decode().strip()
    shown = _git(["show", f"{commit}:{CK_FILE}"])
    return commit, shown.stdout.decode("utf-8") if shown.returncode == 0 else None


def _push_checkpoint(note, parent):
    cfg = config()
    blob = _git(["hash-object", "-w", "--stdin"], stdin=note.encode()).stdout.decode().strip()
    tree = _git(["mktree"], stdin=f"100644 blob {blob}\t{CK_FILE}\n".encode()).stdout.decode().strip()
    commit = _git(["commit-tree", tree, "-m", "baton checkpoint"]
                  + (["-p", parent] if parent else [])).stdout.decode().strip()
    r = _git(["push", "--quiet", "--end-of-options", cfg["url"], f"{commit}:{CK_REF}"])
    return r.returncode == 0


def checkpoint_problem(note, entries):
    """Why ``note`` is not a checkpoint of a prefix of ``entries`` (this reader's mirror)."""
    import baton_crypto as c
    try:
        text, _ = c.split_note(note)
        org, size, rh, _ = c.parse_checkpoint(text)
    except ValueError as x:
        return f"not a checkpoint: {x}"
    if not entries or org != origin(entries):
        return f"checkpoint is for origin {org}, not this ledger"
    if size > len(entries):
        return (f"checkpoint covers {size} entries but this mirror has {len(entries)}: "
                "sync first")
    if c.root(ledger_leaves(entries[:size])) != rh:
        return (f"checkpoint root for {size} entries differs from this mirror's: the history "
                "it signs is not the one this reader holds (a split view, or a rewrite)")
    return None


def cosigners(note, entries):
    """{member: timestamp} for valid member cosignatures on ``note``; plus whether the
    owner's log signature is valid."""
    import baton_crypto as c
    text, sigs = c.split_note(note)
    org = c.parse_checkpoint(text)[0]
    keys, owner = member_keys(entries)
    out, credited = {}, set()
    for who in sorted(keys):
        pub = keys[who]
        if pub in credited:  # Assay, #63: one key listed under two names is one witness
            continue
        ts = c.verify_cosig(text, sigs, cosigner_name(who, org), pub)
        if ts is not None:
            out[who] = ts
            credited.add(pub)
    logged = bool(owner and owner in keys and c.verify_log_sig(text, sigs, org, keys[owner]))
    return out, logged


def verified_lines(note, entries):
    """The signature lines of ``note`` that verify: the owner's log signature and member
    cosignatures. Anything else is dropped rather than copied forward (Assay, #63)."""
    import baton_crypto as c
    text, sigs = c.split_note(note)
    org = c.parse_checkpoint(text)[0]
    keys, owner = member_keys(entries)
    raw = note[len(text) + 1:].splitlines(keepends=True)
    keep = []
    for line, sig in zip(raw, sigs):
        n = sig[0]
        if n == org and owner in keys and c.verify_log_sig(text, [sig], org, keys[owner]):
            keep.append(line)
        elif n.startswith(org + "/") and n[len(org) + 1:] in keys and c.verify_cosig(
                text, [sig], n, keys[n[len(org) + 1:]]) is not None:
            keep.append(line)
    return keep


def signed_at_all(note, entries):
    """Does ``note`` parse and carry at least one valid member or log signature?"""
    try:
        who, logged = cosigners(note, entries)
    except ValueError:
        return False
    return bool(who) or logged


def _witness_state_path(who):
    return os.path.join(baton.witness_dir(), baton.ledger_id(), f"cosigned-{who}.json")


def checkpoint(who, tries=20):
    """Cosign (and, as owner, log-sign) a checkpoint of the current ledger. Returns the
    note. Refuses if the ledger doesn't extend the last checkpoint ``who`` cosigned."""
    import baton_crypto as c
    remote = config() is not None
    for attempt in range(tries):
        if remote:
            sync()
            parent, current = _fetch_checkpoint()
        else:
            parent, current = None, read_checkpoint()
        entries = baton.load()
        if not entries:
            raise baton.BatonError("the ledger is empty: nothing to checkpoint")
        keys, owner = member_keys(entries)
        if who not in keys:
            raise baton.BatonError(f"{who} has no ssh-ed25519 baton key on this ledger")
        lv = ledger_leaves(entries)
        org, size, rh = origin(entries), len(entries), c.root(lv)
        # witness duty: never cosign a history that doesn't extend what we cosigned before
        wp = _witness_state_path(who)
        if os.path.exists(wp):
            with open(wp, encoding="utf-8") as f:
                last = json.load(f)
            if last["size"] > size or c.root(lv[:last["size"]]).hex() != last["root"]:
                why = (f"{who} cosigned {last['size']} entries with root {last['root'][:16]}; "
                       "this ledger does not extend that history")
                baton.record_detection("checkpoint", who, last["size"], last["root"], why,
                                       entries)
                raise baton.BatonError("BROKEN: " + why + ". Nothing was signed")
        text = c.checkpoint_text(org, size, rh)
        lines = []
        if current:
            why = checkpoint_problem(current, entries)
            if why and not signed_at_all(current, entries):
                # Assay, #63: junk nobody on this ledger signed must not jam --cosigned for
                # everyone: record it and sign a fresh checkpoint in its place
                baton.record_detection("checkpoint", who, size, rh.hex(),
                                       "replaced an unsigned or unparseable checkpoint: " + why,
                                       entries)
                current = None
            elif why:
                raise baton.BatonError("the published checkpoint, signed by a member, is wrong "
                                       "for this ledger: " + why + ". Nothing was signed")
        if current:
            ctext, _ = c.split_note(current)
            if ctext == text:
                lines = verified_lines(current, entries)
        try:
            lines = _sign_lines(c, who, owner, keys[who], org, text, lines)
        except ValueError as x:
            raise baton.BatonError(f"can't sign as {who}: {x}. Nothing was signed")
        if not lines:
            raise baton.BatonError("nothing to sign")
        note = text + "\n" + "".join(lines)
        if remote and not _push_checkpoint(note, parent):
            time.sleep(0.1 * random.random() * (attempt + 1))
            continue
        _save_checkpoint(note)
        os.makedirs(os.path.dirname(wp), exist_ok=True)
        with open(wp + ".tmp", "w", encoding="utf-8") as f:
            json.dump({"size": size, "root": rh.hex()}, f)
        os.replace(wp + ".tmp", wp)
        return note
    raise baton.BatonError("the checkpoint kept moving; try again")


def _sign_lines(c, who, owner, pub, org, text, lines):
    lines = list(lines)
    kp = baton.key_path(who)
    if who == owner and not any(x.startswith(f"{c.DASH} {org} ") for x in lines):
        sig, _ = c.sign_raw(kp, text.encode())
        lines.insert(0, c.sig_line(org, c.key_id(org, 0x01, pub), sig))
    name = cosigner_name(who, org)
    if not any(x.startswith(f"{c.DASH} {name} ") for x in lines):
        lines.append(c.cosign(text, name, pub, kp, int(time.time())))
    return lines


def sync_checkpoint():
    """Fetch the remote checkpoint into $BATON_HOME/checkpoint (after sync)."""
    if config() is None:
        return read_checkpoint()
    _, note = _fetch_checkpoint()
    if note:
        _save_checkpoint(note)
    return note
