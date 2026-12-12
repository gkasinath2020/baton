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
    },
    "runs": {
        "_git": "git: init --bare, fetch, show, hash-object, mktree, commit-tree, push",
    },
    "network": {
        "_git": "git fetch and git push to the URL in remote.json, over whatever transport "
                "that URL names (ssh, https, a path); credentials are git's own",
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


def _git(args, stdin=None, bare=True, who="baton"):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL=ALLOWED_PROTOCOLS,
               GIT_AUTHOR_NAME=who, GIT_AUTHOR_EMAIL=f"{who}@baton.invalid",
               GIT_COMMITTER_NAME=who, GIT_COMMITTER_EMAIL=f"{who}@baton.invalid")
    cmd = ["git"] + (["--git-dir", os.path.join(baton.home(), "remote.git")] if bare else [])
    return subprocess.run(cmd + args, input=stdin, capture_output=True, timeout=120, env=env)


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


def status():
    cfg = config()
    if not cfg:
        return "no remote: this ledger is local only"
    local = baton.load()
    return (f"remote: git {cfg['url']} {cfg['ref']}\nmirror: {len(local)} entries"
            + (f", head #{local[-1]['seq']} {local[-1]['hash'][:16]}" if local else ""))
