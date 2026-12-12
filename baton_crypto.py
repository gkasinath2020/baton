#!/usr/bin/env python3
# Copyright 2026 Gautham Kasinath
# SPDX-License-Identifier: Apache-2.0
"""baton_crypto: raw Ed25519, RFC 6962 Merkle trees and C2SP signed notes for Baton (D5).

Optional and standard library only (D19). Checkpoints and cosignatures are raw Ed25519
signatures over note text (c2sp.org/signed-note, tlog-checkpoint, tlog-cosignature), which
``ssh-keygen -Y`` can't make: it signs an SSHSIG wrapper. So:

- **Verifying** is pure Python (RFC 8032, section 6). Verification handles no secrets, so
  its speed and timing don't matter for safety; checkpoints are few.
- **Signing** goes through ssh-agent when the key is loaded there (``ssh-add``): the agent
  protocol signs arbitrary bytes, and for an Ed25519 key the result is a plain RFC 8032
  signature, made constant-time inside OpenSSH. Otherwise it falls back to the unencrypted
  key file Baton made (``baton keygen``) and signs in pure Python, which is NOT
  constant-time: fine against a remote attacker, weak against another process timing this
  one on the same machine. Load the key into ssh-agent where that matters.
"""
import base64
import hashlib
import os
import socket
import struct

TOUCHES = {
    "writes": {},
    "runs": {},
    "network": {
        "agent_sign": "the local ssh-agent's Unix socket ($SSH_AUTH_SOCK), only to ask it to "
                      "sign; nothing leaves the machine",
    },
}

# ---------------------------------------------------------------- Ed25519 (RFC 8032 §6)
_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493


def _inv(x):
    return pow(x, _P - 2, _P)


_D = -121665 * _inv(121666) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % _P, (P[1] + P[0]) * (Q[1] + Q[0]) % _P
    C, D = 2 * P[3] * Q[3] * _D % _P, 2 * P[2] * Q[2] % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _equal(P, Q):
    return ((P[0] * Q[2] - Q[0] * P[2]) % _P == 0
            and (P[1] * Q[2] - Q[1] * P[2]) % _P == 0)


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _compress(P):
    zi = _inv(P[2])
    x, y = P[0] * zi % _P, P[1] * zi % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def _hq(b):
    return int.from_bytes(hashlib.sha512(b).digest(), "little") % _Q


def ed25519_verify(public, msg, sig):
    """RFC 8032 verification: True or False, never raises on bad input."""
    if len(public) != 32 or len(sig) != 64:
        return False
    A, R = _decompress(public), _decompress(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _Q:
        return False
    h = _hq(sig[:32] + public + msg)
    return _equal(_mul(s, _G), _add(R, _mul(h, A)))


def ed25519_public(seed):
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    return _compress(_mul(a, _G))


def ed25519_sign_pure(seed, msg):
    """RFC 8032 signing in pure Python. NOT constant-time (see the module docstring)."""
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    A = _compress(_mul(a, _G))
    r = _hq(h[32:] + msg)
    Rs = _compress(_mul(r, _G))
    s = (r + _hq(Rs + A + msg) * a) % _Q
    return Rs + int.to_bytes(s, 32, "little")


# ---------------------------------------------------------------- OpenSSH keys
def _ssh_string(b, i):
    n = struct.unpack(">I", b[i:i + 4])[0]
    return b[i + 4:i + 4 + n], i + 4 + n


def public_from_ssh(pubkey):
    """'ssh-ed25519 AAAA...' -> the raw 32-byte Ed25519 public key."""
    blob = base64.b64decode(pubkey.split()[1])
    kind, i = _ssh_string(blob, 0)
    if kind != b"ssh-ed25519":
        raise ValueError("not an ssh-ed25519 key")
    raw, _ = _ssh_string(blob, i)
    return raw


def seed_from_ssh_private(path):
    """The 32-byte seed of an UNENCRYPTED OpenSSH ed25519 private key file."""
    with open(path, encoding="utf-8") as f:
        body = "".join(x for x in f.read().splitlines() if not x.startswith("-----"))
    b = base64.b64decode(body)
    magic = b"openssh-key-v1\0"
    if not b.startswith(magic):
        raise ValueError("not an OpenSSH private key")
    i = len(magic)
    cipher, i = _ssh_string(b, i)
    kdf, i = _ssh_string(b, i)
    _, i = _ssh_string(b, i)
    if cipher != b"none" or kdf != b"none":
        raise ValueError("the key is passphrase-protected: load it into ssh-agent instead")
    n = struct.unpack(">I", b[i:i + 4])[0]
    i += 4
    for _ in range(n):
        _, i = _ssh_string(b, i)
    priv, _ = _ssh_string(b, i)
    if priv[0:4] != priv[4:8]:  # Mira, #63: the two check ints must match
        raise ValueError("corrupt private key (check ints differ)")
    j = 8
    kind, j = _ssh_string(priv, j)
    if kind != b"ssh-ed25519":
        raise ValueError("not an ed25519 key")
    pub, j = _ssh_string(priv, j)
    sk, j = _ssh_string(priv, j)
    if sk[32:] != pub:
        raise ValueError("corrupt ed25519 private key")
    return sk[:32]


def agent_sign(pubkey, msg, sock_path=None):
    """Ask ssh-agent to sign ``msg`` with the key ``pubkey`` ('ssh-ed25519 AAAA...').
    Returns the raw 64-byte signature, or None if there is no agent or it lacks the key."""
    sock_path = sock_path or os.environ.get("SSH_AUTH_SOCK")
    if not sock_path:
        return None
    blob = base64.b64decode(pubkey.split()[1])
    body = (bytes([13]) + struct.pack(">I", len(blob)) + blob
            + struct.pack(">I", len(msg)) + msg + struct.pack(">I", 0))
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect(sock_path)
            s.sendall(struct.pack(">I", len(body)) + body)
            head = _recv(s, 4)
            reply = _recv(s, struct.unpack(">I", head)[0])
    except OSError:
        return None
    if not reply or reply[0] != 14:
        return None  # SSH_AGENT_FAILURE: the agent doesn't hold this key
    sig, _ = _ssh_string(reply, 1)
    kind, i = _ssh_string(sig, 0)
    raw, _ = _ssh_string(sig, i)
    return raw if kind == b"ssh-ed25519" and len(raw) == 64 else None


def _recv(s, n):
    out = b""
    while len(out) < n:
        chunk = s.recv(n - len(out))
        if not chunk:
            raise OSError("agent closed the connection")
        out += chunk
    return out


def sign_raw(keyfile, msg):
    """Raw Ed25519 over ``msg`` with the key at ``keyfile`` (its .pub beside it): through
    ssh-agent if it holds the key, else from the unencrypted file. -> (sig, how)."""
    with open(keyfile + ".pub", encoding="utf-8") as f:
        pub = f.read().strip()
    public = public_from_ssh(pub)
    sig, how = agent_sign(pub, msg), "ssh-agent"
    if not sig:
        seed = seed_from_ssh_private(keyfile)
        if ed25519_public(seed) != public:  # Mira, #63: a mismatched pair signs uselessly
            raise ValueError(f"{keyfile} and {keyfile}.pub are not one key pair")
        sig, how = ed25519_sign_pure(seed, msg), "key file (pure Python, not constant-time)"
    if not ed25519_verify(public, msg, sig):
        raise ValueError(f"the signature from {how} doesn't verify against {keyfile}.pub")
    return sig, how


# ---------------------------------------------------------------- Merkle tree (RFC 6962/9162)
def leaf_hash(data):
    return hashlib.sha256(b"\x00" + data).digest()


def _node(l, r):
    return hashlib.sha256(b"\x01" + l + r).digest()


def _k(n):
    """The largest power of two smaller than n (n > 1)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def root(leaves):
    """MTH over leaf hashes (already hashed with leaf_hash)."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = _k(n)
    return _node(root(leaves[:k]), root(leaves[k:]))


def consistency_proof(m, leaves):
    """PROOF(m, D[n]) from RFC 9162 §2.1.4.1, for 0 < m <= n."""
    def sub(m, d, b):
        n = len(d)
        if m == n:
            return [] if b else [root(d)]
        k = _k(n)
        if m <= k:
            return sub(m, d[:k], b) + [root(d[k:])]
        return sub(m - k, d[k:], False) + [root(d[:k])]
    if m == 0 or m == len(leaves):
        return []
    return sub(m, leaves, True)


def verify_consistency(first, second, first_hash, second_hash, proof):
    """RFC 9162 §2.1.4.2."""
    if first > second:
        return False
    if first == second:
        return not proof and first_hash == second_hash
    if first == 0:
        return not proof
    if not proof:
        return False
    if first & (first - 1) == 0:
        proof = [first_hash] + list(proof)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = _node(c, fr), _node(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == first_hash and sr == second_hash and sn == 0


# ---------------------------------------------------------------- signed notes (C2SP)
DASH = "—"


def key_id(name, sigtype, public):
    return hashlib.sha256(name.encode() + b"\n" + bytes([sigtype]) + public).digest()[:4]


def vkey(name, public, sigtype=0x01):
    """The verifier key string: <name>+<hex key id>+<base64(type || public key)>."""
    return (f"{name}+{key_id(name, sigtype, public).hex()}+"
            + base64.b64encode(bytes([sigtype]) + public).decode())


def parse_vkey(s):
    name, kid, b = s.rsplit("+", 2)
    raw = base64.b64decode(b, validate=True)
    sigtype, public = raw[0], raw[1:]
    if key_id(name, sigtype, public).hex() != kid:
        raise ValueError(f"verifier key {name}: key id doesn't match the key")
    return name, sigtype, public


def split_note(note):
    """-> (text, [(name, key id bytes, signature bytes)]). The text ends in a newline."""
    i = note.rfind("\n\n")
    if i < 0:
        raise ValueError("not a signed note: no blank line before the signatures")
    text, sigs = note[:i + 1], []
    for line in note[i + 2:].splitlines():
        if not line.startswith(DASH + " "):
            raise ValueError(f"not a signature line: {line[:40]!r}")
        name, _, b = line[2:].rpartition(" ")
        raw = base64.b64decode(b, validate=True)
        if base64.b64encode(raw).decode() != b:
            raise ValueError("non-canonical base64 in a signature line")
        sigs.append((name, raw[:4], raw[4:]))
    return text, sigs


def sig_line(name, kid, payload):
    return f"{DASH} {name} {base64.b64encode(kid + payload).decode()}\n"


def checkpoint_text(origin, size, root_hash):
    return f"{origin}\n{size}\n{base64.b64encode(root_hash).decode()}\n"


def parse_checkpoint(text):
    lines = text.rstrip("\n").split("\n")
    if len(lines) < 3 or not lines[1].isdigit() or (lines[1] != "0" and lines[1][0] == "0"):
        raise ValueError("not a checkpoint")
    return lines[0], int(lines[1]), base64.b64decode(lines[2], validate=True), lines[3:]


def cosign_message(origin, size, root_hash, timestamp, extensions=()):
    """The cosignature/v1 message (c2sp.org/tlog-cosignature)."""
    return ("cosignature/v1\n" + f"time {timestamp}\n"
            + checkpoint_text(origin, size, root_hash)
            + "".join(x + "\n" for x in extensions)).encode()


def verify_log_sig(text, sigs, name, public):
    kid = key_id(name, 0x01, public)
    for n, k, s in sigs:
        if n == name and k == kid:
            return ed25519_verify(public, text.encode(), s)
    return False


def verify_cosig(text, sigs, name, public):
    """-> the cosignature's timestamp if a valid cosignature/v1 by (name, public) is present,
    else None."""
    origin, size, rh, ext = parse_checkpoint(text)
    kid = key_id(name, 0x04, public)
    for n, k, s in sigs:
        if n == name and k == kid and len(s) == 72:
            ts = struct.unpack(">Q", s[:8])[0]
            if ed25519_verify(public, cosign_message(origin, size, rh, ts, ext), s[8:]):
                return ts
    return None


def cosign(text, name, public, keyfile, timestamp):
    origin, size, rh, ext = parse_checkpoint(text)
    sig, _ = sign_raw(keyfile, cosign_message(origin, size, rh, timestamp, ext))
    return sig_line(name, key_id(name, 0x04, public), struct.pack(">Q", timestamp) + sig)
