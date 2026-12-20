"""Mini write-ahead log (WAL) with optional tamper evidence.

Record = one JSON object per line in an append-only file.

    mode "plain" : lsn, txid, op, key, val, crc
    mode "chain" : ..., prev, hash          hash_i = SHA256(hash_{i-1} || canonical(record i))
    mode "mac"   : chain + mac              mac_i  = HMAC(K, hash_i)               (one static key)
    mode "fs"    : chain + mac              mac_i  = HMAC(A_i, hash_i), A_{i+1} = SHA256(A_i)
                   (forward-secure MAC, idea of Schneier & Kelsey 1999: the key is replaced by a
                   one-way function after each use, so a later key theft cannot forge older entries)

Trusted anchor (optional, chain-based modes only): the logger writes
    (count, head_hash, HMAC(anchor_key, count:head_hash))
to a SEPARATE store that the insider cannot write to (WORM disk, remote syslog, other machine).
An anchor is written every K records (`anchor_every`) and/or after every commit record
(`anchor_on_commit`). Without an anchor, a chain cannot see truncation of the tail nor a
complete rewrite of the chain.

Redo on restart: replay the log and apply only the records of committed transactions.
"""
import hashlib
import hmac
import json
import os
import zlib

GENESIS = "0" * 64
MODES = ("plain", "chain", "mac", "fs")
CHAIN_MODES = ("chain", "mac", "fs")


def canon(r):
    """Canonical bytes of the fields covered by the crc / hash."""
    return json.dumps([r["lsn"], r["txid"], r["op"], r["key"], r["val"]],
                      separators=(",", ":")).encode()


def crc(r):
    return zlib.crc32(canon(r))


def chain_hash(prev, r):
    return hashlib.sha256(prev.encode() + canon(r)).hexdigest()


def record_mac(key, r):
    """MAC of a record: HMAC of its chain hash."""
    return hmac.new(key, r["hash"].encode(), hashlib.sha256).hexdigest()


def evolve(key):
    """One-way key evolution of the forward-secure MAC: A_{i+1} = SHA256(A_i)."""
    return hashlib.sha256(key).digest()


def key_after(key0, n):
    """Key held by the logger after n records in fs mode (A_n)."""
    k = key0
    for _ in range(n):
        k = evolve(k)
    return k


def anchor_mac(key, count, head):
    return hmac.new(key, f"{count}:{head}".encode(), hashlib.sha256).hexdigest()


class TamperError(Exception):
    pass


def load(path):
    """Parse a log file. Returns (records, parse_errors)."""
    recs, errs = [], []
    if not os.path.exists(path):
        return recs, ["log file missing"]
    with open(path, "rb") as f:
        for i, line in enumerate(f, 1):
            try:
                recs.append(json.loads(line))
            except Exception:
                errs.append(f"line {i}: malformed record")
    return recs, errs


def write_records(path, recs):
    with open(path, "w") as f:
        for r in recs:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")


class WAL:
    """Append-only log.

    mode             : "plain", "chain", "mac" or "fs" (see module doc)
    mac_key          : bytes; first key of the "mac" / "fs" modes (needed for those modes)
    anchor_path      : file of the trusted anchor store (None = no anchor)
    anchor_key       : secret key (bytes) held outside the reach of the insider
    anchor_every     : write an anchor every K records
    anchor_on_commit : write an anchor after every commit record
    fsync_every      : fsync the log every N records (0 = never)
    fsync_on_commit  : fsync the log at every commit record (what a real WAL does)
    The anchor file is fsynced at every anchor write whenever one of the two fsync options is on.
    """

    def __init__(self, path, mode="chain", anchor_path=None, anchor_key=None,
                 anchor_every=None, fsync_every=0, anchor_on_commit=False,
                 fsync_on_commit=False, mac_key=None):
        assert mode in MODES
        if mode in ("mac", "fs"):
            assert mac_key, "mode mac/fs needs mac_key"
        if anchor_path:
            assert mode in CHAIN_MODES and anchor_key and (anchor_every or anchor_on_commit)
        self.path, self.mode = path, mode
        self.anchor_path, self.anchor_key = anchor_path, anchor_key
        self.anchor_every, self.anchor_on_commit = anchor_every, anchor_on_commit
        self.fsync_every, self.fsync_on_commit = fsync_every, fsync_on_commit
        self.count, self.prev, self.key = 0, GENESIS, mac_key
        if os.path.exists(path):  # restart: continue chain and key
            recs, _ = load(path)
            self.count = len(recs)
            if recs and mode in CHAIN_MODES:
                self.prev = recs[-1]["hash"]
            if mode == "fs":  # prototype: re-derive A_n from A_0 (a real logger keeps only A_n)
                self.key = key_after(mac_key, self.count)
        self.f = open(path, "ab")
        self.af = open(anchor_path, "ab") if anchor_path else None

    def append(self, txid, op, key=None, val=None):
        assert op in ("put", "del", "commit")
        self.count += 1
        r = {"lsn": self.count, "txid": txid, "op": op, "key": key, "val": val}
        if self.mode == "plain":
            r["crc"] = crc(r)
        else:
            r["prev"] = self.prev
            r["hash"] = chain_hash(self.prev, r)
            self.prev = r["hash"]
            if self.mode in ("mac", "fs"):
                r["mac"] = record_mac(self.key, r)
                if self.mode == "fs":
                    self.key = evolve(self.key)   # the old key is gone
        self.f.write((json.dumps(r, separators=(",", ":")) + "\n").encode())
        is_commit = op == "commit"
        if (self.fsync_every and self.count % self.fsync_every == 0) or \
                (self.fsync_on_commit and is_commit):
            self._sync(self.f)
        if self.af and ((self.anchor_every and self.count % self.anchor_every == 0) or
                        (self.anchor_on_commit and is_commit)):
            line = {"count": self.count, "head": self.prev,
                    "mac": anchor_mac(self.anchor_key, self.count, self.prev)}
            self.af.write((json.dumps(line, separators=(",", ":")) + "\n").encode())
            if self.fsync_every or self.fsync_on_commit:
                self._sync(self.af)
        return r

    @staticmethod
    def _sync(f):
        f.flush()
        os.fsync(f.fileno())

    def close(self):
        self.f.close()
        if self.af:
            self.af.close()


def verify(path, mode, anchor_path=None, anchor_key=None, mac_key=None):
    """Return the list of problems found (empty list = log looks intact)."""
    recs, problems = load(path)
    return _check(recs, problems, mode, anchor_path, anchor_key, mac_key)


def _check(recs, problems, mode, anchor_path, anchor_key, mac_key):
    """Verify records already loaded in memory (so recover() can verify and replay the same bytes)."""
    prev = GENESIS
    key = mac_key
    for i, r in enumerate(recs, 1):
        try:
            if r["lsn"] != i:
                problems.append(f"record {i}: lsn is {r['lsn']}, expected {i}")
            if mode == "plain":
                if r["crc"] != crc(r):
                    problems.append(f"record {i}: bad CRC")
            else:
                if r["prev"] != prev:
                    problems.append(f"record {i}: broken link to previous record")
                if r["hash"] != chain_hash(prev, r):
                    problems.append(f"record {i}: bad hash")
                prev = r["hash"]
                if mode in ("mac", "fs"):
                    if not hmac.compare_digest(r["mac"], record_mac(key, r)):
                        problems.append(f"record {i}: bad MAC")
                    if mode == "fs":
                        key = evolve(key)
        except KeyError as e:
            problems.append(f"record {i}: missing field {e}")
    if anchor_path:
        if not os.path.exists(anchor_path):
            problems.append("anchor store missing")
        else:
            with open(anchor_path, "rb") as f:
                for line in f:
                    a = json.loads(line)
                    if not hmac.compare_digest(
                            a["mac"], anchor_mac(anchor_key, a["count"], a["head"])):
                        problems.append(f"anchor {a['count']}: bad MAC")
                    elif a["count"] > len(recs):
                        problems.append(
                            f"truncated: anchor says {a['count']} records, log has {len(recs)}")
                    elif recs[a["count"] - 1].get("hash") != a["head"]:
                        problems.append(
                            f"anchor {a['count']}: head differs -> chain was rewritten")
    return problems


def recover(path, mode, anchor_path=None, anchor_key=None, verify_first=True, mac_key=None):
    """Redo: rebuild the key-value state from committed transactions only."""
    recs, load_problems = load(path)          # read the file ONCE: verify and replay the same bytes
    if verify_first:                          # (no time-of-check / time-of-use gap for the log file)
        p = _check(recs, load_problems, mode, anchor_path, anchor_key, mac_key)
        if p:
            raise TamperError(p)
    committed = {r["txid"] for r in recs if r["op"] == "commit"}
    state = {}
    for r in recs:
        if r["txid"] not in committed:
            continue
        if r["op"] == "put":
            state[r["key"]] = r["val"]
        elif r["op"] == "del":
            state.pop(r["key"], None)
    return state
