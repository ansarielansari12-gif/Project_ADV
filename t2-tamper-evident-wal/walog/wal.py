"""Mini write-ahead log (WAL) with optional tamper evidence.

Record format (one JSON object per line, append-only file):
    plain mode : lsn, txid, op, key, val, crc
    chain mode : lsn, txid, op, key, val, prev, hash

    hash_i = SHA256( hash_{i-1} || canonical(lsn, txid, op, key, val) )   (hash chain)

Trusted anchor (optional): every K records, the logger writes
    (count, head_hash, HMAC(anchor_key, count:head_hash))
to a SEPARATE store that the insider cannot write to (think: WORM storage, remote
syslog, another machine). Without the anchor, a hash chain alone cannot detect
truncation of the tail or a complete rewrite of the chain.

Redo on restart: replay the log, apply only the records of committed transactions.
"""
import hashlib
import hmac
import json
import os
import zlib

GENESIS = "0" * 64


def canon(r):
    """Canonical bytes of the fields covered by crc / hash."""
    return json.dumps([r["lsn"], r["txid"], r["op"], r["key"], r["val"]],
                      separators=(",", ":")).encode()


def crc(r):
    return zlib.crc32(canon(r))


def chain_hash(prev, r):
    return hashlib.sha256(prev.encode() + canon(r)).hexdigest()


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

    mode          : "plain" (CRC only) or "chain" (hash chain)
    anchor_path   : file of the trusted anchor store (None = no anchor)
    anchor_key    : secret key (bytes) held outside the reach of the insider
    anchor_every  : write an anchor every K records
    fsync_every   : fsync the log every N records (0 = never, only flush at close)
    """

    def __init__(self, path, mode="chain", anchor_path=None, anchor_key=None,
                 anchor_every=None, fsync_every=0):
        assert mode in ("plain", "chain")
        if anchor_path:
            assert mode == "chain" and anchor_key and anchor_every
        self.path, self.mode = path, mode
        self.anchor_path, self.anchor_key = anchor_path, anchor_key
        self.anchor_every, self.fsync_every = anchor_every, fsync_every
        self.count, self.prev = 0, GENESIS
        if os.path.exists(path):  # restart: continue the chain
            recs, _ = load(path)
            self.count = len(recs)
            if recs and mode == "chain":
                self.prev = recs[-1]["hash"]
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
        self.f.write((json.dumps(r, separators=(",", ":")) + "\n").encode())
        durable = self.fsync_every and self.count % self.fsync_every == 0
        if durable:
            self._sync(self.f)
        if self.af and self.count % self.anchor_every == 0:
            line = {"count": self.count, "head": self.prev,
                    "mac": anchor_mac(self.anchor_key, self.count, self.prev)}
            self.af.write((json.dumps(line, separators=(",", ":")) + "\n").encode())
            if self.fsync_every:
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


def verify(path, mode, anchor_path=None, anchor_key=None):
    """Return the list of problems found (empty list = log looks intact)."""
    recs, problems = load(path)
    prev = GENESIS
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


def recover(path, mode, anchor_path=None, anchor_key=None, verify_first=True):
    """Redo: rebuild the key-value state from committed transactions only."""
    if verify_first:
        p = verify(path, mode, anchor_path, anchor_key)
        if p:
            raise TamperError(p)
    recs, _ = load(path)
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
