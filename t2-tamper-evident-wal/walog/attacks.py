"""Insider attacks on a log file.

Threat model: the insider can read and write the log file (but NOT the trusted anchor
store and NOT the anchor key). Two skill levels:
  naive    : edits the file and leaves everything else as it is
  adaptive : after the edit, repairs everything it can without a secret:
             renumbers LSNs, recomputes CRCs, and recomputes the whole hash chain
Truncating the tail needs no repair, so it is the same for both levels.
"""
from .wal import GENESIS, chain_hash, crc, load, write_records

KINDS = ("delete", "reorder", "modify", "truncate")


def forge(recs, mode):
    """Re-create all the redundancy that does not depend on a secret."""
    prev = GENESIS
    for i, r in enumerate(recs, 1):
        r["lsn"] = i
        if mode == "plain":
            r["crc"] = crc(r)
        else:
            r["prev"] = prev
            r["hash"] = chain_hash(prev, r)
            prev = r["hash"]


def attack(path, mode, kind, adaptive, rng, t=10):
    recs, _ = load(path)
    n = len(recs)
    if kind == "delete":
        del recs[rng.randrange(n)]
    elif kind == "reorder":
        i = rng.randrange(n - 1)
        recs[i], recs[i + 1] = recs[i + 1], recs[i]
    elif kind == "modify":
        i = rng.choice([j for j, r in enumerate(recs) if r["op"] == "put"])
        recs[i]["val"] = str(recs[i]["val"]) + "*"
    elif kind == "truncate":
        recs = recs[: n - t]
    else:
        raise ValueError(kind)
    if adaptive and kind != "truncate":
        forge(recs, mode)
    write_records(path, recs)
