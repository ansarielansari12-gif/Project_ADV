"""Insider attacks on a log file.

Threat model: the insider can read and write the log file, but NOT the trusted anchor store, NOT the
anchor key and NOT the logger's MAC key. Two skill levels:
  naive    : edits the file and leaves everything else as it is
  adaptive : after the edit, repairs everything it can without a secret: renumbers LSNs,
             recomputes CRCs and the whole hash chain. It cannot recompute MACs or anchors.
One extra attacker for the seed-paper idea (Schneier & Kelsey):
  compromise_modify : adaptive modify by an insider who ALSO stole the logger's key as it is at the
             end of the log. With one static MAC key it can re-MAC every record; with the evolving
             key (fs) it cannot go back to the keys of older records.
Added after review: insert_tx (forged committed transaction in the middle), delete_commit (remove the
commit record of a transaction), append_tx (forged committed transaction at the end, no key) and
append_tx_key (the same by an insider who holds the logger's current key: nothing can detect it).
Kinds: delete, reorder, modify, truncate, rewrite_all, erase_last_tx, compromise_modify, insert_tx,
delete_commit, append_tx, append_tx_key.
"""
from .wal import GENESIS, chain_hash, crc, evolve, load, record_mac, write_records

KINDS = ("delete", "reorder", "modify", "truncate", "rewrite_all", "erase_last_tx",
         "compromise_modify", "insert_tx", "delete_commit", "append_tx", "append_tx_key")
FORGED_TX = 10 ** 9


def _forged_tx():
    return [{"lsn": 0, "txid": FORGED_TX, "op": "put", "key": "alice", "val": "5000"},
            {"lsn": 0, "txid": FORGED_TX, "op": "commit", "key": None, "val": None}]


def forge(recs, mode, leaked_key=None, n_old=None):
    """Re-create all the redundancy that does not depend on a secret.

    leaked_key: only used in mode "mac" (static key): the insider can then re-MAC every record.
    In mode "fs" the leaked key is the key AFTER the last record, so it cannot help with old records.
    Without a usable key the old MACs are left as they are (they no longer match).
    """
    prev = GENESIS
    fs_key = leaked_key if (mode == "fs" and n_old is not None) else None
    for i, r in enumerate(recs, 1):
        r["lsn"] = i
        if mode == "plain":
            r["crc"] = crc(r)
        else:
            r["prev"] = prev
            r["hash"] = chain_hash(prev, r)
            prev = r["hash"]
            if mode == "mac" and leaked_key:
                r["mac"] = record_mac(leaked_key, r)
            elif fs_key is not None and i > n_old:
                # key theft: the insider can CONTINUE the evolving chain (forward security protects
                # only the past), so records appended after the theft get valid MACs
                r["mac"] = record_mac(fs_key, r)
                fs_key = evolve(fs_key)


def attack(path, mode, kind, adaptive, rng, t=10, leaked_key=None):
    recs, _ = load(path)
    n = len(recs)
    if kind == "delete":
        del recs[rng.randrange(n)]
    elif kind == "reorder":
        i = rng.randrange(n - 1)
        recs[i], recs[i + 1] = recs[i + 1], recs[i]
    elif kind in ("modify", "compromise_modify"):
        i = rng.choice([j for j, r in enumerate(recs) if r["op"] == "put"])
        recs[i]["val"] = str(recs[i]["val"]) + "*"
    elif kind == "truncate":
        recs = recs[: n - t]
    elif kind == "rewrite_all":
        for r in recs:
            if r["op"] == "put":
                r["val"] = str(r["val"]) + "*"
    elif kind == "insert_tx":
        j = rng.choice([k for k, r in enumerate(recs) if r["op"] == "commit"])
        recs[j + 1:j + 1] = _forged_tx()
    elif kind == "delete_commit":
        del recs[rng.choice([k for k, r in enumerate(recs) if r["op"] == "commit"])]
    elif kind in ("append_tx", "append_tx_key"):
        recs.extend(_forged_tx())
    elif kind == "erase_last_tx":
        last = recs[-1]["txid"]
        recs = [r for r in recs if r["txid"] != last]
    else:
        raise ValueError(kind)
    keyed = kind in ("compromise_modify", "append_tx_key")
    if keyed:
        adaptive = True
    if adaptive and kind not in ("truncate", "erase_last_tx"):
        # only the key-theft attackers hold a key; every other adaptive insider has none
        forge(recs, mode, leaked_key if keyed else None, n_old=n if kind == "append_tx_key" else None)
    write_records(path, recs)
