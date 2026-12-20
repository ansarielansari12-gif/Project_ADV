"""Random workload and log builder shared by the tests and the experiments."""
import os
import random

from .wal import WAL, key_after

MAC_KEY = b"logger-mac-key-0"        # first MAC key of the logger (mac / fs modes)
ANCHOR_KEY = b"auditor-anchor-key"   # key of the trusted anchor store


def gen_ops(n_target, rng):
    """Transactions with 1..4 puts followed by a commit, until at least n_target records."""
    ops, tx = [], 0
    while len(ops) < n_target:
        tx += 1
        for _ in range(rng.randint(1, 4)):
            ops.append((tx, "put", f"k{rng.randrange(100)}", f"v{rng.randrange(10 ** 6)}"))
        ops.append((tx, "commit", None, None))
    return ops


def build_log(d, mode, ops, K=None, on_commit=False, **wal_kwargs):
    """Write ops into a fresh log (and anchor file) in directory d. Returns (log, anchor) paths."""
    log = os.path.join(d, "wal.log")
    anc = os.path.join(d, "anchor.log") if (K or on_commit) else None
    w = WAL(log, mode, anc, ANCHOR_KEY if anc else None, K,
            anchor_on_commit=on_commit,
            mac_key=MAC_KEY if mode in ("mac", "fs") else None, **wal_kwargs)
    for txid, op, key, val in ops:
        w.append(txid, op, key, val)
    w.close()
    return log, anc


def leaked_key_for(mode, n_records):
    """Key an insider obtains by stealing the logger's current state at the end of the log."""
    if mode == "mac":
        return MAC_KEY
    if mode == "fs":
        return key_after(MAC_KEY, n_records)
    return None
