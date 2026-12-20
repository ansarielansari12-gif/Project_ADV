"""5-minute live demo:   python -m walog.demo            (all parts)
                        python -m walog.demo 1|2|3      (one part)

A tiny bank ledger (6 transactions, 18 records) is written to different kinds of logs. An insider with
write access to the log file (but not to the anchor store, nor to the keys) attacks it and repairs everything
it can: LSNs, CRCs and the whole hash chain.

 Part 1  erase a transfer in the middle of the log   -> plain and chain are fooled, the anchor is not
 Part 2  erase the LAST transfer                      -> anchor every K=5 is blind there, anchor on commit is not
 Part 3  insider also stole the logger's MAC key      -> static key is fooled, forward-secure key is not
"""
import os
import random
import shutil
import sys
import tempfile

from .attacks import attack, forge
from .wal import TamperError, load, recover, verify, write_records
from .workload import ANCHOR_KEY, MAC_KEY, build_log, leaked_key_for

# tx1 deposit, tx2 "alice pays bob 50", tx3-5 other accounts, tx6 "carol pays dave 30"
LEDGER = [
    (1, "put", "alice", 100), (1, "put", "bob", 0), (1, "commit", None, None),
    (2, "put", "alice", 50), (2, "put", "bob", 50), (2, "commit", None, None),
    (3, "put", "carol", 70), (3, "put", "dave", 20), (3, "commit", None, None),
    (4, "put", "eve", 10), (4, "put", "frank", 5), (4, "commit", None, None),
    (5, "put", "grace", 40), (5, "put", "heidi", 60), (5, "commit", None, None),
    (6, "put", "carol", 40), (6, "put", "dave", 50), (6, "commit", None, None),
]


def run(title, mode, K=None, on_commit=False, erase_tx=None, compromise=False):
    d = tempfile.mkdtemp()
    log, anc = build_log(d, mode, LEDGER, K, on_commit)
    mk = MAC_KEY if mode in ("mac", "fs") else None
    ak = ANCHOR_KEY if anc else None
    print(f"\n--- {title}")
    print("before attack :", recover(log, mode, anc, ak, mac_key=mk))
    if compromise:  # insider stole the logger's key, raises alice from 50 to 5000, repairs everything it can
        recs, _ = load(log)
        for r in recs:
            if r["txid"] == 2 and r["key"] == "alice":
                r["val"] = 5000
        forge(recs, mode, leaked_key_for(mode, len(recs)))
        write_records(log, recs)
    else:  # insider erases all records of one transaction and forges chain / CRC
        recs, _ = load(log)
        recs = [r for r in recs if r["txid"] != erase_tx]
        forge(recs, mode)
        write_records(log, recs)
    problems = verify(log, mode, anc, ak, mk)
    if problems:
        print("verify        : TAMPERING DETECTED ->", problems[0])
        try:
            recover(log, mode, anc, ak, mac_key=mk)
        except TamperError:
            print("recovery      : refused (log is not trustworthy)")
    else:
        print("verify        : looks fine  (attack NOT detected)")
        print("after attack  :", recover(log, mode, anc, ak, mac_key=mk))
    shutil.rmtree(d)


def part1():
    print("\n=== PART 1: the insider erases 'alice pays bob 50' (transaction 2) ===")
    run("plain WAL (CRC only)", "plain", erase_tx=2)
    run("hash chain only", "chain", erase_tx=2)
    run("hash chain + trusted anchor every 5 records", "chain", K=5, erase_tx=2)


def part2():
    print("\n=== PART 2: the insider erases the LAST transfer 'carol pays dave 30' (transaction 6) ===")
    print("(18 records, anchors every 5 records are at 5, 10, 15: records 16-18 are in the blind window)")
    run("hash chain + anchor every 5 records", "chain", K=5, erase_tx=6)
    run("hash chain + anchor after every commit", "chain", on_commit=True, erase_tx=6)


def part3():
    print("\n=== PART 3: the insider stole the logger's current MAC key and raises alice 50 -> 5000 ===")
    run("MAC per record, one static key", "mac", compromise=True)
    run("forward-secure MAC (key replaced by SHA-256 after each record)", "fs", compromise=True)


if __name__ == "__main__":
    parts = {"1": part1, "2": part2, "3": part3}
    for p in (sys.argv[1:] or ["1", "2", "3"]):
        parts[p]()
