"""2-minute live demo for the teacher:  python -m walog.demo

A tiny bank ledger is written to three kinds of log. An insider with write access to
the log file erases the transaction "alice pays bob 50" and repairs everything it can.
"""
import os
import random
import shutil
import tempfile

from .attacks import forge
from .wal import WAL, TamperError, load, recover, verify, write_records

KEY = b"secret-held-by-the-auditor"


def ledger(path, mode, anchor_path=None, K=None):
    w = WAL(path, mode, anchor_path, KEY if anchor_path else None, K)
    w.append(1, "put", "alice", 100); w.append(1, "put", "bob", 0); w.append(1, "commit")
    w.append(2, "put", "alice", 50); w.append(2, "put", "bob", 50); w.append(2, "commit")  # the transfer
    for t in range(3, 7):
        w.append(t, "put", f"acct{t}", t * 10); w.append(t, "commit")
    w.close()


def insider_erases_transfer(path, mode):
    """Adaptive insider: removes the 3 records of tx 2, then forges chain / CRC."""
    recs, _ = load(path)
    recs = [r for r in recs if r["txid"] != 2]
    forge(recs, mode)
    write_records(path, recs)


def run(title, mode, anchored):
    d = tempfile.mkdtemp()
    log, anc = os.path.join(d, "wal.log"), os.path.join(d, "anchor.log") if anchored else None
    ledger(log, mode, anc, 5)
    print(f"\n=== {title} ===")
    print("before attack :", recover(log, mode, anc, KEY if anc else None))
    insider_erases_transfer(log, mode)
    problems = verify(log, mode, anc, KEY if anc else None)
    if problems:
        print("verify        : TAMPERING DETECTED ->", problems[0])
        try:
            recover(log, mode, anc, KEY)
        except TamperError:
            print("recovery      : refused (log is not trustworthy)")
    else:
        print("verify        : looks fine (attack NOT detected)")
        print("after attack  :", recover(log, mode))
    shutil.rmtree(d)


if __name__ == "__main__":
    run("1. plain WAL (CRC only)", "plain", False)
    run("2. hash chain only", "chain", False)
    run("3. hash chain + trusted anchor (every 5 records)", "chain", True)
