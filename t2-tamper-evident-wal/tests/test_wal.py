import os
import random
import tempfile
import unittest

from walog.attacks import attack
from walog.wal import WAL, TamperError, key_after, load, recover, verify
from walog.workload import ANCHOR_KEY, MAC_KEY, build_log, gen_ops, leaked_key_for

KEY = ANCHOR_KEY
# (name, mode, K, on_commit)
CONFIGS = [("plain", "plain", None, False), ("chain", "chain", None, False),
           ("mac", "mac", None, False), ("fs", "fs", None, False),
           ("chain+anchor", "chain", 10, False), ("fs+anchor", "fs", 10, False),
           ("chain+commit-anchor", "chain", None, True)]


def make(mode, n, K=None, on_commit=False, seed=0):
    d = tempfile.mkdtemp()
    ops = gen_ops(n, random.Random(seed))
    log, anc = build_log(d, mode, ops, K, on_commit)
    return log, anc


def check(log, mode, anc):
    return verify(log, mode, anc, KEY, MAC_KEY if mode in ("mac", "fs") else None)


def fixed_ops(n_tx):
    """n_tx transactions of exactly 3 records (put, put, commit)."""
    ops = []
    for t in range(1, n_tx + 1):
        ops += [(t, "put", f"a{t}", t), (t, "put", f"b{t}", t * 2), (t, "commit", None, None)]
    return ops


class TestWAL(unittest.TestCase):
    def test_intact_logs_verify(self):
        for name, mode, K, oc in CONFIGS:
            log, anc = make(mode, 100, K, oc)
            self.assertEqual(check(log, mode, anc), [], name)

    def test_redo_only_committed(self):
        d = tempfile.mkdtemp()
        log = os.path.join(d, "w.log")
        w = WAL(log, "chain")
        w.append(1, "put", "a", 1); w.append(1, "commit")
        w.append(2, "put", "b", 2)  # never committed
        w.append(3, "put", "a", 9); w.append(3, "del", "a"); w.append(3, "commit")
        w.close()
        self.assertEqual(recover(log, "chain"), {})

    def test_restart_continues_chain_and_key(self):
        for mode in ("chain", "mac", "fs"):
            d = tempfile.mkdtemp()
            log = os.path.join(d, "w.log")
            kw = {"mac_key": MAC_KEY} if mode in ("mac", "fs") else {}
            w = WAL(log, mode, **kw); w.append(1, "put", "a", 1); w.close()
            w = WAL(log, mode, **kw); w.append(1, "commit"); w.close()
            self.assertEqual(verify(log, mode, mac_key=kw.get("mac_key")), [], mode)
            self.assertEqual(len(load(log)[0]), 2)

    def test_naive_attacks_detected_everywhere(self):
        rng = random.Random(1)
        for name, mode, K, oc in CONFIGS:
            for kind in ("delete", "reorder", "modify"):
                log, anc = make(mode, 100, K, oc)
                attack(log, mode, kind, False, rng)
                self.assertTrue(check(log, mode, anc), (name, kind))

    def test_adaptive_defeats_plain_and_chain(self):
        rng = random.Random(2)
        for mode in ("plain", "chain"):
            for kind in ("delete", "reorder", "modify", "rewrite_all"):
                log, anc = make(mode, 100)
                attack(log, mode, kind, True, rng)
                self.assertEqual(check(log, mode, anc), [], (mode, kind))

    def test_mac_modes_detect_adaptive_edits_followed_by_records(self):
        rng = random.Random(3)
        for mode in ("mac", "fs"):
            for kind in ("modify", "rewrite_all", "reorder"):
                log, anc = make(mode, 100)
                attack(log, mode, kind, True, rng)
                self.assertTrue(check(log, mode, anc), (mode, kind))

    def test_anchor_detects_adaptive_edits_up_to_last_anchor(self):
        rng = random.Random(4)
        for kind in ("delete", "reorder", "modify", "rewrite_all"):
            log, anc = make("chain", 100, 10)  # N is a multiple of K or close: edits inside anchored area
            ops_n = len(load(log)[0])
            attack(log, "chain", kind, True, rng)
            self.assertTrue(check(log, "chain", anc), (kind, ops_n))

    def test_truncate_window(self):
        # K=10, ops fixed to exactly 105 records: last anchor at 100. Cutting 5 (down to 100) is
        # invisible, cutting 6 (down to 99) is detected.
        for t, expect in ((5, False), (6, True)):
            d = tempfile.mkdtemp()
            ops = fixed_ops(35)  # 105 records
            log, anc = build_log(d, "chain", ops, 10)
            attack(log, "chain", "truncate", False, random.Random(0), t=t)
            self.assertEqual(bool(check(log, "chain", anc)), expect, t)

    def test_blind_window_erase_last_tx_and_anchor_on_commit(self):
        # 6 transactions of 3 records = 18 records; K=5 -> last anchor at 15, last tx = records 16..18
        ops = fixed_ops(6)
        d1, d2 = tempfile.mkdtemp(), tempfile.mkdtemp()
        log, anc = build_log(d1, "chain", ops, 5)
        attack(log, "chain", "erase_last_tx", True, random.Random(0))
        self.assertEqual(check(log, "chain", anc), [], "K=5 does not see it")
        log, anc = build_log(d2, "chain", ops, None, True)  # anchor after every commit
        attack(log, "chain", "erase_last_tx", True, random.Random(0))
        self.assertTrue(check(log, "chain", anc), "anchor on commit sees it")

    def test_key_compromise_static_mac_vs_forward_secure(self):
        for mode, expect in (("mac", False), ("fs", True)):
            log, anc = make(mode, 100)
            n = len(load(log)[0])
            attack(log, mode, "compromise_modify", True, random.Random(5),
                   leaked_key=leaked_key_for(mode, n))
            self.assertEqual(bool(check(log, mode, anc)), expect, mode)

    def test_key_evolution_is_one_way_chain(self):
        self.assertNotEqual(key_after(MAC_KEY, 1), MAC_KEY)
        self.assertEqual(key_after(MAC_KEY, 3), key_after(key_after(MAC_KEY, 1), 2))

    def test_recover_refuses_tampered_log(self):
        log, anc = make("chain", 100, 10)
        attack(log, "chain", "modify", True, random.Random(3))
        with self.assertRaises(TamperError):
            recover(log, "chain", anc, KEY)

    def test_wrong_anchor_key_fails(self):
        log, anc = make("chain", 100, 10)
        self.assertTrue(verify(log, "chain", anc, b"other-key"))

    def test_wrong_mac_key_fails(self):
        log, _ = make("fs", 50)
        self.assertTrue(verify(log, "fs", mac_key=b"not-the-key"))


if __name__ == "__main__":
    unittest.main()
