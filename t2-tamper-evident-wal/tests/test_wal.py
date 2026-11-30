import os
import random
import tempfile
import unittest

from walog.attacks import attack
from walog.wal import WAL, TamperError, load, recover, verify

KEY = b"test-key"


def make(d, mode, n, K=None):
    log = os.path.join(d, "wal.log")
    anc = os.path.join(d, "anchor.log") if K else None
    w = WAL(log, mode, anc, KEY if K else None, K)
    for i in range(n):
        t = i // 3
        if i % 3 == 2:
            w.append(t, "commit")
        else:
            w.append(t, "put", f"k{i % 7}", f"v{i}")
    w.close()
    return log, anc


class TestWAL(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_intact_logs_verify(self):
        for mode, K in (("plain", None), ("chain", None), ("chain", 10)):
            d = tempfile.mkdtemp()
            log, anc = make(d, mode, 100, K)
            self.assertEqual(verify(log, mode, anc, KEY), [])

    def test_redo_only_committed(self):
        log = os.path.join(self.d, "w.log")
        w = WAL(log, "chain")
        w.append(1, "put", "a", 1); w.append(1, "commit")
        w.append(2, "put", "b", 2)  # never committed
        w.append(3, "put", "a", 9); w.append(3, "del", "a"); w.append(3, "commit")
        w.close()
        self.assertEqual(recover(log, "chain"), {})

    def test_restart_continues_chain(self):
        log = os.path.join(self.d, "w.log")
        w = WAL(log, "chain"); w.append(1, "put", "a", 1); w.close()
        w = WAL(log, "chain"); w.append(1, "commit"); w.close()
        self.assertEqual(verify(log, "chain"), [])
        self.assertEqual(len(load(log)[0]), 2)

    def test_naive_attacks_detected_everywhere(self):
        rng = random.Random(1)
        for mode, K in (("plain", None), ("chain", None), ("chain", 10)):
            for kind in ("delete", "reorder", "modify"):
                d = tempfile.mkdtemp()
                log, anc = make(d, mode, 100, K)
                attack(log, mode, kind, False, rng)
                self.assertTrue(verify(log, mode, anc, KEY), (mode, K, kind))

    def test_adaptive_defeats_plain_and_chain_not_anchor(self):
        rng = random.Random(2)
        for kind in ("delete", "reorder", "modify"):
            for mode, K, expect_detect in (("plain", None, False),
                                           ("chain", None, False),
                                           ("chain", 10, True)):
                d = tempfile.mkdtemp()
                log, anc = make(d, mode, 100, K)  # 100 = multiple of K -> tail anchored
                attack(log, mode, kind, True, rng)
                self.assertEqual(bool(verify(log, mode, anc, KEY)), expect_detect,
                                 (mode, K, kind))

    def test_truncate_window(self):
        # K=10, N=105 -> last anchor at 100. Dropping 5 records (down to 100) is invisible,
        # dropping 6 (down to 99) is detected.
        for t, expect in ((5, False), (6, True)):
            d = tempfile.mkdtemp()
            log, anc = make(d, "chain", 105, 10)
            attack(log, "chain", "truncate", False, random.Random(0), t=t)
            self.assertEqual(bool(verify(log, "chain", anc, KEY)), expect)

    def test_recover_refuses_tampered_log(self):
        d = tempfile.mkdtemp()
        log, anc = make(d, "chain", 100, 10)
        attack(log, "chain", "modify", True, random.Random(3))
        with self.assertRaises(TamperError):
            recover(log, "chain", anc, KEY)

    def test_wrong_anchor_key_fails(self):
        d = tempfile.mkdtemp()
        log, anc = make(d, "chain", 100, 10)
        self.assertTrue(verify(log, "chain", anc, b"other-key"))


if __name__ == "__main__":
    unittest.main()
