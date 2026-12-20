"""Regression test for a bug found while running experiment 1 (see results/RESULTS.md):
the harness handed the stolen MAC key to EVERY adaptive attacker, so the static-MAC mode looked
broken (0 % detection) although only the key-compromise attacker is supposed to hold the key."""
import random
import tempfile
import unittest

from walog.attacks import attack
from walog.wal import verify
from walog.workload import MAC_KEY, build_log, gen_ops, leaked_key_for


class TestKeyOnlyForCompromiseAttacker(unittest.TestCase):
    def test_static_mac_detects_keyless_adaptive_edit_even_if_key_is_passed(self):
        ops = gen_ops(200, random.Random(1))
        log, _ = build_log(tempfile.mkdtemp(), "mac", ops)
        attack(log, "mac", "modify", True, random.Random(2), leaked_key=leaked_key_for("mac", len(ops)))
        self.assertTrue(verify(log, "mac", mac_key=MAC_KEY))

    def test_static_mac_is_fooled_by_the_key_compromise_attacker(self):
        ops = gen_ops(200, random.Random(1))
        log, _ = build_log(tempfile.mkdtemp(), "mac", ops)
        attack(log, "mac", "compromise_modify", True, random.Random(2),
               leaked_key=leaked_key_for("mac", len(ops)))
        self.assertEqual(verify(log, "mac", mac_key=MAC_KEY), [])


if __name__ == "__main__":
    unittest.main()


class TestNewAttacks(unittest.TestCase):
    """Attacks added after review: insert, delete commit, append with / without a stolen key."""

    def _run(self, mode, kind, K=None, on_commit=False, seed=3):
        import random, shutil, tempfile
        from walog.attacks import attack
        from walog.wal import verify
        from walog.workload import ANCHOR_KEY, MAC_KEY, build_log, gen_ops, leaked_key_for
        ops = gen_ops(300, random.Random(seed))
        d = tempfile.mkdtemp()
        log, anc = build_log(d, mode, ops, K, on_commit)
        attack(log, mode, kind, True, random.Random(seed), leaked_key=leaked_key_for(mode, len(ops)))
        p = verify(log, mode, anc, ANCHOR_KEY if anc else None, MAC_KEY if mode in ("mac", "fs") else None)
        shutil.rmtree(d)
        return bool(p)

    def test_append_keyless_needs_a_mac(self):
        self.assertFalse(self._run("chain", "append_tx", K=10))      # anchor cannot see appended records
        self.assertTrue(self._run("mac", "append_tx"))
        self.assertTrue(self._run("fs", "append_tx"))

    def test_append_with_stolen_key_is_undetectable(self):
        for mode in ("mac", "fs"):
            self.assertFalse(self._run(mode, "append_tx_key", on_commit=True))

    def test_insert_and_delete_commit(self):
        self.assertFalse(self._run("chain", "insert_tx"))
        self.assertTrue(self._run("chain", "insert_tx", K=10))
        self.assertTrue(self._run("mac", "insert_tx"))
        self.assertFalse(self._run("chain", "delete_commit"))
        self.assertTrue(self._run("chain", "delete_commit", on_commit=True))

    def test_recover_reads_the_file_once(self):
        import inspect
        from walog import wal
        src = inspect.getsource(wal.recover)
        self.assertEqual(src.count("load(path)"), 1)
