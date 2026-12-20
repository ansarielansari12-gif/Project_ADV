"""Experiments for T2.

usage: python -m experiments.run_experiments exp1|exp2|exp3|exp4|exp5|figures|main-figure

  exp1  detection matrix: 7 log designs x 14 attacks, 100 trials per cell   -> results/exp1_detection.csv
  exp2  truncation vs anchor design (K, on-commit), 100 trials per cell      -> results/exp2_truncation.csv
  exp3  "erase the last committed transaction" by anchor design              -> results/exp3_last_tx.csv
  exp4  cost: appends per second, 15 runs, two fsync policies, bytes/record   -> results/exp4_cost.csv
  exp5  verification time vs log size                                         -> results/exp5_verify.csv
  figures      fig1..fig4 from the csv files
  main-figure  exp1 + fig1 only (the figure of the seed-paper idea: what a chain alone cannot detect)

Predictions: predictions/PREDICTIONS.md (round 1) and predictions/PREDICTIONS_v2.md (round 2), both
committed before the measurements. Fixed random seeds: re-running gives the same detection numbers.
"""
import csv
import math
import os
import random
import shutil
import statistics
import sys
import tempfile
import time

from walog.attacks import attack
from walog.wal import WAL, load, recover, verify
from walog.workload import ANCHOR_KEY, MAC_KEY, build_log, gen_ops, leaked_key_for

RES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results")
os.makedirs(RES, exist_ok=True)


# ------------------------------------------------------------------ helpers
def wilson(k, n, z=1.96):
    """95 % Wilson confidence interval of a proportion k/n (in [0,1])."""
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def write_csv(name, header, rows):
    with open(os.path.join(RES, name), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def read_csv(name):
    with open(os.path.join(RES, name)) as f:
        return list(csv.DictReader(f))


def check(log, mode, anc):
    return verify(log, mode, anc, ANCHOR_KEY if anc else None,
                  MAC_KEY if mode in ("mac", "fs") else None)


def copy_case(log0, anc0):
    d = tempfile.mkdtemp()
    log = os.path.join(d, "wal.log")
    shutil.copy(log0, log)
    anc = None
    if anc0:
        anc = os.path.join(d, "anchor.log")
        shutil.copy(anc0, anc)
    return d, log, anc


# ------------------------------------------------------------------ experiment 1
MODES1 = [("plain", "plain", None, False), ("chain", "chain", None, False), ("mac", "mac", None, False),
          ("fs", "fs", None, False), ("chain+anchor", "chain", 50, False), ("fs+anchor", "fs", 50, False),
          ("fs+anchor on commit", "fs", None, True)]
VARIANTS1 = [("delete", False), ("reorder", False), ("modify", False),
             ("delete", True), ("reorder", True), ("modify", True), ("rewrite_all", True),
             ("truncate", True), ("erase_last_tx", True), ("compromise_modify", True),
             ("insert_tx", True), ("delete_commit", True), ("append_tx", True), ("append_tx_key", True)]
TRIALS = 100
T_TRUNC = 10


def exp1():
    hits = {(m[0], v): 0 for m in MODES1 for v in VARIANTS1}
    for trial in range(TRIALS):
        n = random.Random(1000 + trial).randint(1000, 1049)
        ops = gen_ops(n, random.Random(trial))
        for mname, mode, K, oc in MODES1:
            base = tempfile.mkdtemp()
            log0, anc0 = build_log(base, mode, ops, K, oc)
            for vi, (kind, adaptive) in enumerate(VARIANTS1):
                d, log, anc = copy_case(log0, anc0)
                rng = random.Random(trial * 100 + vi)  # same attack position in every mode
                attack(log, mode, kind, adaptive, rng, t=T_TRUNC,
                       leaked_key=leaked_key_for(mode, len(ops)))
                if check(log, mode, anc):
                    hits[(mname, (kind, adaptive))] += 1
                shutil.rmtree(d)
            shutil.rmtree(base)
    rows = []
    for (mname, (kind, adaptive)), h in hits.items():
        lo, hi = wilson(h, TRIALS)
        rows.append([mname, kind, "adaptive" if adaptive else "naive", TRIALS, h,
                     round(h / TRIALS, 3), round(lo, 3), round(hi, 3)])
    write_csv("exp1_detection.csv",
              ["mode", "attack", "attacker", "trials", "detected", "rate", "ci_lo", "ci_hi"], rows)
    for r in rows:
        print(f"{r[0]:13s} {r[1]:18s} {r[2]:8s} detected {r[5] * 100:5.1f} %")


# ------------------------------------------------------------------ experiment 2
DESIGNS2 = [("K=1", 1, False), ("K=10", 10, False), ("K=50", 50, False), ("K=100", 100, False),
            ("on commit", None, True)]
TS2 = [1, 5, 10, 25, 50, 100]


def exp2():
    hits = {(d[0], t): 0 for d in DESIGNS2 for t in TS2}
    for dname, K, oc in DESIGNS2:
        for trial in range(TRIALS):
            rng = random.Random(5000 + trial)
            n = rng.randint(1000, 1399)
            ops = gen_ops(n, random.Random(trial))
            base = tempfile.mkdtemp()
            log0, anc0 = build_log(base, "chain", ops, K, oc)
            for t in TS2:
                d, log, anc = copy_case(log0, anc0)
                attack(log, "chain", "truncate", False, random.Random(trial), t=t)
                if check(log, "chain", anc):
                    hits[(dname, t)] += 1
                shutil.rmtree(d)
            shutil.rmtree(base)
    rows = []
    for dname, K, oc in DESIGNS2:
        for t in TS2:
            h = hits[(dname, t)]
            lo, hi = wilson(h, TRIALS)
            pred = 1.0 if oc else min(t, K) / K
            rows.append([dname, t, TRIALS, h, round(h / TRIALS, 3), round(lo, 3), round(hi, 3),
                         round(pred, 3)])
    write_csv("exp2_truncation.csv",
              ["design", "t", "trials", "detected", "rate", "ci_lo", "ci_hi", "predicted"], rows)
    for r in rows:
        print(f"{r[0]:10s} t={r[1]:4d} measured {r[4] * 100:5.1f} %  predicted {r[7] * 100:5.1f} %")


# ------------------------------------------------------------------ experiment 3
DESIGNS3 = [("K=1", 1, False), ("K=5", 5, False), ("K=10", 10, False), ("K=50", 50, False),
            ("K=100", 100, False), ("on commit", None, True)]


def corrected_prediction(K):
    """Detection of 'erase last tx' with the length-biased size of the last transaction.

    The last transaction is the one that crosses the target length, so its size L (2..5 records) is
    length-biased: P(L) = L/14. It is detected iff the cut goes below the last anchor: P = min(L,K)/K.
    """
    return sum(L / 14 * min(L, K) / K for L in (2, 3, 4, 5))


def exact_prediction(K, samples=20000):
    """Detection of 'erase last tx' = P((N mod K) < L) with the real joint distribution of the log size N
    and of the size L of its last transaction (Monte Carlo over the same workload generator)."""
    hit = 0
    for i in range(samples):
        n = random.Random(10 ** 6 + i).randint(1000, 1049)
        ops = gen_ops(n, random.Random(10 ** 7 + i))
        N, last = len(ops), ops[-1][0]
        L = sum(1 for o in ops if o[0] == last)
        hit += (N % K) < L
    return hit / samples


def exp3():
    hits = {d[0]: 0 for d in DESIGNS3}
    for dname, K, oc in DESIGNS3:
        for trial in range(TRIALS):
            n = random.Random(1000 + trial).randint(1000, 1049)
            ops = gen_ops(n, random.Random(trial))
            base = tempfile.mkdtemp()
            log0, anc0 = build_log(base, "chain", ops, K, oc)
            d, log, anc = copy_case(log0, anc0)
            attack(log, "chain", "erase_last_tx", True, random.Random(trial))
            if check(log, "chain", anc):
                hits[dname] += 1
            shutil.rmtree(d)
            shutil.rmtree(base)
    rows = []
    committed = {"K=1": 1.0, "K=5": 0.70, "K=10": 0.35, "K=50": 0.07, "K=100": 0.035, "on commit": 1.0}
    for dname, K, oc in DESIGNS3:
        h = hits[dname]
        lo, hi = wilson(h, TRIALS)
        corr = 1.0 if oc else corrected_prediction(K)
        exact = 1.0 if oc else exact_prediction(K)
        rows.append([dname, TRIALS, h, round(h / TRIALS, 3), round(lo, 3), round(hi, 3),
                     committed[dname], round(corr, 3), round(exact, 3)])
    write_csv("exp3_last_tx.csv",
              ["design", "trials", "detected", "rate", "ci_lo", "ci_hi", "predicted_committed",
               "predicted_length_bias_only", "predicted_exact"], rows)
    for r in rows:
        print(f"{r[0]:10s} detected {r[3] * 100:5.1f} %  (committed prediction {r[6] * 100:.1f} %, "
              f"length bias only {r[7] * 100:.1f} %, exact {r[8] * 100:.1f} %)")


# ------------------------------------------------------------------ experiment 4
CONFIGS4 = [("plain", "plain", None, False), ("chain", "chain", None, False),
            ("mac", "mac", None, False), ("fs", "fs", None, False),
            ("chain+anchor K=100", "chain", 100, False),
            ("chain+anchor on commit", "chain", None, True),
            ("chain+anchor K=1", "chain", 1, False),
            ("fs+anchor on commit", "fs", None, True)]
POLICIES4 = [("commit", 3000), ("every100", 20000)]   # (fsync policy, records)
RUNS4 = 15


def one_run(ops, mode, K, oc, policy):
    d = tempfile.mkdtemp()
    log = os.path.join(d, "wal.log")
    anc = os.path.join(d, "anchor.log") if (K or oc) else None
    kw = {"fsync_on_commit": True} if policy == "commit" else {"fsync_every": 100}
    w = WAL(log, mode, anc, ANCHOR_KEY if anc else None, K, anchor_on_commit=oc,
            mac_key=MAC_KEY if mode in ("mac", "fs") else None, **kw)
    t0 = time.perf_counter()
    for txid, op, key, val in ops:
        w.append(txid, op, key, val)
    w.close()
    dt = time.perf_counter() - t0
    size = os.path.getsize(log)
    shutil.rmtree(d)
    return len(ops) / dt, size / len(ops)


def quartiles(xs):
    q = statistics.quantiles(xs, n=4, method="inclusive")
    return q[0], q[2]


def exp4():
    rows = []
    for policy, n in POLICIES4:
        ops = gen_ops(n, random.Random(42))
        samples = {c[0]: [] for c in CONFIGS4}
        sizes = {}
        for c in CONFIGS4:                      # warm-up, not counted
            one_run(ops[:300], c[1], c[2], c[3], policy)
        for _ in range(RUNS4):                  # interleaved: slow drifts hit all configs alike
            for name, mode, K, oc in CONFIGS4:
                rps, bpr = one_run(ops, mode, K, oc, policy)
                samples[name].append(rps)
                sizes[name] = bpr
        for name, *_ in CONFIGS4:
            xs = samples[name]
            q1, q3 = quartiles(xs)
            rows.append([policy, name, len(ops), RUNS4, round(statistics.median(xs)), round(q1),
                         round(q3), round(min(xs)), round(max(xs)), round(sizes[name], 1)])
            print(f"{policy:9s} {name:24s} median {rows[-1][4]:>8d} rec/s  IQR [{rows[-1][5]}, {rows[-1][6]}]"
                  f"  {sizes[name]:.0f} B/record")
    write_csv("exp4_cost.csv", ["fsync_policy", "config", "records", "runs", "median_rps", "q1_rps",
                                "q3_rps", "min_rps", "max_rps", "bytes_per_record"], rows)


# ------------------------------------------------------------------ experiment 5
SIZES5 = [1000, 10000, 100000]
RUNS5 = 5


def exp5():
    rows = []
    for n in SIZES5:
        ops = gen_ops(n, random.Random(7))
        for mode in ("plain", "chain", "fs"):
            d = tempfile.mkdtemp()
            log, _ = build_log(d, mode, ops)
            mk = MAC_KEY if mode == "fs" else None
            tv, tr = [], []
            for _ in range(RUNS5):
                t0 = time.perf_counter(); assert verify(log, mode, mac_key=mk) == []
                tv.append(time.perf_counter() - t0)
                t0 = time.perf_counter(); recover(log, mode, verify_first=False)
                tr.append(time.perf_counter() - t0)
            nrec = len(load(log)[0])
            rows.append([mode, nrec, RUNS5, round(statistics.median(tv), 4), round(statistics.median(tr), 4),
                         round(nrec / statistics.median(tv)), round(os.path.getsize(log) / nrec, 1)])
            print(f"{mode:6s} N={nrec:7d} verify {rows[-1][3]:.3f} s ({rows[-1][5]} rec/s)  "
                  f"redo only {rows[-1][4]:.3f} s")
            shutil.rmtree(d)
    write_csv("exp5_verify.csv", ["mode", "records", "runs", "verify_s", "redo_only_s",
                                  "verify_records_per_s", "bytes_per_record"], rows)


# ------------------------------------------------------------------ figures
BLUE, ORANGE, GRAY, TEAL, LBLUE, DORANGE = "#2F5D8F", "#D9531E", "#8A94A3", "#1F7A74", "#8DB4E2", "#8F3410"


def _style(ax):
    ax.spines[["top", "right"]].set_visible(False)


def fig1():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    rows = read_csv("exp1_detection.csv")
    rate = {(r["mode"], r["attack"], r["attacker"]): float(r["rate"]) * 100 for r in rows}
    modes = [m[0] for m in MODES1]
    heads = ["plain\n(CRC)", "hash\nchain", "MAC\n(static key)", "MAC\n(evolving key)",
             "chain +\nanchor K=50", "evolving MAC\n+ anchor K=50", "evolving MAC\n+ anchor on\ncommit"]
    attacks = [("naive: delete / reorder / modify", None),
               ("adaptive: delete", ("delete", "adaptive")),
               ("adaptive: reorder", ("reorder", "adaptive")),
               ("adaptive: modify", ("modify", "adaptive")),
               ("adaptive: rewrite whole log", ("rewrite_all", "adaptive")),
               ("adaptive: cut last 10 records", ("truncate", "adaptive")),
               ("adaptive: erase last transaction", ("erase_last_tx", "adaptive")),
               ("adaptive + stolen current key: modify", ("compromise_modify", "adaptive")),
               ("adaptive: insert forged committed tx", ("insert_tx", "adaptive")),
               ("adaptive: delete a commit record", ("delete_commit", "adaptive")),
               ("adaptive: append forged tx (no key)", ("append_tx", "adaptive")),
               ("adaptive + stolen key: append forged tx", ("append_tx_key", "adaptive"))]
    M = np.zeros((len(attacks), len(modes)))
    for i, (label, key) in enumerate(attacks):
        for j, m in enumerate(modes):
            if key is None:
                M[i, j] = min(rate[(m, k, "naive")] for k in ("delete", "reorder", "modify"))
            else:
                M[i, j] = rate[(m, key[0], key[1])]
    fig, ax = plt.subplots(figsize=(8.6, 5.6))
    im = ax.imshow(M, cmap="Blues", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(range(len(modes)))
    ax.set_xticklabels(heads, fontsize=8)
    ax.xaxis.tick_top()
    ax.set_yticks(range(len(attacks)))
    ax.set_yticklabels([a[0] for a in attacks], fontsize=8.5)
    for i in range(M.shape[0]):
        for j in range(M.shape[1]):
            v = M[i, j]
            ax.text(j, i, f"{v:.0f}" if v in (0, 100) else f"{v:.1f}", ha="center", va="center",
                    fontsize=9, color="white" if v > 60 else "#0F1B2D", fontweight="bold")
    ax.set_xticks(np.arange(-.5, len(modes)), minor=True)
    ax.set_yticks(np.arange(-.5, len(attacks)), minor=True)
    ax.grid(which="minor", color="white", linewidth=1.5)
    ax.tick_params(which="both", length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    fig.text(0.01, 0.01, "Share of attacks detected (%), 100 trials per cell, N = 1000-1049 records.",
             fontsize=7.5, color="#444")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    fig.savefig(os.path.join(RES, "fig1_detection.png"), dpi=200)
    plt.close(fig)


def fig2():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(8.6, 3.2), gridspec_kw={"width_ratios": [1.15, 1]})
    ax = axes[0]
    rows = read_csv("exp2_truncation.csv")
    cols = {"K=1": TEAL, "K=10": BLUE, "K=50": ORANGE, "K=100": DORANGE, "on commit": "#222222"}
    for d, c in cols.items():
        rr = [r for r in rows if r["design"] == d]
        ts = [int(r["t"]) for r in rr]
        ax.errorbar(ts, [float(r["rate"]) * 100 for r in rr],
                    yerr=[[(float(r["rate"]) - float(r["ci_lo"])) * 100 for r in rr],
                          [(float(r["ci_hi"]) - float(r["rate"])) * 100 for r in rr]],
                    fmt="o-", ms=3.5, lw=1.2, capsize=1.5, color=c, label=d)
        ax.plot(ts, [float(r["predicted"]) * 100 for r in rr], "--", lw=0.9, color=c, alpha=0.7)
    ax.set_xscale("log")
    ax.set_xlabel("records cut from the tail (t)", fontsize=8.5)
    ax.set_ylabel("cut detected (%)", fontsize=8.5)
    ax.set_title("(a) Truncation: measured vs. min(t,K)/K (dashed)", fontsize=8.5)
    ax.legend(fontsize=7, ncol=2, loc="lower right")
    ax.tick_params(labelsize=8)
    _style(ax)
    ax = axes[1]
    rows = read_csv("exp3_last_tx.csv")
    names = [r["design"] for r in rows]
    vals = [float(r["rate"]) * 100 for r in rows]
    err = [[(float(r["rate"]) - float(r["ci_lo"])) * 100 for r in rows],
           [(float(r["ci_hi"]) - float(r["rate"])) * 100 for r in rows]]
    bc = [BLUE if n != "on commit" else "#222222" for n in names]
    ax.bar(range(len(names)), vals, yerr=err, capsize=2, color=bc, width=0.65)
    ax.plot(range(len(names)), [float(r["predicted_exact"]) * 100 for r in rows], "D", ms=4.5,
            color=ORANGE, label="exact prediction (N mod K, length bias)")
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels(names, fontsize=7.5, rotation=30)
    ax.set_ylabel("erased last transaction\ndetected (%)", fontsize=8.5)
    ax.set_title("(b) Blind window: last committed tx", fontsize=8.5)
    ax.legend(fontsize=7, loc="upper center")
    ax.tick_params(labelsize=8)
    _style(ax)
    fig.tight_layout()
    fig.savefig(os.path.join(RES, "fig2_blindwindow.png"), dpi=200)
    plt.close(fig)


def fig3():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    rows = read_csv("exp4_cost.csv")
    colors = {"plain": GRAY, "chain": BLUE, "mac": LBLUE, "fs": TEAL, "chain+anchor K=100": ORANGE,
              "chain+anchor on commit": DORANGE, "chain+anchor K=1": "#222222",
              "fs+anchor on commit": "#7A2A05"}
    short = {"plain": "plain", "chain": "chain", "mac": "mac", "fs": "fs",
             "chain+anchor K=100": "anchor\nK=100", "chain+anchor on commit": "anchor\non\ncommit",
             "chain+anchor K=1": "anchor\nK=1", "fs+anchor on commit": "fs+anc.\non\ncommit"}
    fig, axes = plt.subplots(1, 2, figsize=(8.6, 3.1))
    titles = {"commit": "fsync at every commit (like a real WAL)", "every100": "fsync every 100 records (group commit)"}
    for ax, pol in zip(axes, ["commit", "every100"]):
        rr = [r for r in rows if r["fsync_policy"] == pol]
        med = [int(r["median_rps"]) for r in rr]
        lo = [m - int(r["q1_rps"]) for m, r in zip(med, rr)]
        hi = [int(r["q3_rps"]) - m for m, r in zip(med, rr)]
        ax.bar(range(len(rr)), med, yerr=[lo, hi], capsize=2, width=0.65,
               color=[colors[r["config"]] for r in rr])
        ax.set_yscale("log")
        ax.set_xticks(range(len(rr)))
        ax.set_xticklabels([short[r["config"]] for r in rr], fontsize=6.8)
        ax.set_title(titles[pol], fontsize=8.5)
        ax.set_ylabel("appends / second (median, IQR)", fontsize=8)
        ax.tick_params(labelsize=7.5)
        for i, m in enumerate(med):
            ax.text(i, m * 1.12, f"{m / 1000:.1f}k" if m >= 1000 else str(m), ha="center", fontsize=6.5)
        ax.set_ylim(top=max(med) * 3)
        _style(ax)
    fig.tight_layout()
    fig.savefig(os.path.join(RES, "fig3_cost.png"), dpi=200)
    plt.close(fig)


def figures():
    fig1(); fig2(); fig3()
    print("figures written to results/")


def main_figure():
    exp1()
    fig1()
    print("main figure: results/fig1_detection.png")


if __name__ == "__main__":
    {"exp1": exp1, "exp2": exp2, "exp3": exp3, "exp4": exp4, "exp5": exp5, "figures": figures,
     "main-figure": main_figure}[sys.argv[1]]()
