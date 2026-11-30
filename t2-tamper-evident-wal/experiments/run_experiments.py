"""Experiments for T2.   usage: python -m experiments.run_experiments exp1|exp2|exp3|figures

Predictions are in predictions/PREDICTIONS.md (committed before the first run).
Results are written to results/*.csv and results/*.png.
"""
import csv
import os
import random
import shutil
import statistics
import sys
import tempfile
import time

from walog.attacks import attack
from walog.wal import WAL, verify

KEY = b"auditor-secret"
RES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results")
os.makedirs(RES, exist_ok=True)


def make_log(d, mode, n, K=None, seed=0):
    rng = random.Random(seed)
    log = os.path.join(d, "wal.log")
    anc = os.path.join(d, "anchor.log") if K else None
    w = WAL(log, mode, anc, KEY if K else None, K)
    for i in range(n):
        t = i // 3
        if i % 3 == 2:
            w.append(t, "commit")
        else:
            w.append(t, "put", f"k{rng.randrange(100)}", f"v{rng.randrange(10**6)}")
    w.close()
    return log, anc


def write_csv(name, header, rows):
    with open(os.path.join(RES, name), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def read_csv(name):
    with open(os.path.join(RES, name)) as f:
        return list(csv.DictReader(f))


# ---------------------------------------------------------------- experiment 1
MODES1 = [("plain", "plain", None), ("chain", "chain", None), ("chain+anchor", "chain", 50)]
VARIANTS1 = [("delete", False), ("reorder", False), ("modify", False),
             ("delete", True), ("reorder", True), ("modify", True), ("truncate", False)]
TRIALS1 = 100
T_TRUNC = 10


def exp1():
    rows = []
    hits = {(m[0], v): 0 for m in MODES1 for v in VARIANTS1}
    for trial in range(TRIALS1):
        rng = random.Random(1000 + trial)
        n = rng.randint(1000, 1049)
        for mname, mode, K in MODES1:
            base = tempfile.mkdtemp()
            log0, anc = make_log(base, mode, n, K, seed=trial)
            for v in VARIANTS1:
                kind, adaptive = v
                d = tempfile.mkdtemp()
                log = os.path.join(d, "wal.log")
                shutil.copy(log0, log)
                anc2 = None
                if anc:
                    anc2 = os.path.join(d, "anchor.log")
                    shutil.copy(anc, anc2)
                attack(log, mode, kind, adaptive, rng, t=T_TRUNC)
                if verify(log, mode, anc2, KEY):
                    hits[(mname, v)] += 1
                shutil.rmtree(d)
            shutil.rmtree(base)
    for (mname, v), h in hits.items():
        rows.append([mname, v[0], "adaptive" if v[1] else "naive", TRIALS1, h, h / TRIALS1])
    write_csv("exp1_detection.csv", ["mode", "attack", "attacker", "trials", "detected", "rate"], rows)
    for r in rows:
        print(f"{r[0]:13s} {r[1]:9s} {r[2]:8s} detected {r[5]*100:5.1f} %")


# ---------------------------------------------------------------- experiment 2
KS2 = [1, 10, 50, 100]
TS2 = [1, 5, 10, 25, 50, 100]
TRIALS2 = 100


def exp2():
    hits = {(K, t): 0 for K in KS2 for t in TS2}
    for K in KS2:
        for trial in range(TRIALS2):
            rng = random.Random(5000 + 100 * K + trial)
            n = rng.randint(1000, 1399)
            base = tempfile.mkdtemp()
            log0, anc = make_log(base, "chain", n, K, seed=trial)
            for t in TS2:
                d = tempfile.mkdtemp()
                log = os.path.join(d, "wal.log")
                shutil.copy(log0, log)
                a2 = os.path.join(d, "anchor.log")
                shutil.copy(anc, a2)
                attack(log, "chain", "truncate", False, rng, t=t)
                if verify(log, "chain", a2, KEY):
                    hits[(K, t)] += 1
                shutil.rmtree(d)
            shutil.rmtree(base)
    rows = [[K, t, TRIALS2, hits[(K, t)], hits[(K, t)] / TRIALS2, min(t, K) / K]
            for K in KS2 for t in TS2]
    write_csv("exp2_truncation.csv", ["K", "t", "trials", "detected", "rate", "predicted"], rows)
    for r in rows:
        print(f"K={r[0]:4d} t={r[1]:4d} measured {r[4]*100:5.1f} %  predicted {r[5]*100:5.1f} %")


# ---------------------------------------------------------------- experiment 3
CONFIGS3 = [("plain", "plain", None), ("chain", "chain", None),
            ("chain+anchor K=100", "chain", 100), ("chain+anchor K=1", "chain", 1)]
FSYNC3 = [(1, 2000), (100, 20000)]   # (fsync every N records, number of records)
RUNS3 = 5


def one_run(mode, K, fsync_every, n):
    d = tempfile.mkdtemp()
    log = os.path.join(d, "wal.log")
    anc = os.path.join(d, "anchor.log") if K else None
    w = WAL(log, mode, anc, KEY if K else None, K, fsync_every)
    t0 = time.perf_counter()
    for i in range(n):
        if i % 3 == 2:
            w.append(i // 3, "commit")
        else:
            w.append(i // 3, "put", f"k{i % 100}", f"value-{i}")
    w.close()
    dt = time.perf_counter() - t0
    size = os.path.getsize(log)
    shutil.rmtree(d)
    return n / dt, size / n


def exp3():
    rows = []
    for fs, n in FSYNC3:
        for name, mode, K in CONFIGS3:
            rates = []
            for _ in range(RUNS3):
                r, bytes_per = one_run(mode, K, fs, n)
                rates.append(r)
            rows.append([fs, name, n, RUNS3, round(statistics.median(rates)),
                         round(min(rates)), round(max(rates)), round(bytes_per, 1)])
            print(f"fsync/{fs:<4d} {name:20s} median {rows[-1][4]:>8d} rec/s "
                  f"(min {rows[-1][5]}, max {rows[-1][6]}), {bytes_per:.0f} B/record")
    write_csv("exp3_throughput.csv",
              ["fsync_every", "config", "records", "runs", "median_rps", "min_rps", "max_rps",
               "bytes_per_record"], rows)


# ---------------------------------------------------------------- figures
def figures():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    colors = {"plain": "#9aa5b1", "chain": "#4c78a8", "chain+anchor": "#e4572e"}

    # Fig 1
    rows = read_csv("exp1_detection.csv")
    labels = []
    for kind, adaptive in VARIANTS1:
        labels.append(f"{kind}\n{'adaptive' if adaptive else 'naive'}" if kind != "truncate"
                      else f"truncate\n(t={T_TRUNC})")
    fig, ax = plt.subplots(figsize=(9, 4))
    w = 0.26
    for j, (mname, _, _) in enumerate(MODES1):
        vals = []
        for kind, adaptive in VARIANTS1:
            r = next(x for x in rows if x["mode"] == mname and x["attack"] == kind
                     and x["attacker"] == ("adaptive" if adaptive else "naive"))
            vals.append(float(r["rate"]) * 100)
        ax.bar([i + (j - 1) * w for i in range(len(vals))], vals, w, label=mname, color=colors[mname])
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, fontsize=8)
    ax.set_ylabel("attacks detected (%)")
    ax.set_ylim(0, 105)
    ax.set_title("Exp 1: which insider attacks are detected (100 trials per bar, K=50)")
    ax.legend(loc="center right", fontsize=8)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(os.path.join(RES, "fig1_detection.png"), dpi=160)
    plt.close(fig)

    # Fig 2
    rows = read_csv("exp2_truncation.csv")
    fig, ax = plt.subplots(figsize=(6.5, 4))
    cmap = ["#4c78a8", "#59a14f", "#e4572e", "#b07aa1"]
    for c, K in zip(cmap, KS2):
        rr = [r for r in rows if int(r["K"]) == K]
        ts = [int(r["t"]) for r in rr]
        ax.plot(ts, [float(r["rate"]) * 100 for r in rr], "o-", color=c, label=f"K={K} measured")
        ax.plot(ts, [float(r["predicted"]) * 100 for r in rr], "--", color=c, alpha=0.6)
    ax.set_xscale("log")
    ax.set_xlabel("records truncated from the tail (t)")
    ax.set_ylabel("detected (%)")
    ax.set_title("Exp 2: truncation detection (dashed = prediction min(t,K)/K)")
    ax.legend(fontsize=8)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(os.path.join(RES, "fig2_truncation.png"), dpi=160)
    plt.close(fig)

    # Fig 3
    rows = read_csv("exp3_throughput.csv")
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.6))
    for ax, fs in zip(axes, [str(f) for f, _ in FSYNC3]):
        rr = [r for r in rows if r["fsync_every"] == fs]
        names = [r["config"] for r in rr]
        vals = [int(r["median_rps"]) for r in rr]
        ax.bar(range(len(vals)), vals, color=["#9aa5b1", "#4c78a8", "#e4572e", "#b07aa1"])
        ax.set_xticks(range(len(vals)))
        ax.set_xticklabels([n.replace(" ", "\n") for n in names], fontsize=7)
        ax.set_title(f"fsync every {fs} record(s)", fontsize=9)
        ax.set_ylabel("appends / second (median of 5)")
        ax.spines[["top", "right"]].set_visible(False)
    fig.suptitle("Exp 3: cost of the protection")
    fig.tight_layout()
    fig.savefig(os.path.join(RES, "fig3_throughput.png"), dpi=160)
    plt.close(fig)
    print("figures written to results/")


if __name__ == "__main__":
    {"exp1": exp1, "exp2": exp2, "exp3": exp3, "figures": figures}[sys.argv[1]]()
