# Results (round 2, final) - measured vs predicted

All numbers come from the CSV files in this folder, produced by `make all`
(`experiments/run_experiments.py`). Predictions were committed **before** the code
and the measurements: round 1 in `predictions/PREDICTIONS.md` (commit `cb3614c`),
round 2 in `predictions/PREDICTIONS_v2.md` (commit `426d916`).

Environment: cloud Linux VM (Linux 6.18, x86_64, 2 vCPU Intel Xeon 2.1 GHz, 8 GB RAM,
ext4 on a virtual disk), Python 3.13. Measured `fsync` latency about 0.1 ms.
**Your laptop will give other cost numbers** (see "How to re-run on your laptop").

Method: 100 trials per cell (fixed seeds), Wilson 95 % confidence intervals;
cost = median of 15 interleaved runs with inter-quartile range (IQR).
Predictions: `predictions/PREDICTIONS.md` (round 1, `cb3614c`), `PREDICTIONS_v2.md` (`426d916`) and
`PREDICTIONS_v3.md` (`eb83ecd`, written after an external review and committed before the new attacks,
the new design column and the new cost configuration were run).
Exp 1, 3 and 4 were re-run for v3 (exp 4 on the whole configuration set, so all cost numbers come from
one single run; the first run is in git history, commit `7e217e7`, and differed by 5-12 % in absolute
speed: absolute throughput drifts between sessions on a shared VM, ratios are stable).

## Exp 1 - detection matrix (`exp1_detection.csv`, `fig1_detection.png`)
Share of attacks detected (%), N = 1000-1049 records, anchor interval K = 50.
Columns: plain | chain | MAC | evolving MAC | chain+anchor K=50 | evolving MAC+anchor K=50 | evolving MAC+anchor on commit.

| attack | plain | chain | MAC | fs | chain+anc | fs+anc | fs+anc on commit |
|---|---|---|---|---|---|---|---|
| naive: delete / reorder / modify | 100 | 100 | 100 | 100 | 100 | 100 | 100 |
| adaptive delete | 0 | 0 | 100 | 100 | 98 | 100 | 100 |
| adaptive reorder | 0 | 0 | 100 | 100 | 99 | 100 | 100 |
| adaptive modify | 0 | 0 | 100 | 100 | 98 | 100 | 100 |
| adaptive rewrite whole log | 0 | 0 | 100 | 100 | 100 | 100 | 100 |
| adaptive cut last 10 records | 0 | 0 | 0 | 0 | 22 | 22 | 100 |
| adaptive erase last transaction | 0 | 0 | 0 | 0 | 7 | 7 | 100 |
| adaptive + stolen key: modify | 0 | 0 | 0 | 100 | 99 | 100 | 100 |
| **new** insert forged committed tx | 0 | 0 | 100 | 100 | 96 | 100 | 100 |
| **new** delete a commit record | 0 | 0 | 100 | 100 | 99 | 100 | 100 |
| **new** append forged tx (no key) | 0 | 0 | 100 | 100 | **0** | 100 | 100 |
| **new** stolen key + append forged tx | 0 | 0 | **0** | **0** | **0** | **0** | **0** |

Predictions (v2 and v3): every cell matched within the confidence interval.
Reading: a CRC or a plain hash chain stops only the naive attacker. A keyed MAC stops the keyless adaptive
attacker but not truncation and not a stolen key. The evolving key protects the **past** against a stolen
key. The anchor sees truncation and rewriting only for the prefix it covers: **an anchor never detects
records appended after it**, so appending a forged committed transaction is caught only by a MAC, and
**no design detects it once the insider holds the logger's current key** (the insider simply continues the
chain; forward security protects the past, not the future). This is the main limit of the approach and
it is the "alice pays bob" scenario in its append form; defending it needs the logger itself to be
trusted at append time (e.g. a trusted hardware counter or an anchor that the logger cannot bypass).

## Exp 2 - truncation vs anchor interval (`exp2_truncation.csv`)
Detection of "cut the last t records" follows P = min(t, K) / K inside the confidence
intervals (e.g. K = 10, t = 5: 53 %; K = 50, t = 25: 57 %; K = 100, t = 50: 45 %).
K = 1 and "anchor on commit" detect 100 % for every t.

## Exp 3 - erase the last committed transaction (`exp3_last_tx.csv`)
| design | detected | CI 95 % | committed prediction | length bias only | exact (N mod K + length bias) |
|---|---|---|---|---|---|
| K=1 | 100 | 96-100 | 100 | 100 | 100 |
| K=5 | 69 | 59-77 | 70 | 77.1 | 77.0 |
| K=10 | 35 | 26-45 | 35 | 38.6 | 38.5 |
| K=50 | 7 | 3-14 | 7 | 7.7 | 8.0 |
| K=100 | 7 | 3-14 | 3.5 | 3.9 | 5.0 |
| anchor on commit | 100 | 96-100 | 100 | 100 | 100 |

**K = 100: a miss that is not statistically significant.** We predicted 3.5 %, measured 7 % (CI 3-14 %), so
the prediction is *inside* the interval: with 100 trials we cannot call it wrong. The committed formula
E[L]/K assumed a uniform N mod K and L uniform; both are false in our workload (the last transaction is
length-biased, P(L) = L/14; N mod 100 only takes 0..~53 for N in 1000..1053). The "exact" column evaluates
detection = P((N mod K) < L) over 20 000 Monte-Carlo workloads with the real generator: 5.0 % for K = 100,
and it is inside every interval. (An earlier version of this file and of the paper said 7.7 % and called the
prediction "wrong"; both were corrected.)

## Exp 4 - cost (`exp4_cost.csv`, `fig3_cost.png`)
Appends per second (median [IQR]) and bytes per record.

| config | fsync at each commit | fsync every 100 records | bytes/record |
|---|---|---|---|
| plain (CRC) | 31 885 [31 176, 32 383] | 122 329 [120 004, 126 398] | 78 |
| chain | 30 085 [28 759, 30 592] | 101 664 [101 151, 106 465] | 210 |
| MAC | 26 048 [24 667, 27 011] | 80 559 [79 923, 82 400] | 283 |
| evolving MAC | 25 809 [24 558, 26 415] | 77 845 [74 522, 79 342] | 283 |
| chain + anchor K=100 | 27 990 [26 905, 28 726] | 94 206 [89 392, 95 451] | 210 |
| chain + anchor on commit | 16 368 [15 688, 17 684] | 26 531 [26 166, 27 981] | 210 |
| chain + anchor K=1 | 7 793 [7 381, 8 384] | 9 591 [9 347, 9 764] | 210 |
| **evolving MAC + anchor on commit** (recommended) | **15 271 [14 933, 15 734]** | **24 113 [23 768, 24 438]** | 283 |

Slowdown against the chain alone:

| | at each commit | every 100 records | predicted |
|---|---|---|---|
| anchor K=100 | 0.93x (-7 %) | 0.93x (-7 %) | >= 20 % slower at group commit (**wrong**) |
| anchor on commit | 1.84x | 3.8x | 1.8-2.2x (ok) at commit; >= 8x (**wrong**) at group commit |
| anchor K=1 | 3.9x | 10.6x | 4x (ok); >= 15x (**wrong**) |
| **evolving MAC + anchor on commit** | **1.97x** | **4.2x** | v3: 15-16.5k and 26-29k rec/s: 15.3k ok, 24.1k slightly below |

Smaller misses: chain vs plain with fsync every 100 is -17 % (predicted <= 15 %); MAC and evolving MAC vs
chain -13...-14 % at commit and -21...-23 % at group commit (predicted <= 10 %). Space: chain 2.7x plain;
MAC 3.6x plain.

**One cost model.** time per record = c + t_fsync x (fsyncs per record), where c is the CPU time (about 9 us
here) and the fsyncs per record are: log 1/3.5 = 0.29 (fsync at each commit) or 0.01 (every 100 records);
anchor 0.29 (on commit), 1 (K = 1), 0.01 (K = 100). Fitting the K=1 and on-commit runs gives
t_fsync = 95-98 us (both policies). We had assumed a disk-like 1 ms in the predictions.

**Transfer to other storage (the slowdown is not a constant of the design).** Slowdown against the chain =
(c + t (f_log + f_anchor)) / (c + t f_log).
- t = 0.1 ms (this VM): on commit 1.8x / 3.8x (commit / group commit), K=1 3.9x / 10.6x. Measured.
- t = 1 ms (typical SSD with a flush): on commit about 2.0x at commit and about 16x at group commit;
  K=1 about 4.4x and about 54x. Computed from the model, NOT measured.
- A **remote** anchor store adds at least one network round trip per anchor on top of its own fsync: on
  commit this is one RTT per commit, i.e. often more than a local fsync. K buys back throughput at the price
  of the blind window.
Group commit makes the base cheap, so the relative price of anchoring on every commit grows with t_fsync.

## Exp 5 - verification and recovery time (`exp5_verify.csv`)
| mode | N=1k | N=10k | N=100k |
|---|---|---|---|
| plain verify (s) | 0.004 | 0.037 | 0.422 |
| chain verify (s) | 0.004 | 0.047 | 0.521 |
| evolving MAC verify (s) | 0.006 | 0.070 | 0.741 |
| redo only (s, plain/chain/fs at 100k) | | | 0.253 / 0.289 / 0.318 |

Verification is linear in N (100k/10k time ratio about 10.6-11.4; predicted 8-12) and about
1.7-2.3x the time of redo alone (100k records). Throughput: plain 237-288k, chain 192-231k, evolving MAC
135-172k records/s. Chain and evolving MAC were a little *faster* than predicted
(60-200k and 40-150k). Linear verification contrasts with O(log n) proofs of
Crosby and Wallach (2009), which we did not implement.

## Bug found on the way (also in the paper annex)
First run of exp1: the static-MAC column showed 0 % detection against keyless
adaptive attacks while the committed prediction was about 100 %. A unit test written
from the design said 100 %, the measurement said 0 %. Cause: our harness passed the
leaked key to *every* adaptive attack, not only to the key-compromise attacker.
Fix in `walog/attacks.py` + regression test in `tests/test_harness.py`; all
experiments were re-run after the fix.

## Round 1 (kept, `results/round1/`)
First version of the experiments (fsync on every record). Its predictions were also
wrong in two places: chain overhead 14 % (predicted < 5 %) and anchor K=100 -29 %
(predicted < 15 %). They motivated the two fsync policies of round 2.

## Limits
Anchor key custody: with HMAC the anchor key must be held by an anchor service or auditor, not by the logger
host; the anchor key and the logger MAC key are separate secrets. If the logger host is compromised **and**
holds the anchor key, the insider can forge anchors (A3 assumes this is not the case). With HMAC the auditor
can also forge anchors; asymmetric signatures would fix this and are not implemented. No design detects an
append after key theft (exp 1). Crash cases: with group commit the anchor file is fsynced at each anchor
while the log is not, so after a power failure the anchor can be ahead of the log (false "truncated"), and a
torn last line is reported as tampering; these are not separated from real attacks. `recover()` now reads the
log once and verifies the same bytes it replays (the earlier version verified and re-read the file, a
time-of-check/time-of-use gap). Single VM; anchor store simulated by a separate local file (a real one is WORM or
remote); no concurrency, checkpoints or log truncation; evolving key re-derived from
the initial key on restart (prototype); synthetic workload; confidence intervals about
+/- 10 points at 100 trials; only one disk type.

## How to re-run on your laptop
`make all` (about 10 minutes) then copy `results/` to `results/run_<yourname>/` and
commit it with a short note comparing t_fsync (cost) on your machine.
