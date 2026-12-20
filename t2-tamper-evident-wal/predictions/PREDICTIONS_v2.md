# Predictions v2 (final phase) - committed BEFORE the new code and BEFORE any new measurement

The first round of predictions is in `PREDICTIONS.md` (commit cb3614c) and its outcome in
`results/RESULTS.md`. This second round extends the project in three ways, each driven by
something the first round showed or the course/seed papers suggest:

1. **Seed-paper idea reproduced.** Schneier & Kelsey chain the entries and protect them with MAC keys
   that are replaced by a one-way function after each use (forward-secure MAC). We add two modes:
   `mac` (HMAC of every record with one static key) and `fs` (key evolves: A_{j+1} = SHA256(A_j)).
2. **Close the blind window.** In round 1 the last K-1 records after the last anchor are unprotected.
   Since redo replays only *committed* transactions, the dangerous attack is "erase the last committed
   transaction". New defense: `anchor on commit` (write an anchor after every commit record).
3. **Stronger analysis.** More attack cases (rewrite the whole log, erase last transaction, key compromise),
   confidence intervals, 15 runs for the cost, verification cost and space cost.

## Common setup
- Workload: transactions with a random number of puts (1 to 4, uniform), each followed by a commit record,
  generated until the log has at least N records, N drawn uniformly in [1000, 1049]. So a transaction has
  L = 2..5 records (mean 3.5).
- Anchor interval K = 50 unless stated. Anchors are written to a separate file that the insider cannot touch.
- Insider model: writes the log file freely; does NOT know the anchor key nor the logger's MAC key, except in
  the explicit "key compromise" attack, where it knows the key the logger holds at the end of the log.
- *Adaptive* insider = renumbers LSNs, recomputes CRC and the whole hash chain (no secret needed).
- Detection rate = share of 100 trials in which `verify()` reports at least one problem. Sampling noise of a
  rate near 50 % with 100 trials is about +-5 points (95 % Wilson interval about +-10).

## Experiment 1 - detection matrix (100 trials per cell)
Modes (columns): plain (CRC) | chain | mac (static key) | fs (evolving key) | chain+anchor | fs+anchor.

| Attack | plain | chain | mac | fs | chain+anchor | fs+anchor |
|---|---|---|---|---|---|---|
| naive delete / reorder / modify | 100 | 100 | 100 | 100 | 100 | 100 |
| adaptive delete | 0 | 0 | ~100 | ~100 | ~97.6 | ~100 |
| adaptive reorder | 0 | 0 | ~100 | ~100 | ~97.6 | ~100 |
| adaptive modify | 0 | 0 | ~100 | ~100 | ~97.6 | ~100 |
| adaptive rewrite whole log | 0 | 0 | 100 | 100 | 100 | 100 |
| adaptive truncate last 10 records | 0 | 0 | 0 | 0 | ~20 | ~20 |
| adaptive erase last committed tx | 0 | 0 | 0 | 0 | ~7 | ~7 |
| key compromise + modify | 0 | 0 | 0 | ~100 | ~97.6 | ~100 |

Why:
- Without a secret, an adaptive insider can fix CRC and chain, so plain and chain detect nothing (0 %).
- With a MAC per record the insider cannot recompute the MACs, so any edit that is followed by at least one
  record is detected (about 100 %; a delete of the very last record is a truncation, 1 chance in 1000).
- Truncation and "erase last transaction" leave a valid prefix. MAC modes cannot see them (0 %). The anchor sees them only
  if the cut reaches below the last anchored count C = floor(N/K)*K: P = min(t,K)/K = 10/50 = 20 % for t = 10;
  for the last transaction P = E[L]/K = 3.5/50 = 7 %.
- An edit at position p changes the chain head at every anchored count >= p, so chain+anchor detects it iff p <= C:
  P = C/N, about 97.6 % for N in [1000,1049] and K = 50.
- Static MAC + compromised key: the insider recomputes every MAC, so 0 % (mac column). Evolving key: the old keys cannot be recovered from the
  current one (one-way hash), so edits before the compromise stay detected (about 100 %).

## Experiment 2 - truncation vs anchor design (N in [1000,1399], 100 trials per cell)
Chain+anchor with K in {1, 10, 50, 100} and t in {1, 5, 10, 25, 50, 100} records cut from the tail:
P(detect) = min(t, K)/K. New: anchor on commit: 100 % for every t >= 1, because the last record of a log is always a
commit record, so any cut removes an anchored commit.

## Experiment 3 - erase the last committed transaction, by anchor design (100 trials per cell)
Detection: K = 1: 100 % | K = 5: ~70 % | K = 10: ~35 % | K = 50: ~7 % | K = 100: ~3.5 % | on commit: 100 %.
(Formula: 1 - E[max(0, K - L)]/K with L uniform in {2,3,4,5}.)

## Experiment 4 - cost of the protection (15 runs, median and inter-quartile range)
Two durability policies: *commit* (fsync the log at every commit record, like a real WAL) and *every100*
(fsync every 100 records, group commit). The anchor file is fsynced at every anchor write.
- commit policy: chain within 15 % of plain; mac/fs within 10 % of chain; anchor K=100 within 8 % of chain;
  anchor on commit between 1.8x and 2.2x slower than chain (one extra fsync per commit); anchor K=1 at least 4x slower.
- every100 policy: chain within 15 % of plain; fs 10-30 % slower than chain; anchor K=100 at least 20 % slower than chain
  (one extra fsync for each 100 records doubles the fsync count); anchor on commit at least 8x slower; anchor K=1 at least 15x slower.
- Space: bytes per record about 70-90 for plain, 205-225 for chain (ratio 2.4-3.1), 270-300 for mac and fs.

## Experiment 5 - verification time (N in {1e3, 1e4, 1e5}, 5 runs)
Verification is linear in N (it recomputes the whole chain): time(1e5) / time(1e4) between 8 and 12.
Throughput of verify(): plain 100-400 k records/s, chain 60-200 k records/s, fs 40-150 k records/s (pure Python).
This O(n) cost is what the history tree of Crosby & Wallach avoids for the auditor (O(log n) proofs).
