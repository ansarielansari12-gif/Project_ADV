# Predictions v3 (after external review) - committed BEFORE the new code and BEFORE any new measurement

A reviewer (read of paper + repo) pointed out missing attacks and an unmeasured "best design".
This round adds them. Setup is the same as in PREDICTIONS_v2.md (N in [1000, 1049], K = 50, 100 trials).

## New attacks (all adaptive, no secret unless stated)
- `insert_tx`: insert a forged committed transaction (put + commit) after a random commit record.
- `delete_commit`: delete the commit record of a random transaction (redo then drops that transaction).
- `append_tx`: append a forged committed transaction at the end of the log.
- `append_tx_key`: same, by an insider who also stole the logger's current MAC key.

## New design column
`fs + anchor on commit` ("evolving MAC + anchor on every commit"), the design our conclusion recommends.

## Predicted detection (%)
| attack | plain | chain | mac | fs | chain+anchor K=50 | fs+anchor K=50 | fs+anchor on commit |
|---|---|---|---|---|---|---|---|
| insert_tx | 0 | 0 | 100 | 100 | 94-99 (insertion before the last anchor) | 100 | 100 |
| delete_commit | 0 | 0 | 100 | 100 | 94-99 | 100 | 100 |
| append_tx (no key) | 0 | 0 | 100 | 100 | **0** (appended records are after every anchor) | 100 | 100 |
| append_tx_key (stolen key) | 0 | 0 | **0** | **0** | **0** | **0** | **0** |

Reasoning: an anchor only vouches for the prefix it covers, so an appended transaction is never caught by
an anchor; only a secret (MAC) can catch it, and a stolen current key lets the insider continue the MAC
chain (forward security protects the past, not the future). We therefore expect NO design to detect
`append_tx_key`. This is a real limit of the idea and will be written in the paper.
Old rows for the new column `fs+anchor on commit`: 100 everywhere (including cut last 10 and erase last tx).

## Exp 3 correction (statistics, not a new measurement)
For K=100 the committed prediction 3.5 % was inside the confidence interval of the measurement (7 %, CI 3-14).
Honest wording: "not significantly different", not "wrong". The corrected prediction must include BOTH the
length bias of the last transaction and N mod K: the cut is detected iff (N mod K) < L, evaluated with the
real distribution of N and L (Monte Carlo, 20 000 samples). Expected for K=100: about 7 %.

## Exp 4 (cost of the recommended design)
`fs + anchor on commit`: with fsync at each commit 15-16.5 k records/s (anchor-on-commit 16.9 k minus about
3.7 us of HMAC per record); with fsync every 100 records 26-29 k records/s.
The cost model extra_time = extra_fsyncs x t_fsync is unchanged. On a device with t_fsync = 1 ms the same
configuration would give about 500 records/s per commit stream (2 fsyncs per commit of about 3.5 records).

## Not measured, stated as limit
Group-commit crash case: the anchor file is fsynced at each anchor while the log is not, so after a power
loss the anchor can be ahead of the log (false "truncated"); a torn last line is reported as tampering.
