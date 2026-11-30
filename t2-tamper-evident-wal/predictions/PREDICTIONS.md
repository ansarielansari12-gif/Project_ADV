# Predictions (committed BEFORE running any experiment)

Setting: log of N records (pattern: put, put, commit). Insider can write the log file,
cannot write the anchor store and does not know the anchor key.
Two skill levels: *naive* (edit only) and *adaptive* (renumber LSNs, recompute CRC and the whole hash chain).

## Experiment 1 - detection matrix (N random in [1000, 1049], anchor every K = 50, 100 trials per cell)

| Attack | plain (CRC) | hash chain | chain + anchor (K=50) |
|---|---|---|---|
| delete, naive | 100 % | 100 % | 100 % |
| reorder, naive | 100 % | 100 % | 100 % |
| modify, naive | 100 % | 100 % | 100 % |
| delete, adaptive | 0 % | 0 % | ~98 % |
| reorder, adaptive | 0 % | 0 % | ~98 % |
| modify, adaptive | 0 % | 0 % | ~98 % |
| truncate last t=10 records | 0 % | 0 % | ~20 % |

Why:
- naive edits break the LSN sequence / CRC / hash link, which everyone can recompute and check.
- an adaptive attacker can recompute CRC and the whole chain: nothing secret is involved, so plain and chain cannot detect it.
- the anchor holds an HMAC of the chain head at multiples of K. An adaptive edit at position p changes the hash at every anchored count >= p, so it is detected iff p <= C where C = floor(N/K)*K is the last anchored count. P(detect) = C / N, about 0.98 here (the unanchored tail is the blind spot).
- truncating t records is detected iff the log becomes shorter than C, i.e. iff t > N mod K. With N mod K uniform in [0, K-1]: P(detect) = min(t, K) / K = 10/50 = 20 %.

## Experiment 2 - truncation vs anchor interval (N random in [1000, 1399], 100 trials per cell)

Prediction: detection probability = min(t, K) / K.
- K = 1: 100 % for every t >= 1.
- K = 100, t = 50: about 50 %.
- K = 10, t >= 10: 100 %.
A smaller K shrinks the blind window but costs more (see experiment 3).

## Experiment 3 - cost: appends per second (median of 5 runs)

- Hash chain alone costs little compared with plain CRC (SHA-256 of ~100 bytes is about a microsecond; JSON encoding and Python dominate): overhead below 30 %.
- With fsync every record, throughput is limited by the disk, so chain overhead is about 0 % (< 5 %).
- Anchor with K = 100 adds a rare small write: overhead below 10 % over chain.
- Anchor with K = 1 and fsync every record doubles the number of fsyncs (a second file): about 2x slower than chain alone (prediction: between 1.5x and 2.5x slower).
