# Results vs predictions (first run, J2 prototype)

Machine: cloud sandbox of the assistant that drafted this. **Re-run on your own laptop and
use your own numbers in the paper** (exp 3 depends on the disk and on fsync speed).

## Exp 1 - detection matrix (`results/exp1_detection.csv`, `fig1_detection.png`)
All cells match the prediction, within sampling noise:
- naive delete / reorder / modify: 100 % in all three modes.
- adaptive attacks: 0 % for plain and chain; chain+anchor 99 % / 100 % / 98 % (predicted ~98 %).
  The reorder cell shows 100 %: with 100 trials and an expected ~2.4 misses, zero misses has a probability of about 9 %, so this is chance, not a different mechanism.
- truncate t=10, chain+anchor K=50: 24 % (predicted ~20 %).

## Exp 2 - truncation vs K (`exp2_truncation.csv`, `fig2_truncation.png`)
Measured rates follow `min(t,K)/K` within about +-6 points (100 trials per cell). Examples: K=100,t=50: 50 % (pred. 50 %); K=10,t=10: 100 %; K=1: 100 % everywhere.
Small deviations at small t (e.g. K=10,t=1: 5 % vs 10 %) are sampling noise.

## Exp 3 - cost (`exp3_throughput.csv`, `fig3_throughput.png`)

| fsync | config | median rec/s | vs plain |
|---|---|---|---|
| every record | plain | 5766 | - |
| every record | chain | 4954 | -14 % |
| every record | chain+anchor K=100 | 4413 | -23 % |
| every record | chain+anchor K=1 | 2382 | -59 % |
| every 100 | plain | 92856 | - |
| every 100 | chain | 88065 | -5 % |
| every 100 | chain+anchor K=100 | 62891 | -32 % |
| every 100 | chain+anchor K=1 | 4452 | -95 % |

Predictions that were **right**: chain vs plain below 30 % overhead; chain+anchor K=1 with fsync every record is about 2.1x slower than chain (predicted 1.5x-2.5x).

Predictions that were **wrong** (to explain in the paper):
1. "Chain overhead is below 5 % when fsync is every record": measured 14 %. The run-to-run spread (min 4341 - max 6222 for plain) is as large as the difference, so the real overhead is uncertain; more runs are needed.
2. "Anchor K=100 costs less than 10 % over chain": true with fsync every record (11 %, borderline), false with fsync every 100 records (29 %). Reason: the anchor file is a second file that needs its own fsync. When the log fsync is rare, that extra fsync every 100 records becomes a visible share of the time.
3. Not predicted at all: anchor K=1 with fsync every 100 records is 20x slower than chain (it does 100 anchor fsyncs per 100 records instead of 1). The cost of the anchor is dominated by how often it is made durable, not by the HMAC.

## Limits (for the "limitations" section)
- Only one insider model (file write access, no key, no access to the anchor store). If the insider can also edit the anchor store or knows the key, everything is lost.
- Records inside the last unanchored window (up to K-1 records) can be altered or truncated without detection.
- fsync numbers come from one machine; page cache and disk type change them a lot.
- No concurrency, no checkpointing, no log recycling: it is a mini WAL, not PostgreSQL's.
