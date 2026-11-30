# T2 - Tamper-evident write-ahead log

Advanced Data Management, semester project (Ch9 Recovery). Team: Zineb Elansari, Fatima Ezzahra Safar, Youssef Ait Aadi.

**Question:** can an insider delete, reorder or truncate log records without being detected?

## What is here
- `walog/wal.py` - mini WAL (append-only records, redo on restart), CRC mode, hash-chain mode, trusted HMAC anchor every K records, `verify()` and `recover()`.
- `walog/attacks.py` - insider attacks: delete, reorder, modify, truncate; naive and adaptive (adaptive re-forges LSNs, CRC and the whole chain).
- `walog/demo.py` - 2-minute demo.
- `experiments/run_experiments.py` - exp1 (detection matrix), exp2 (truncation vs anchor interval K), exp3 (throughput).
- `predictions/PREDICTIONS.md` - predictions, committed before the measurements.
- `results/` - CSV, figures, `RESULTS.md` (measured vs predicted).

## Run (Docker, one command)
```
docker build -t t2-wal .
docker run --rm -v "$PWD/results:/app/results" t2-wal
```
This runs the tests, the demo, the three experiments and regenerates `results/fig1..3`.

## Run (without Docker)
```
pip install -r requirements.txt
make test      # 8 unit tests
make demo      # live demo
make all       # everything (about 2 minutes)
```
Main figure: `results/fig1_detection.png` (`make exp1 figures`; needs exp2 and exp3 csv for the other figures, so run `make all` once).

## Threat model (short)
Insider can read and write the log file. Insider cannot write the anchor store (WORM / remote) and does not know the anchor key. Goal: remove or change records (e.g. a transfer) without being noticed.
