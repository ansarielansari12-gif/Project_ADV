# 

# \# Team T2 - Tamper-evident write-ahead log

# 

# | Member | Role | Owns |

# |---|---|---|

# | Zineb Elansari | Builder | `walog/wal.py`, `tests/`, `Dockerfile`, `Makefile` (mini WAL, hash chain, anchor, redo) |

# | Fatima Ezzahra Safar | Attacker | threat model, `walog/attacks.py`, `experiments/` (attacks and measurements) |

# | Youssef Ait Aadi | Defender \& writer | anchor design, cost of the defense (exp 3), the paper, `docs/` |

# 

# Everyone must be able to explain the whole project. Each member's own notes are in `docs/NOTES\_<NAME>.md`.

# 

# Topic: \*\*T2 Tamper-evident write-ahead log\*\* (Ch9 Recovery), level 2 stars.

# 

# Seed papers:

# \- Schneier \& Kelsey, \*Secure audit logs to support computer forensics\*, ACM TISSEC, 1999.

# \- Crosby \& Wallach, \*Efficient data structures for tamper-evident logging\*, USENIX Security, 2009.

# 

# How to run: see `README.md` (`python3 -m walog.demo` for the demo, `make all` for everything).

