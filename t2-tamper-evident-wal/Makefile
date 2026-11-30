PY ?= python3

.PHONY: all test demo exp1 exp2 exp3 figures

all: test demo exp1 exp2 exp3 figures

test:
	$(PY) -m unittest discover -s tests -t . -v

demo:
	$(PY) -m walog.demo

exp1:
	$(PY) -m experiments.run_experiments exp1

exp2:
	$(PY) -m experiments.run_experiments exp2

exp3:
	$(PY) -m experiments.run_experiments exp3

figures:
	$(PY) -m experiments.run_experiments figures
