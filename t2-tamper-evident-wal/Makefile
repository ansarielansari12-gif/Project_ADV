PY ?= python3

.PHONY: all test demo exp1 exp2 exp3 exp4 exp5 figures main-figure

# everything (about 10 minutes): tests, demo, 5 experiments, 3 figures
all: test demo exp1 exp2 exp3 exp4 exp5 figures

test:
	$(PY) -m unittest discover -s tests -t . -v

demo:
	$(PY) -m walog.demo

# the main figure only (about 1-2 minutes): results/fig1_detection.png
main-figure:
	$(PY) -m experiments.run_experiments main-figure

exp1:
	$(PY) -m experiments.run_experiments exp1

exp2:
	$(PY) -m experiments.run_experiments exp2

exp3:
	$(PY) -m experiments.run_experiments exp3

exp4:
	$(PY) -m experiments.run_experiments exp4

exp5:
	$(PY) -m experiments.run_experiments exp5

figures:
	$(PY) -m experiments.run_experiments figures
