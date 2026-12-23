.PHONY: dataset train test lint export smoke
OUT ?= export
# PRD acceptance: `make dataset` rebuilds the dataset from raw logs and writes a data card.
dataset:
	python -m pipeline.dataset

# `make train` compares baselines + models on the feature table and writes model.joblib + a model card.
train:
	python -m pipeline.train

export:
	python -m pipeline.dataset --export "$(OUT)"

# checks a range that is already running
smoke:
	python scripts/smoke_range.py

test:
	python -m pytest bots pipeline controller -q

# same lint CI runs
lint:
	python -m ruff check bots pipeline controller scripts
