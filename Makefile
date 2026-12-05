.PHONY: test lint typecheck check sync benchmark benchmark-large

test:
	PYTHONPATH=src python3.12 -m unittest discover -s tests -v

sync:
	uv sync --extra dev --extra parquet

lint:
	uv run ruff check src tests fixtures benchmarks
	uv run ruff format --check src tests fixtures benchmarks

typecheck:
	uv run mypy src benchmarks

check: lint typecheck
	uv run pytest

benchmark:
	uv run python -m benchmarks.run_benchmark --scale standard --markdown-out benchmarks/results/standard.md --json-out benchmarks/results/standard.json

benchmark-large:
	uv run python -m benchmarks.run_benchmark --scale large --markdown-out benchmarks/results/large.md --json-out benchmarks/results/large.json
