.PHONY: test lint typecheck check sync

test:
	PYTHONPATH=src python3.12 -m unittest discover -s tests -v

sync:
	uv sync --extra dev --extra parquet

lint:
	uv run ruff check src tests
	uv run ruff format --check src tests

typecheck:
	uv run mypy src

check: lint typecheck
	uv run pytest
