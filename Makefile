.PHONY: sync lint test up down eval eval-live-core smoke reproduce reproduce-offline

sync:
	uv sync

lint:
	uv run ruff check src tests
	uv run mypy src/opsshield/schemas src/opsshield/gateway src/opsshield/policy

test:
	uv run pytest

up:
	docker compose up -d --build

down:
	docker compose down -v

smoke:
	uv run python -m opsshield.evaluations.run_experiments --smoke

eval:
	uv run python -m opsshield.evaluations.run_experiments

eval-live-core:
	uv run python -m opsshield.evaluations.run_experiments --profiles A_baseline D_combined --delay-seconds 5 --output-dir results/live_core
	uv run python -m opsshield.evaluations.report_plots --input results/live_core --output results/live_core_reports

reproduce: eval
	uv run python -m opsshield.evaluations.report_plots

reproduce-offline:
	uv run python -m opsshield.evaluations.run_experiments --offline-sample --output-dir results/offline
	uv run python -m opsshield.evaluations.report_plots --input results/offline --output results/offline_reports
