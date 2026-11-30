.PHONY: all help test lint format clean up down docker-build

help:
	@echo "SHIELDTRACE AI Development Commands:"
	@echo "  make up           - Start PostgreSQL, Redis, and ClamAV services"
	@echo "  make down         - Stop background Docker services"
	@echo "  make test         - Run full cross-platform test suite"
	@echo "  make lint         - Run linters across python and frontend code"
	@echo "  make clean        - Remove caches and build artifacts"

up:
	docker compose up -d postgres redis clamav

down:
	docker compose down

test:
	pytest tests/

lint:
	flake8 backend/ applications/linux-agent/
	black --check backend/ applications/linux-agent/

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
