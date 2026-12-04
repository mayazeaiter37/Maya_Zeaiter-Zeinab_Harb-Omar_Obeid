# Makefile - Service 8: Notification and Alert Management
# Omar Obeid
# Run every target from this folder (services/notifications). `make help` lists them.
ROOT     := ../..
VENV     ?= $(ROOT)/.venv
PY       := $(VENV)/bin/python
SERVICE  := notifications
PORT     ?= 5108
IMAGE    := secir/notifications-service:2.0.0
COMPOSE  := docker compose -f $(ROOT)/docker-compose.yml

.PHONY: provider-run help install build test coverage profile run package docker-build docker-up docker-logs docker-restart docker-down clean

help:  ## List the targets
	@grep -E '^[a-z-]+:.*## ' Makefile | awk -F':.*## ' '{printf "  %-15s %s\n", $$1, $$2}'

install:  ## Create the virtualenv (if missing) and install runtime + dev dependencies
	test -x $(PY) || python3 -m venv $(VENV)
	$(PY) -m pip install -q -r $(ROOT)/requirements.txt -r $(ROOT)/requirements-dev.txt
	@echo "Dependencies installed in $(VENV)"

build:  ## PyBuilder build: stage sources, install deps, run tests, build sdist + wheel
	$(VENV)/bin/pyb

test:  ## Run the pytest suite of this service
	$(PY) -m pytest -v tests

coverage:  ## Tests with line + branch coverage (terminal report and htmlcov/)
	$(PY) -m pytest -q tests --cov=notifications_service --cov=notification_provider --cov-branch --cov-report=term-missing --cov-report=html

profile:  ## cProfile, line_profiler and memory_profiler on a repeatable workload
	$(PY) profiling/profile_service.py

run:  ## Run this service alone on http://127.0.0.1:$(PORT)
	APP_ENV=development SERVICE_PORT=$(PORT) $(PY) service_app.py

package:  ## Copy the built wheel/sdist into dist/
	$(VENV)/bin/pyb stage_sources publish
	mkdir -p dist && cp target/dist/*/dist/* dist/
	@ls -l dist

docker-build:  ## Build this service's image (context = project root)
	docker build -f Dockerfile -t $(IMAGE) $(ROOT)

docker-up:  ## Start this service (and the database init job) with Docker Compose
	$(COMPOSE) up -d --build $(SERVICE)-service

docker-logs:  ## Show this service's container logs
	$(COMPOSE) logs --tail=50 $(SERVICE)-service

docker-restart:  ## Stop, start and show the status of the container
	$(COMPOSE) stop $(SERVICE)-service
	$(COMPOSE) ps -a $(SERVICE)-service
	$(COMPOSE) start $(SERVICE)-service
	$(COMPOSE) ps $(SERVICE)-service

docker-down:  ## Stop and remove this service's container (the data volume is kept)
	$(COMPOSE) rm -sf $(SERVICE)-service

clean:  ## Remove build output, caches and coverage files
	rm -rf target src dist htmlcov .coverage .pytest_cache tests/__pycache__ __pycache__ profiling/*.lprof

provider-run:  ## Run the mock third-party provider locally on http://127.0.0.1:5110 (key from MOCK_PROVIDER_API_KEY)
	$(PY) mock_provider/mock_provider.py
