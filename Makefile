SHELL := /bin/bash
export APP_UID ?= $(shell id -u)
export APP_GID ?= $(shell id -g)
PY ?= python3

.PHONY: secrets up down logs once verify test dashboards check-dashboards simulate clean

secrets:
	./scripts/init-secrets.sh

up: secrets
	mkdir -p data/output data/state
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f collector shipper

once:
	docker compose run --rm collector once

verify:
	docker compose run --rm collector verify

test:
	cd collector && $(PY) -m pytest -q tests
	cd shipper && $(PY) -m pytest -q tests

dashboards:
	$(PY) scripts/build_dashboards.py

check-dashboards:
	$(PY) scripts/check_dashboards.py

simulate:
	$(PY) scripts/simulate_remediation.py

clean:
	docker compose down -v
	rm -rf data
