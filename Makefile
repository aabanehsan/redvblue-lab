# One-command lab control. INTERNAL LAB USE ONLY: the scenarios are vulnerable on purpose.
# Usage: make up | down | reset | status | health | logs   (SCENARIO=linux-basic by default)

SCENARIO ?= linux-basic
DIR      := scenarios/$(SCENARIO)
COMPOSE  := docker compose -f $(DIR)/compose.yaml

.PHONY: up down reset status health logs check

check:
	@test -f $(DIR)/compose.yaml || { echo "no such scenario: $(SCENARIO)"; ls scenarios; exit 1; }

up: check
	@echo "Starting $(SCENARIO) on an internal-only network. No ports are published to the host."
	$(COMPOSE) up -d --build

down: check
	$(COMPOSE) down --remove-orphans

reset: check
	$(COMPOSE) down --remove-orphans --volumes
	$(COMPOSE) up -d --build --force-recreate

status: check
	$(COMPOSE) ps

health: check
	rvb health $(DIR)/manifest.json

logs: check
	$(COMPOSE) logs --tail=100
