GIT_COMMON_DIR := $(shell git rev-parse --git-common-dir 2>/dev/null)
WORKTREE_VENV_PYTEST := $(if $(GIT_COMMON_DIR),$(wildcard $(abspath $(GIT_COMMON_DIR)/..)/.venv/bin/pytest))
VENV_PYTEST := $(or $(wildcard .venv/bin/pytest),$(WORKTREE_VENV_PYTEST))
PYTEST ?= $(if $(VENV_PYTEST),$(VENV_PYTEST),python3 -m pytest)
PYTEST_ARGS ?= tests/ -rs

.PHONY: test check

test:
	$(PYTEST) $(PYTEST_ARGS)

check: test
