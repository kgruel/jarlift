#!/usr/bin/env bash
# DESC: Run ruff (lint and format check) and ty
# Usage: ./dev lint
source "$(dirname "$0")/lib/dev.sh"

main() {
    cd "$PROJECT_ROOT"
    step "Ruff"
    run_uv ruff check src tests > /dev/null 2>&1 && run_uv ruff format --check src tests > /dev/null 2>&1 && ok || {
        fail; run_uv ruff check src tests; run_uv ruff format --check src tests; exit 1; }
    step "Types"
    run_uv ty check src tests > /dev/null 2>&1 && ok || { fail; run_uv ty check src tests; exit 1; }
}

main "$@"
