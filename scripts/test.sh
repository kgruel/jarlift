#!/usr/bin/env bash
# DESC: Run the test suite on 4 workers (pytest passthrough args)
# Usage: ./dev test [pytest args...]
source "$(dirname "$0")/lib/dev.sh"

main() {
    cd "$PROJECT_ROOT"
    run_uv pytest tests/ -q -n 4 "$@"
}

main "$@"
