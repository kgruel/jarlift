#!/usr/bin/env bash
# DESC: Lint without edits, then the test suite (the gate; CI runs exactly this)
source "$(dirname "$0")/lib/dev.sh"

main() {
    cd "$PROJECT_ROOT"
    bash "$PROJECT_ROOT/scripts/lint.sh"
    step "Tests"
    run_uv pytest tests/ -q -n 4 > /dev/null 2>&1 && ok || { fail; run_uv pytest tests/ -q -n 4; exit 1; }
    echo -e "\n${GREEN}All checks passed${NC}"
}

main "$@"
