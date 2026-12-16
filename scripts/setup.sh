#!/usr/bin/env bash
# DESC: Create .venv on Python 3.12 with the dev tools
# Usage: ./dev setup
source "$(dirname "$0")/lib/dev.sh"

main() {
    cd "$PROJECT_ROOT"
    uv sync --python 3.12
}

main "$@"
