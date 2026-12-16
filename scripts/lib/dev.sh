#!/usr/bin/env bash
# lib/dev.sh - Shared helpers for dev scripts
# Usage: source "$(dirname "$0")/lib/dev.sh"

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# Colors (disabled if not a terminal)
if [ -t 1 ]; then
    RED=$'\033[0;31m'
    GREEN=$'\033[0;32m'
    NC=$'\033[0m'
else
    RED='' GREEN='' NC=''
fi

ok()   { echo -e "${GREEN}ok${NC}"; }
fail() { echo -e "${RED}failed${NC}"; }
step() { printf "%s... " "$1"; }

# Run a command in the project venv that ./dev setup made, without re-resolving it.
run_uv() {
    uv run --no-sync "$@"
}
