#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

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

# CI sets UV_PYTHON to the matrix cell's Python (setup-uv's python-version). Locally it is unset,
# so 3.12 runs. No --no-sync: a fresh CI checkout has no environment until uv run makes one.
run_uv() {
    uv run --python "${UV_PYTHON:-3.12}" "$@"
}
