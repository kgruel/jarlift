#!/usr/bin/env bash
# DESC: Read cookies a real Chromium, Chrome, Edge or Brave saved through a real keyring (Linux)
source "$(dirname "$0")/lib/dev.sh"

main() {
    cd "$PROJECT_ROOT"
    run_uv python scripts/live_chromium.py "$@"
}

main "$@"
