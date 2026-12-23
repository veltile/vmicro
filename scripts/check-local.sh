#!/usr/bin/env bash
set -uo pipefail

cd "$(dirname "$0")/.."

failed=0
run_check() {
  local label="$1"
  shift
  printf '\n==> %s\n' "$label"
  if "$@"; then
    printf 'PASS: %s\n' "$label"
  else
    local status=$?
    printf 'FAIL: %s (exit %s)\n' "$label" "$status"
    failed=1
  fi
}

run_check 'Rust baseline' bash scripts/check.sh --baseline
# The baseline lint profile, pinned explicitly: the root clippy.toml belongs
# to the strict audit (check.sh --lint-audit), not to this baseline lane.
run_check 'aarch64 musl clippy' env CLIPPY_CONF_DIR="$PWD/scripts/clippy-baseline" cargo clippy --target aarch64-unknown-linux-musl --all-targets --locked -- -D warnings
run_check 'x86_64 GNU check' cargo check --target x86_64-unknown-linux-gnu --tests --locked
run_check 'cargo audit' cargo audit
run_check 'typos' typos
run_check 'Vale' vale README.md docs/*.md

if command -v harper >/dev/null 2>&1; then
run_check 'Harper' harper lint --quiet --only ThatThan README.md docs/contract.md docs/kernel.md docs/protocol.md docs/vz-helper.md
else
  printf '\nSKIP: Harper is not installed\n'
fi

run_check 'serial relay syntax' env PYTHONDONTWRITEBYTECODE=1 PYTHONPYCACHEPREFIX=/tmp/vmicro-pycache python3 -m py_compile guest/agent-linux-x86_64/serial_relay.py

if [ "$failed" -ne 0 ]; then
  exit 1
fi
printf '\nAll local checks passed.\n'
