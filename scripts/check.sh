#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

usage() {
  cat <<'HELP'
Usage: scripts/check.sh [--baseline | --fmt | --lint [--target TRIPLE] | --lint-audit [--target TRIPLE] | --test | --docs | --tools]
With no selector, run formatting, strict Clippy, workspace tests and available dependency checks.
--baseline runs the existing CI lint policy and the same remaining checks.
--lint-audit runs only strict Clippy.
--tools alone runs dependency checks. Missing optional tools are reported as skipped.
CHECK_TEST_LOG retains inventory test output at the given path instead of a temporary file.
CARGO_NET_OFFLINE=true also prevents dependency tools from updating their databases.
HELP
}

mode=all target=
while (($#)); do
  case "$1" in
    --baseline|--fmt|--lint|--lint-audit|--test|--docs|--tools)
      [[ $mode == all ]] || { usage >&2; exit 2; }
      mode=${1#--} ;;
    --target)
      [[ $# -ge 2 && $2 != -* && -z $target ]] || { usage >&2; exit 2; }
      target=$2; shift ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done
[[ -z $target || $mode == lint || $mode == lint-audit ]] || { usage >&2; exit 2; }

run() {
  printf '\n==> %s\n' "$*"
  "$@"
}

lint() {
  local conf=$PWD/scripts/clippy-baseline
  local -a cargo_args=(clippy --workspace --locked --all-targets --all-features)
  local -a driver_args=(-D warnings)
  if [[ -n $target ]]; then cargo_args+=(--target "$target"); fi
  if [[ $mode == all || $mode == lint-audit ]]; then
    conf=$PWD
    driver_args+=(
      -W missing-debug-implementations -W unreachable-pub
      -W clippy::pedantic -W clippy::nursery
      -D clippy::unwrap-used -W clippy::expect-used -D clippy::panic
      -D clippy::todo -D clippy::unimplemented -D clippy::dbg-macro
      -W clippy::print-stdout -W clippy::print-stderr -W clippy::too-many-lines
      -W clippy::cognitive-complexity -W clippy::too-many-arguments -W clippy::excessive-nesting
      -D clippy::wildcard-imports -A clippy::module-name-repetitions
    )
  fi
  run env CLIPPY_CONF_DIR="$conf" cargo "${cargo_args[@]}" -- "${driver_args[@]}"
}

test_workspace() (
  local log
  if [[ -n ${CHECK_TEST_LOG:-} ]]; then
    log=$CHECK_TEST_LOG
  else
    log=$(mktemp "${TMPDIR:-/tmp}/vmicro-test.XXXXXXXX")
    trap 'rm -f -- "$log"' EXIT
  fi
  run cargo test --workspace --locked --all-targets --all-features --no-fail-fast 2>&1 | tee -- "$log" || return $?
  run python3 -I scripts/check-test-inventory.py tests/inventory.txt < "$log" || return $?
  run cargo test --workspace --locked --all-features --doc
)

dependency_tools() {
  local failed=0
  local deny_mode=--locked audit_mode=--quiet
  case "${CARGO_NET_OFFLINE:-}" in
    true|1) deny_mode=--frozen; audit_mode=--no-fetch ;;
  esac
  if command -v cargo-deny >/dev/null 2>&1 && [[ -f deny.toml ]]; then
    run cargo deny "$deny_mode" check || failed=1
  else
    printf '\nSKIP: cargo deny (requires cargo-deny and deny.toml).\n'
  fi
  if command -v cargo-audit >/dev/null 2>&1; then
    run cargo audit "$audit_mode" || failed=1
  else
    printf '\nSKIP: cargo audit (cargo-audit not installed).\n'
  fi
  if command -v cargo-machete >/dev/null 2>&1; then
    run cargo machete || failed=1
  else
    printf '\nSKIP: cargo machete (cargo-machete not installed).\n'
  fi
  if command -v cargo-udeps >/dev/null 2>&1 &&
    command -v rustup >/dev/null 2>&1 &&
    rustup run nightly cargo --version >/dev/null 2>&1; then
    run rustup run nightly cargo udeps --workspace --all-targets --all-features --locked || failed=1
  else
    printf '\nSKIP: cargo udeps (requires cargo-udeps and an installed default nightly).\n'
  fi
  return "$failed"
}

case "$mode" in
  fmt) run cargo fmt --all -- --check ;;
  lint|lint-audit) lint ;;
  test) test_workspace ;;
  docs) run env 'RUSTDOCFLAGS=-D warnings' cargo doc --workspace --locked --no-deps ;;
  tools) dependency_tools ;;
  all|baseline)
    failed=0
    run cargo fmt --all -- --check || failed=1
    lint || failed=1
    test_workspace || failed=1
    dependency_tools || failed=1
    exit "$failed"
    ;;
esac
