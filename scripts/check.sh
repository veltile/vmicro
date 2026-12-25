#!/usr/bin/env bash
# Canonical root-relative Rust quality gate. Keep selectors usable in CI.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

usage() {
    printf '%s\n' 'Usage: scripts/check.sh [--baseline | --fmt | --lint [--target TARGET] | --test | --docs | --lint-audit [--target TARGET]]'
    printf '%s\n' 'Default: baseline checks plus the blocking strict lint audit; --baseline: existing CI quality checks.'
}

lint() {
    CLIPPY_CONF_DIR="$PWD/scripts/clippy-baseline" \
        cargo clippy --workspace --locked --all-targets --all-features "$@" -- -D warnings
}

test_workspace() (
    log="$(mktemp "${TMPDIR:-/tmp}/vmicro-tests.XXXXXXXX")"
    trap 'rm -f -- "$log"' EXIT
    cargo test --workspace --locked --all-targets --all-features --no-fail-fast -- --show-output 2>&1 | tee "$log"
    python3 -I scripts/check-test-inventory.py tests/inventory.txt < "$log"
    cargo test --workspace --locked --doc --all-features
)

docs() {
    RUSTDOCFLAGS="${RUSTDOCFLAGS:+$RUSTDOCFLAGS }-D warnings" cargo doc --no-deps --locked
    python3 -I scripts/check-docs.py
}

strict_lint() {
    # The promoted rules live in [workspace.lints]; this audit enforces them
    # with the root Clippy profile and warnings as errors.
    # Do not pass --fix, even for mechanically applicable suggestions.
    CLIPPY_CONF_DIR="$PWD" \
        cargo clippy --workspace --locked --all-targets --all-features "$@" -- \
        -D warnings
}

optional_dependency_checks() {
    if [[ -f deny.toml ]] && command -v cargo-deny >/dev/null 2>&1; then
        deny_flags=(--locked)
        if [[ ${CARGO_NET_OFFLINE:-false} == true ]]; then
            deny_flags+=(--offline)
        fi
        cargo deny "${deny_flags[@]}" check
    else
        printf '%s\n' 'SKIP: cargo-deny (binary or deny.toml unavailable)'
    fi

    if command -v cargo-machete >/dev/null 2>&1; then
        cargo machete
    else
        printf '%s\n' 'SKIP: cargo-machete (not installed)'
    fi

    # cargo-udeps needs nightly. Do not install toolchains during this check.
    if command -v cargo-udeps >/dev/null 2>&1 &&
        rustup run nightly cargo --version >/dev/null 2>&1; then
        cargo +nightly udeps --workspace --all-targets --all-features
    else
        printf '%s\n' 'SKIP: cargo-udeps (binary or nightly toolchain unavailable)'
    fi
}

lint_for_target() {
    local checker="$1"
    shift
    case $# in
        0) "$checker" ;;
        2)
            [[ $1 == --target && $2 != -* && -n $2 ]] || { usage >&2; exit 2; }
            "$checker" --target "$2"
            ;;
        *) usage >&2; exit 2 ;;
    esac
}

baseline() {
    cargo fmt --all -- --check
    lint
    test_workspace
    docs
    optional_dependency_checks
}

case "${1:-}" in
    '')
        [[ $# == 0 ]] || { usage >&2; exit 2; }
        baseline
        strict_lint
        ;;
    --baseline)
        [[ $# == 1 ]] || { usage >&2; exit 2; }
        baseline
        ;;
    --fmt)
        [[ $# == 1 ]] || { usage >&2; exit 2; }
        cargo fmt --all -- --check
        ;;
    --lint)
        shift
        lint_for_target lint "$@"
        ;;
    --test)
        [[ $# == 1 ]] || { usage >&2; exit 2; }
        test_workspace
        ;;
    --docs)
        [[ $# == 1 ]] || { usage >&2; exit 2; }
        docs
        ;;
    --lint-audit)
        shift
        lint_for_target strict_lint "$@"
        ;;
    -h|--help)
        [[ $# == 1 ]] || { usage >&2; exit 2; }
        usage
        ;;
    *) usage >&2; exit 2 ;;
esac
