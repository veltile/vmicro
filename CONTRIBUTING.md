# Contributing to vmicro

Short rules for changing the release tree. For the repository layout and the
executor workflow, read [AGENTS.md](AGENTS.md); for the Rust style and lint
policy, read the [Rust architecture rules](ARCHITECTURE_RULES.md); for what
the CLI/protocol contract pins, read [docs/contract.md](docs/contract.md).

The toolchain is pinned by [rust-toolchain.toml](rust-toolchain.toml)
(1.100.1, rustfmt + clippy); builds are `--locked` and `Cargo.lock` is
committed.

## Ground rules

- The product surface is exactly the verbs pinned in
  [docs/contract.md](docs/contract.md). Do not document or add any other
  verb; exit codes, protocol framing, and diagnostics text are a contract.
- Fail closed: an unknown or unconfirmable state is a refusal, never a guess.
  Never weaken a check to make a test pass. If a requirement conflicts with a
  test you did not write and newer code did not deliberately introduce the
  behaviour, stop and ask.
- Never run a real hypervisor against real machines while developing: tests
  use fake provider binaries, fixtures and temporary directories only. Shim
  and relay tests are not live proof.
- Label evidence as **implemented**, **host-probed**, or **live-verified**
  (see [AGENTS.md](AGENTS.md)).
- Layering: L1 `crates/micro-rpc` (pure protocol, no I/O) → L2 `crates/vmicro`
  (host CLI and orchestration) → L3 `crates/guest-agent` (the static musl
  `vmagent`). The Swift helper (`helpers/vz-micro`) is the only non-Rust
  component; avoid bindings to it from the Rust crates.
- Keep changes small and scoped to the task's file list. Say which checks you
  ran.

## Development model

- Work on a branch in your own checkout or worktree; never develop on or
  against another checkout, and never push without an explicit go-ahead from
  the maintainer. Commit in small, logical commits on your branch.
- Commit message style, as visible in `git log --oneline -40`:
  Conventional Commits, `type(scope): lowercase imperative subject` (the
  scope is optional). Examples from the log: `contract: the vsock dialer
  repeats the handshake until its deadline`, `fix(vz): require graceful
  observed stop for managed instances`, `test: pin the vmcrate retirement
  contract fields on the status record`.

## The gate — no commit on red

Run all of it before every commit and paste the real results in your change
description:

```sh
./scripts/check.sh --baseline
cargo check --locked --target aarch64-unknown-linux-musl --tests
cargo check --locked --target x86_64-unknown-linux-gnu --tests
```

These are the gating checks. Also run `./scripts/check.sh` after substantial
changes and report strict findings separately during migration. For changes
to the Swift helper, the macOS-only admission check
([scripts/check-vz-helper.sh](scripts/check-vz-helper.sh)) against the built,
signed `vz-micro` binary is mandatory and stays local. CI
([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the Rust lanes of
`scripts/check.sh` — `--fmt`, `--lint`, a non-gating `--lint-audit`
(`clippy-migration-audit`, whose findings are pre-existing debt, reported,
never hidden), `--test` with the inventory gate on both macOS and ubuntu, and
`--docs` — plus `--lint --target` for the two Linux cross targets, the
Windows x64 host CLI fixtures, and `typos`.

The test-inventory check ([tests/inventory.txt](tests/inventory.txt),
enforced inside `./scripts/check.sh --test` by
[scripts/check-test-inventory.py](scripts/check-test-inventory.py)) fails on
a missing suite, a suite that selected zero tests or a suite that is not
registered — register a new test file there in the same change.

A change is not accepted with a red gate — any red item blocks the commit.
`cargo update` is not part of the flow; dependencies change only through an
explicit, reviewed edit of `Cargo.toml` + `Cargo.lock`.

If a timing-sensitive test fails once while other builds run in parallel,
rerun that single test binary alone and report both results.

## Pull requests

1. Branch from the current release branch; keep the commit list clean (the
   style above).
2. The description states what changed, why, which files, and pastes the gate
   output. Any deviation from the rules above (a changed test, a new
   dependency, a touched contract) is called out explicitly.
3. A reviewer checks scope, contracts (CLI verbs, exit codes, protocol
   framing, diagnostics text), the negative tests, and a green gate.
   Contract changes need the maintainer's explicit sign-off.

## Security issues

Do not open a public issue for a security vulnerability. Use GitHub Security
Advisories on the repository so it reaches the maintainers privately.

## License

The project is distributed under **MIT OR Apache-2.0**, as declared in
[Cargo.toml](Cargo.toml) (`license` key). By contributing you agree that your
contributions are licensed under the same expression.
