# Rust architecture and quality rules

The [Google Rust Style Guide](https://google.github.io/styleguide/rustguide.html)
informs item-oriented module names, import clarity, ownership, and API design.
File and function budgets, the availability policy for FFI, and the checks
below are project rules. The guide's flat source layout and small crate
rules are scoped to Chromium; this Cargo repository uses shallow modules
and extracts a crate only for a meaningful boundary.

## Dependency direction

- Keep CLI parsing, terminal presentation, and OS initialization at the edge.
  Application services own orchestration and call domain rules and ports.
  The domain must not import CLI arguments, wire messages, provider request
  types, storage formats, or OS implementation details. Concrete adapters
  implement ports; inject them at the composition root.
- Keep host application and guest-agent logic separate. Both may depend on
  the shared protocol. Neither should depend on the other's internal types.
  Keep platform dialers and byte transport separate from pure frame codecs.
- Prefer private items. Use `pub(super)` when the parent needs an item and
  `pub(crate)` for an explicit in-crate contract. Reserve `pub` for the
  deliberately supported surface; use explicit reexports. No dependency on
  a crate's hidden implementation details.
- Keep `lib.rs` and intermediate `mod.rs` to module declarations and
  explicit reexports. Entrypoints may wire adapters and map the final exit
  status; move implementation into named leaf modules. Existing large
  roots are migration debt, not a template for new code.
- Name a leaf after its primary abstraction where one exists. Prefer
  readable parameter names (`guest_id`, `runtime_path`, `stop_deadline`)
  over single letters. Extract a cohesive, independently testable unit when
  a file approaches 300–400 lines. Aim for 40–60 lines per function. A line
  count is a review signal, not a reason to split a state transition in half.

## Implementation rules

- Prefer borrowing over cloning or shared ownership. Use slices and
  borrowed text for read-only inputs; add generic path arguments at public
  ergonomics boundaries only when helpful. Use newtypes for distinct
  domain identifiers and enums for states with different contracts.
- Use one module per import statement; importing multiple named items
  from the same module is fine. Do not use glob imports in new production
  code. Keep any test-fixture allowance local and explicit.
- Report expected failures as typed errors with context. No production
  unwraps, panics, placeholder paths, or debug-print macros. A guarded
  invariant with a reviewed `expect` must explain why it cannot fail. Test
  code may use assertions and unwraps for clearer failure output.
- Use structured output and application logging. Explicit CLI stdout and
  stderr writes are part of the command contract; do not reroute them to
  silence a lint. Do not disclose guest content or secrets in diagnostics.
- Default to safe Rust. Use `forbid(unsafe_code)` in crates or modules that
  do not require FFI, once their boundary is identified. Keep required
  FFI in narrow audited modules with a safe interface and a `SAFETY`
  rationale covering ownership, lifetimes, error and resource cleanup.
  Workspace-wide `forbid` would disable legitimate libc and OS calls.
  The workspace denies implicit unsafe operations inside unsafe functions.
- Preserve process, VM, disk and guest-session ownership checks, interleaving
  guards, on-disk formats, output contracts, and fail-closed ordering.
  Configuration debt is not a reason to weaken these rules.

## Checks and staged rollout

Run `./scripts/check.sh` after each substantial change. It runs formatting,
strict Clippy, workspace tests and inventory, and dependency tools if
available. `--baseline` uses the existing CI lint policy with the same
remaining checks; `--lint-audit` runs strict lint only. CI uses `--fmt`,
`--lint`, and `--test` for the existing required Rust checks and reports
the strict lint lane without gating merges during migration. Native Windows
fixtures and Linux cross-checks stay separate from the Unix host workspace
test gate. The checks do not prove a real VM boot.

The strict lane adds pedantic and nursery lints, Rust/API hygiene, panic
and placeholder restrictions, import rules, and complexity budgets from
`clippy.toml`. Do not hide baseline findings behind broad allowances,
weaken the required CI gate, or claim an unrun check passed.
Record existing debt by module and lint; fix one module at a time after the
plan is approved. Promote strict checks to required CI only after the
applicable pinned-toolchain lanes pass. The baseline explicitly retains
Clippy's previous seven-argument threshold; strict uses five. Optional tools are skipped if not
installed; an installed tool failure is still reported as a failure.
