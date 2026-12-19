#!/usr/bin/env python3
"""Test-inventory gate: a cargo test log must match tests/inventory.txt.

Usage:
    python3 -I scripts/check-test-inventory.py tests/inventory.txt < test.log

The log is the captured output of

    cargo test --workspace --locked --all-targets --no-fail-fast

Each test binary prints a `Running <kind> <path> (<binary>)` header (or
`Doc-tests <crate>`) followed by its `test result: <ok|FAILED>. N passed; ...`
line. Targets are named:

  lib:<crate>    `Running unittests src/lib.rs` — crate = deps file name
                 without its `-<16 hex>` suffix
  bin:<name>     `Running unittests src/main.rs` (or any other unittests
                 binary) — name = deps file name without the hash suffix
  test:<stem>    `Running tests/<file>.rs` — file stem
  doc:<crate>    `Doc-tests <crate>`

tests/inventory.txt lists one target per line (`#` comments allowed):

    <target-name> <min-passed> [host-tag]

Untagged targets are required on every host the gate runs on; a tagged target
(e.g. `macos-aarch64`, `linux-x86_64`) is required only where the tag matches
the local host (derived from `uname -s -m`: Darwin/arm64 -> macos-aarch64,
Linux/x86_64 -> linux-x86_64).

FAIL (exit 1, one line per reason) when a required target is missing from the
log, passed fewer than its minimum, passed zero tests, any logged target
FAILED, or the log contains a target the inventory does not list at all
(printed as `unregistered target`). A target listed only under another host's
tag is registered but not required here, so its zero-test block on this host
is expected (e.g. `#![cfg(target_os = "macos")]` suites on Linux).
"""

import os
import re
import sys

HASH_SUFFIX = re.compile(r"-[0-9a-f]{16}$")
RUNNING_RE = re.compile(r"^\s*Running\s+(unittests\s+)?(\S+)\s+\(([^)]+)\)\s*$")
DOC_TESTS_RE = re.compile(r"^\s*Doc-tests\s+(\S+)\s*$")
RESULT_RE = re.compile(r"^\s*test result:\s*(ok|FAILED)\.\s+(\d+) passed;")
TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def host_tag(uname=None):
    """macos-aarch64 / linux-x86_64 from `uname -s -m`; generic fallback."""
    info = os.uname() if uname is None else uname
    sysname, machine = info.sysname, info.machine
    if sysname == "Darwin" and machine == "arm64":
        return "macos-aarch64"
    if sysname == "Linux" and machine == "x86_64":
        return "linux-x86_64"
    return f"{sysname.lower()}-{machine.lower()}"


def parse_inventory(text):
    """Return (entries, errors); entries are (name, min_passed, tag, lineno)."""
    entries = []
    errors = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        inline = line.find(" #")
        if inline != -1:
            line = line[:inline].strip()
        parts = line.split()
        if len(parts) < 2 or len(parts) > 3:
            errors.append(f"inventory error: line {lineno}: expected '<target> <min-passed> [host-tag]', got {raw.strip()!r}")
            continue
        name, min_passed, tag = parts[0], parts[1], (parts[2] if len(parts) == 3 else None)
        if not re.fullmatch(r"\d+", min_passed):
            errors.append(f"inventory error: line {lineno}: <min-passed> must be a non-negative integer, got {min_passed!r}")
            continue
        if tag is not None and not TAG_RE.fullmatch(tag):
            errors.append(f"inventory error: line {lineno}: invalid host tag {tag!r}")
            continue
        entries.append((name, int(min_passed), tag, lineno))
    return entries, errors


def deps_stem(binary_path):
    """Deps file name without its `-<16 hex>` hash suffix."""
    base = binary_path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return HASH_SUFFIX.sub("", base)


def target_name(kind, path, binary_path):
    if kind == "unittests":
        stem = deps_stem(binary_path)
        prefix = "lib" if path.endswith("/lib.rs") else "bin"
        return f"{prefix}:{stem}"
    if kind == "tests":
        base = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        return f"test:{base[:-3] if base.endswith('.rs') else base}"
    return f"doc:{path}"


def parse_log(text):
    """Return (blocks, errors); blocks map target name to aggregate state."""
    blocks = {}
    errors = []
    current = None  # (name, lineno)

    def close_missing_result(name, lineno):
        errors.append(f"log error: line {lineno}: no `test result:` line for target {name}")

    for lineno, line in enumerate(text.splitlines(), 1):
        running = RUNNING_RE.match(line)
        if running:
            if current is not None:
                close_missing_result(*current)
            if running.group(1):
                kind, path, binary_path = "unittests", running.group(2), running.group(3)
            else:
                kind, path, binary_path = "tests", running.group(2), running.group(3)
            name = target_name(kind, path, binary_path)
            block = blocks.setdefault(name, {"passed": 0, "failed": False, "results": 0})
            current = (name, lineno)
            continue
        doc = DOC_TESTS_RE.match(line)
        if doc:
            if current is not None:
                close_missing_result(*current)
            name = f"doc:{doc.group(1)}"
            blocks.setdefault(name, {"passed": 0, "failed": False, "results": 0})
            current = (name, lineno)
            continue
        result = RESULT_RE.match(line)
        if result:
            if current is None:
                errors.append(f"log error: line {lineno}: `test result:` line without a Running/Doc-tests header")
                continue
            name = current[0]
            block = blocks[name]
            block["results"] += 1
            block["passed"] += int(result.group(2))
            if result.group(1) != "ok":
                block["failed"] = True
            current = None
            continue
    if current is not None:
        close_missing_result(*current)
    return blocks, errors


def check(inventory_text, log_text, tag=None):
    """Run the gate. Returns (exit_code, reason_lines). tag overrides host_tag()."""
    if tag is None:
        tag = host_tag()
    entries, reasons = parse_inventory(inventory_text)
    blocks, log_errors = parse_log(log_text)
    reasons.extend(log_errors)

    # Registration is global: every logged target must be listed in the
    # inventory (under any tag), otherwise new suites could run unregistered.
    listed = {name for name, _min, _tag, _lineno in entries}
    for name in sorted(blocks):
        if name not in listed:
            reasons.append(f"unregistered target: {name}")

    # Requirement is per host: untagged entries apply everywhere, tagged
    # entries only where the tag matches. For names listed several times the
    # strictest applicable minimum wins.
    required = {}
    for name, min_passed, entry_tag, lineno in entries:
        if entry_tag is not None and entry_tag != tag:
            continue
        required[name] = max(min_passed, required.get(name, 0))

    for name in sorted(required):
        if name not in blocks:
            reasons.append(f"missing target: {name}")
            continue
        block = blocks[name]
        passed = block["passed"]
        minimum = required[name]
        if passed == 0:
            reasons.append(f"zero tests: {name} (expected at least {minimum})")
        elif passed < minimum:
            reasons.append(f"below minimum: {name} (passed {passed}, minimum {minimum})")
        if block["failed"]:
            reasons.append(f"failed target: {name}")
    for name in sorted(blocks):
        if blocks[name]["failed"] and name not in required:
            reasons.append(f"failed target: {name}")

    exit_code = 1 if reasons else 0
    return exit_code, reasons


def main(argv):
    if len(argv) != 2:
        print("usage: check-test-inventory.py <inventory-file>  (log on stdin)", file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as handle:
            inventory_text = handle.read()
    except OSError as exc:
        print(f"inventory error: cannot read {argv[1]}: {exc}", file=sys.stderr)
        return 1
    log_text = sys.stdin.buffer.read().decode("utf-8", "replace")
    code, reasons = check(inventory_text, log_text)
    for reason in reasons:
        print(reason)
    if code == 0:
        total = sum(block["passed"] for block in parse_log(log_text)[0].values())
        print(f"test inventory OK: {total} passed on host tag {host_tag()}")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
