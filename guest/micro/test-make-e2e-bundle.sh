#!/usr/bin/env bash
# test-make-e2e-bundle.sh — self-test for guest/micro/make-e2e-bundle.sh.
#
# Covers every refusal (missing/unpinned/PLACEHOLDER digests, wrong source
# digest, extra file in the source bundle, existing output directory, a
# busybox payload that is non-ELF / wrong-architecture / dynamically linked)
# and two happy paths built from fake inputs: a tiny ext4 made with
# e2fsprogs' mkfs.ext4, a
# fake kernel file and a fake APK (a gzip tar containing bin/busybox.static,
# a crafted minimal ELF: magic 7f 45 4c 46, bytes b7 00 at offset 0x12, no
# PT_INTERP). One happy path starts from a bare ext4 (no mount-point
# directories) and requires the output to carry all six guest directories;
# the other starts from an image that already has them (with a marker mode
# on /tmp) and requires them untouched. Both assert `e2fsck -fn` passes on
# the output. The happy paths are SKIPped when the e2fsprogs tools are not
# installed (they are looked up in $E2FSPROGS_SBIN, then $PATH, exactly like
# make-e2e-bundle.sh does). Prints PASS/FAIL/SKIP per case and exits
# non-zero on any failure.
set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/../.." && pwd -P)
script=$root/guest/micro/make-e2e-bundle.sh
[[ -f "$script" ]] || { printf 'FAIL: script not found: %s\n' "$script" >&2; exit 1; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/test-make-e2e-bundle.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
printf '==> test workspace: %s\n' "$tmp"

fails=0
pass() { printf 'PASS %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1" >&2; fails=$((fails + 1)); }
skip() { printf 'SKIP %s\n' "$1"; }

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" 2>/dev/null | awk '{print $1}'
  else
    shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
  fi
}
flip_digest() { # a valid-format digest that cannot equal the input's real hash
  local h="$1"
  if [[ ${h:0:1} == "0" ]]; then printf '1%s\n' "${h:1}"; else printf '0%s\n' "${h:1}"; fi
}
find_e2fsprog() { # <name>; same lookup order as make-e2e-bundle.sh
  local name="$1" cand
  if [[ -n "${E2FSPROGS_SBIN:-}" ]]; then
    cand="$E2FSPROGS_SBIN/$name"
    [[ -x "$cand" ]] || return 1
    printf '%s\n' "$cand"
    return 0
  fi
  command -v "$name" 2>/dev/null
}
debugfs_bin=$(find_e2fsprog debugfs || true)
e2fsck_bin=$(find_e2fsprog e2fsck || true)
mkfs_bin=$(find_e2fsprog mkfs.ext4 || true)
have_e2fsprogs=0
if [[ -n "$debugfs_bin" && -n "$e2fsck_bin" && -n "$mkfs_bin" ]]; then have_e2fsprogs=1; fi

# --- fixtures -----------------------------------------------------------------
mk_fake_source() { # <dir>
  mkdir -p "$1"
  printf 'fake kernel payload for the make-e2e-bundle self-test\n' > "$1/vmlinux"
  printf 'not an ext4 filesystem; only the bytes matter for the refusal cases\n' > "$1/rootfs.ext4"
}
mk_fake_apk() { # <apk-path> <payload-file>
  local apkdir="$tmp/apkmk.$$.$RANDOM"
  mkdir -p "$apkdir/bin"
  cp "$2" "$apkdir/bin/busybox.static"
  (cd "$apkdir" && tar -czf "$1" bin/busybox.static)
  rm -rf "$apkdir"
}
craft_elf() { # <path> <static|dynamic|wrongarch>
  python3 -I - "$1" "$2" <<'PY'
import struct
import sys

path, kind = sys.argv[1], sys.argv[2]
machine = 0x3E if kind == "wrongarch" else 0xB7
phnum = 0
body = b""
if kind == "dynamic":
    interp = b"/lib/ld-musl-aarch64.so.1\x00"
    phnum = 1
    body = (
        struct.pack("<IIQQQQQQ", 3, 5, 120, 0, 0, len(interp), len(interp), 1)
        + interp
    )
ehdr = struct.pack(
    "<16sHHIQQQIHHHHHH",
    b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
    2,
    machine,
    1,
    0,
    64 if phnum else 0,
    0,
    0,
    64,
    56,
    phnum,
    0,
    0,
    0,
)
with open(path, "wb") as stream:
    stream.write(ehdr + body)
PY
}
mk_fake_source "$tmp/source"
printf 'definitely not an ELF binary\n' > "$tmp/notelf.payload"
elf_static="$tmp/busybox.static"; craft_elf "$elf_static" static
elf_dynamic="$tmp/busybox.static.dyn"; craft_elf "$elf_dynamic" dynamic
elf_wrongarch="$tmp/busybox.static.x86"; craft_elf "$elf_wrongarch" wrongarch

k_hash=$(hash_file "$tmp/source/vmlinux")
r_hash=$(hash_file "$tmp/source/rootfs.ext4")
text_hash=$(hash_file "$tmp/notelf.payload")
h_static=$(hash_file "$elf_static")
h_dynamic=$(hash_file "$elf_dynamic")
h_wrongarch=$(hash_file "$elf_wrongarch")
mk_fake_apk "$tmp/notelf.apk" "$tmp/notelf.payload"
mk_fake_apk "$tmp/static.apk" "$elf_static"
mk_fake_apk "$tmp/dynamic.apk" "$elf_dynamic"
mk_fake_apk "$tmp/wrongarch.apk" "$elf_wrongarch"

# --- refusal helper -------------------------------------------------------------
# run_refusal <label> <expected-message-substring> <out-dir> [args...]
run_refusal() {
  local label="$1" want="$2" out_dir="$3"
  shift 3
  local status
  set +e
  bash "$script" --out "$out_dir" "$@" >"$tmp/$label.stdout" 2>"$tmp/$label.err"
  status=$?
  set -e
  if [[ $status -eq 0 ]]; then
    fail "$label: exited 0, expected refusal"
  elif [[ $status -ne 2 ]]; then
    fail "$label: exited $status, expected 2"
    sed -n '1,5p' "$tmp/$label.err" | sed 's/^/    /' >&2
  elif ! grep -Fq -- "$want" "$tmp/$label.err"; then
    fail "$label: refusal message does not contain: $want"
    sed -n '1,5p' "$tmp/$label.err" | sed 's/^/    /' >&2
  elif [[ -e "$out_dir" ]]; then
    fail "$label: output directory was created despite the refusal"
  else
    pass "$label"
  fi
}

run_refusal missing-digest \
  "--kernel-sha256 must be set to a reviewed SHA-256 digest" "$tmp/out-r1" \
  --from "$tmp/source" --busybox-apk "$tmp/notelf.apk" \
  --rootfs-sha256 "$r_hash" --busybox-sha256 "$text_hash"

run_refusal placeholder-digest \
  "--rootfs-sha256 still contains PLACEHOLDER" "$tmp/out-r2" \
  --from "$tmp/source" --busybox-apk "$tmp/notelf.apk" \
  --kernel-sha256 "$k_hash" --rootfs-sha256 PLACEHOLDER --busybox-sha256 "$text_hash"

run_refusal unpinned-digest \
  "--busybox-sha256 must contain exactly 64 hexadecimal characters" "$tmp/out-r3" \
  --from "$tmp/source" --busybox-apk "$tmp/notelf.apk" \
  --kernel-sha256 "$k_hash" --rootfs-sha256 "$r_hash" --busybox-sha256 deadbeef

run_refusal wrong-source-digest \
  "rootfs.ext4 digest mismatch" "$tmp/out-r4" \
  --from "$tmp/source" --busybox-apk "$tmp/notelf.apk" \
  --kernel-sha256 "$k_hash" --rootfs-sha256 "$(flip_digest "$r_hash")" \
  --busybox-sha256 "$text_hash"

mk_fake_source "$tmp/source-extra"
printf 'stray file\n' > "$tmp/source-extra/NOTES.txt"
run_refusal extra-file \
  "unexpected entry: NOTES.txt" "$tmp/out-r5" \
  --from "$tmp/source-extra" --busybox-apk "$tmp/notelf.apk" \
  --kernel-sha256 "$k_hash" --rootfs-sha256 "$r_hash" --busybox-sha256 "$text_hash"

# existing output directory (refused; the directory must be left untouched)
pre_out="$tmp/out-r6"
mkdir -p "$pre_out"
printf 'do not touch\n' > "$pre_out/MARKER"
set +e
bash "$script" --from "$tmp/source" --busybox-apk "$tmp/notelf.apk" --out "$pre_out" \
  --kernel-sha256 "$k_hash" --rootfs-sha256 "$r_hash" --busybox-sha256 "$text_hash" \
  >"$tmp/existing-out.stdout" 2>"$tmp/existing-out.err"
status=$?
set -e
if [[ $status -eq 0 ]]; then
  fail "existing-out: exited 0, expected refusal"
elif [[ $status -ne 2 ]]; then
  fail "existing-out: exited $status, expected 2"
elif ! grep -Fq -- "refusing to overwrite existing output directory" "$tmp/existing-out.err"; then
  fail "existing-out: refusal message does not contain 'refusing to overwrite existing output directory'"
elif [[ ! -f "$pre_out/MARKER" ]]; then
  fail "existing-out: the pre-existing output directory was modified"
else
  pass "existing-out"
fi

run_refusal not-an-elf \
  "busybox payload is not an ELF binary" "$tmp/out-r7" \
  --from "$tmp/source" --busybox-apk "$tmp/notelf.apk" \
  --kernel-sha256 "$k_hash" --rootfs-sha256 "$r_hash" --busybox-sha256 "$text_hash"

run_refusal wrong-arch \
  "busybox ELF machine mismatch" "$tmp/out-r8" \
  --from "$tmp/source" --busybox-apk "$tmp/wrongarch.apk" \
  --kernel-sha256 "$k_hash" --rootfs-sha256 "$r_hash" --busybox-sha256 "$h_wrongarch"

run_refusal dynamic-elf \
  "busybox must be statically linked (ELF contains PT_INTERP)" "$tmp/out-r9" \
  --from "$tmp/source" --busybox-apk "$tmp/dynamic.apk" \
  --kernel-sha256 "$k_hash" --rootfs-sha256 "$r_hash" --busybox-sha256 "$h_dynamic"

run_refusal busybox-digest-mismatch \
  "busybox payload digest mismatch" "$tmp/out-r10" \
  --from "$tmp/source" --busybox-apk "$tmp/static.apk" \
  --kernel-sha256 "$k_hash" --rootfs-sha256 "$r_hash" \
  --busybox-sha256 "$(flip_digest "$h_static")"

# --- happy path from fake inputs (needs e2fsprogs) -------------------------------
if (( have_e2fsprogs )); then
  # Both discovery lanes must return an actual executable path. Exercise
  # PATH discovery even when the caller supplied an E2FSPROGS_SBIN override,
  # and the explicit override separately for the pre-existing-dir fixture.
  mkdir "$tmp/e2fs-tools"
  ln -s "$debugfs_bin" "$tmp/e2fs-tools/debugfs"
  ln -s "$e2fsck_bin" "$tmp/e2fs-tools/e2fsck"
  mkdir -p "$tmp/happy/source"
  printf 'fake kernel payload for the happy path\n' > "$tmp/happy/source/vmlinux"
  dd if=/dev/zero of="$tmp/happy/source/rootfs.ext4" bs=1048576 count=8 2>/dev/null
  "$mkfs_bin" -q -F -t ext4 -b 1024 "$tmp/happy/source/rootfs.ext4" 1>&2
  mk_fake_apk "$tmp/happy/busybox.apk" "$elf_static"
  hk=$(hash_file "$tmp/happy/source/vmlinux")
  hr=$(hash_file "$tmp/happy/source/rootfs.ext4")
  E2FSPROGS_SBIN="$tmp/no-such-e2fs-tools" run_refusal missing-explicit-e2fsprog \
    "E2FSPROGS_SBIN is set but not executable:" "$tmp/out-missing-e2fsprog" \
    --from "$tmp/happy/source" --busybox-apk "$tmp/happy/busybox.apk" \
    --kernel-sha256 "$hk" --rootfs-sha256 "$hr" --busybox-sha256 "$h_static"
  set +e
  env -u E2FSPROGS_SBIN PATH="$tmp/e2fs-tools:$PATH" bash "$script" --from "$tmp/happy/source" --busybox-apk "$tmp/happy/busybox.apk" \
    --out "$tmp/happy/out" \
    --kernel-sha256 "$hk" --rootfs-sha256 "$hr" --busybox-sha256 "$h_static" \
    >"$tmp/happy.stdout" 2>"$tmp/happy.err"
  status=$?
  set -e
  if [[ $status -ne 0 ]]; then
    fail "happy-path: exited $status, expected 0"
    sed -n '1,10p' "$tmp/happy.err" | sed 's/^/    /' >&2
  else
    pass "happy-path: PATH discovery without E2FSPROGS_SBIN, script exited 0"
    entry_count=0
    shopt -s nullglob
    for entry in "$tmp/happy/out"/* "$tmp/happy/out"/.*; do
      case "${entry##*/}" in .|..) continue ;; esac
      entry_count=$((entry_count + 1))
    done
    shopt -u nullglob
    if [[ $entry_count -eq 3 && -f "$tmp/happy/out/vmlinux" \
        && -f "$tmp/happy/out/rootfs.ext4" && -f "$tmp/happy/out/E2E-BUNDLE.txt" ]]; then
      pass "happy-path: output contains exactly vmlinux, rootfs.ext4 and E2E-BUNDLE.txt"
    else
      fail "happy-path: output directory contents unexpected ($entry_count entries)"
    fi
    if [[ "$(hash_file "$tmp/happy/out/vmlinux")" == "$hk" ]]; then
      pass "happy-path: vmlinux is byte-identical to the source"
    else
      fail "happy-path: vmlinux hash differs from the pinned source digest"
    fi
    if [[ "$(hash_file "$tmp/happy/out/rootfs.ext4")" == "$(hash_file "$tmp/happy/source/rootfs.ext4")" ]]; then
      fail "happy-path: rootfs.ext4 was not modified (/busybox missing?)"
    else
      pass "happy-path: rootfs.ext4 was modified by the injection"
    fi
    grep -E '^(KERNEL_SHA256|ROOTFS_SHA256|BUSYBOX_SHA256|APK|DATE)=' "$tmp/happy.stdout" \
      > "$tmp/happy.stdout.keys"
    grep -E '^(KERNEL_SHA256|ROOTFS_SHA256|BUSYBOX_SHA256|APK|DATE)=' "$tmp/happy/out/E2E-BUNDLE.txt" \
      > "$tmp/happy.file.keys"
    if diff -u "$tmp/happy.file.keys" "$tmp/happy.stdout.keys" > "$tmp/happy.diff"; then
      pass "happy-path: stdout values match E2E-BUNDLE.txt"
    else
      fail "happy-path: stdout values differ from E2E-BUNDLE.txt"
      sed 's/^/    /' "$tmp/happy.diff" >&2
    fi
    if grep -Fq 'ROOTFS_SHA256='"$(hash_file "$tmp/happy/out/rootfs.ext4")" "$tmp/happy/out/E2E-BUNDLE.txt" \
      && grep -Fq 'BUSYBOX_SHA256='"$h_static" "$tmp/happy/out/E2E-BUNDLE.txt"; then
      pass "happy-path: E2E-BUNDLE.txt records the real output digests"
    else
      fail "happy-path: E2E-BUNDLE.txt digest lines are wrong"
    fi
    if grep -Fq "disposable end-to-end test image" "$tmp/happy/out/E2E-BUNDLE.txt" \
      && grep -Fq "NOT a released image" "$tmp/happy/out/E2E-BUNDLE.txt"; then
      pass "happy-path: E2E-BUNDLE.txt carries the disposable-image sentence"
    else
      fail "happy-path: E2E-BUNDLE.txt lacks the disposable-image sentence"
    fi
    if "$debugfs_bin" -R "stat /busybox" "$tmp/happy/out/rootfs.ext4" 2>/dev/null |
      grep -Eq 'Type: regular.*Mode:[[:space:]]+(0100755|0755)'; then
      pass "happy-path: /busybox is a regular file with mode 0755 in the output rootfs"
    else
      fail "happy-path: /busybox inode not found with the right type/mode"
    fi
    # J7: the guest mount-point directories the read-only Firecracker
    # rootfs needs; a bare mkfs.ext4 source has none of them.
    dirs_missing=0
    dirs_wrong_mode=0
    for dir in dev proc sys run tmp workspace; do
      stat_text=$("$debugfs_bin" -R "stat /$dir" "$tmp/happy/out/rootfs.ext4" 2>/dev/null)
      printf '%s\n' "$stat_text" | grep -Eq 'Type:[[:space:]]+directory' ||
        dirs_missing=$((dirs_missing + 1))
      printf '%s\n' "$stat_text" | grep -Eq 'Mode:[[:space:]]+0?755([[:space:]]|$)' ||
        dirs_wrong_mode=$((dirs_wrong_mode + 1))
    done
    if (( dirs_missing == 0 )); then
      pass "happy-path: all six guest mount-point directories (/dev /proc /sys /run /tmp /workspace) exist in the output rootfs"
    else
      fail "happy-path: $dirs_missing guest mount-point directory/directories missing"
    fi
    if (( dirs_wrong_mode == 0 )); then
      pass "happy-path: all six guest mount-point directories are mode 0755"
    else
      fail "happy-path: $dirs_wrong_mode guest mount-point directory/directories not mode 0755"
    fi
    if "$e2fsck_bin" -fn "$tmp/happy/out/rootfs.ext4" >/dev/null 2>&1; then
      pass "happy-path: e2fsck -fn passes on the output rootfs"
    else
      fail "happy-path: e2fsck -fn failed on the output rootfs"
    fi
  fi

  # J7: a source image that already carries the directories is left
  # untouched — /tmp keeps its pre-set 0700 marker mode and nothing is
  # re-created; the output still carries all six and passes e2fsck -fn.
  mkdir -p "$tmp/withdirs/source"
  printf 'fake kernel payload for the preexisting-dirs path\n' > "$tmp/withdirs/source/vmlinux"
  dd if=/dev/zero of="$tmp/withdirs/source/rootfs.ext4" bs=1048576 count=8 2>/dev/null
  "$mkfs_bin" -q -F -t ext4 -b 1024 "$tmp/withdirs/source/rootfs.ext4" 1>&2
  for dir in dev proc sys run tmp workspace; do
    "$debugfs_bin" -w -R "mkdir /$dir" "$tmp/withdirs/source/rootfs.ext4" >/dev/null 2>&1
  done
  "$debugfs_bin" -w -R "sif /tmp mode 040700" "$tmp/withdirs/source/rootfs.ext4" >/dev/null 2>&1
  mk_fake_apk "$tmp/withdirs/busybox.apk" "$elf_static"
  hk2=$(hash_file "$tmp/withdirs/source/vmlinux")
  hr2=$(hash_file "$tmp/withdirs/source/rootfs.ext4")
  set +e
  E2FSPROGS_SBIN="$tmp/e2fs-tools" bash "$script" --from "$tmp/withdirs/source" --busybox-apk "$tmp/withdirs/busybox.apk" \
    --out "$tmp/withdirs/out" \
    --kernel-sha256 "$hk2" --rootfs-sha256 "$hr2" --busybox-sha256 "$h_static" \
    >"$tmp/withdirs.stdout" 2>"$tmp/withdirs.err"
  status=$?
  set -e
  if [[ $status -ne 0 ]]; then
    fail "preexisting-dirs: exited $status, expected 0"
    sed -n '1,10p' "$tmp/withdirs.err" | sed 's/^/    /' >&2
  else
    pass "preexisting-dirs: explicit E2FSPROGS_SBIN, script exited 0"
    if "$debugfs_bin" -R "stat /tmp" "$tmp/withdirs/out/rootfs.ext4" 2>/dev/null |
      grep -Eq 'Mode:[[:space:]]+0?700([[:space:]]|$)'; then
      pass "preexisting-dirs: the existing /tmp kept its 0700 marker mode"
    else
      fail "preexisting-dirs: the existing /tmp mode was changed"
    fi
    withdirs_missing=0
    for dir in dev proc sys run tmp workspace; do
      "$debugfs_bin" -R "stat /$dir" "$tmp/withdirs/out/rootfs.ext4" 2>/dev/null |
        grep -Eq 'Type:[[:space:]]+directory' || withdirs_missing=$((withdirs_missing + 1))
    done
    if (( withdirs_missing == 0 )); then
      pass "preexisting-dirs: all six guest mount-point directories present"
    else
      fail "preexisting-dirs: $withdirs_missing guest mount-point directory/directories missing"
    fi
    if "$e2fsck_bin" -fn "$tmp/withdirs/out/rootfs.ext4" >/dev/null 2>&1; then
      pass "preexisting-dirs: e2fsck -fn passes on the output rootfs"
    else
      fail "preexisting-dirs: e2fsck -fn failed on the output rootfs"
    fi
  fi
else
  skip "happy-path (e2fsprogs tools not found; install e2fsprogs or set E2FSPROGS_SBIN)"
fi

if (( fails > 0 )); then
  printf '%d test(s) FAILED\n' "$fails" >&2
  exit 1
fi
echo "ALL MAKE-E2E-BUNDLE TESTS PASSED"
