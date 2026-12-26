#!/usr/bin/env bash
# make-e2e-bundle.sh — build a disposable end-to-end test guest bundle from an
# official micro guest bundle plus exactly one static executable.
#
# The official micro guest image is agent-only (exactly one executable,
# /vmagent as PID 1, no shell, no printf), so the consumer runbook's
# documented marker recipe (vmcrate project exec ... -- printf "e2e-%s\n"
# "$NONCE") cannot run on it. This script copies an official bundle
# (vmlinux + rootfs.ext4) into a NEW output directory, extracts
# bin/busybox.static from a pinned Alpine busybox-static APK, verifies every
# digest, writes it into the copied rootfs as /busybox (mode 0100755),
# ensures the rootfs copy carries the guest mount-point directories /dev
# /proc /sys /run /tmp /workspace (the Firecracker rootfs is read-only, so
# the agent-as-PID-1 cannot create them: each missing one is created with
# debugfs, mode 0755, owned by root; existing ones are untouched), and
# verifies the /busybox inode with `debugfs stat /busybox` and runs
# `e2fsck -fn`.
#
# Refusals (exit 2, clear message): missing/unset/PLACEHOLDER digest
# arguments, digest that is not exactly 64 hexadecimal characters, a wrong
# source digest, a source directory that is not exactly the two regular
# files, an existing output directory, a busybox payload that is not a
# static aarch64 ELF. Nothing is downloaded; the source bundle is never
# written; the output directory is published atomically and never
# overwritten. debugfs/e2fsck are looked up in $E2FSPROGS_SBIN, then $PATH.
#
# The output directory contains vmlinux, rootfs.ext4 and E2E-BUNDLE.txt and
# is a disposable end-to-end test image, NOT a released image. The canonical
# bundle digest is computed by `vmicro image add --path <dir>` (documented),
# not by this script.
#
# Note on reproducibility: debugfs stamps the injected inode and the
# superblock write time with the wall clock, so the output rootfs digest is
# reproducible only up to that injection timestamp.
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 022

usage() {
  echo "usage: $0 --from <official bundle dir> --busybox-apk <apk> --out <new dir> \\"
  echo "          --kernel-sha256 <64hex> --rootfs-sha256 <64hex> --busybox-sha256 <64hex>"
}
refuse() { printf 'make-e2e-bundle: %s\n' "$1" >&2; exit 2; }
progress() { printf 'make-e2e-bundle: ==> %s\n' "$1" >&2; }

from_dir= apk_file= out_arg= kernel_sha= rootfs_sha= busybox_sha=
while (($#)); do
  case "$1" in
    --from) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; from_dir=$2; shift 2;;
    --busybox-apk) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; apk_file=$2; shift 2;;
    --out) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; out_arg=$2; shift 2;;
    --kernel-sha256) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; kernel_sha=$2; shift 2;;
    --rootfs-sha256) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; rootfs_sha=$2; shift 2;;
    --busybox-sha256) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; busybox_sha=$2; shift 2;;
    -h|--help) usage; exit 0;;
    *) usage >&2; exit 2;;
  esac
done
[[ -n "$from_dir" && -n "$apk_file" && -n "$out_arg" ]] || { usage >&2; exit 2; }

# --- digest arguments: all required, exactly 64 hex, never PLACEHOLDER -------
digest_problem() { # <flag> <value>; prints the problem, or returns 1 if valid
  local flag="$1" value="$2"
  if [[ -z "$value" ]]; then
    printf '%s must be set to a reviewed SHA-256 digest' "$flag"
  elif [[ "$value" == *PLACEHOLDER* ]]; then
    printf '%s still contains PLACEHOLDER' "$flag"
  elif [[ ! "$value" =~ ^[[:xdigit:]]{64}$ ]]; then
    printf '%s must contain exactly 64 hexadecimal characters' "$flag"
  else
    return 1
  fi
}
problem=$(digest_problem --kernel-sha256 "$kernel_sha") && refuse "$problem"
problem=$(digest_problem --rootfs-sha256 "$rootfs_sha") && refuse "$problem"
problem=$(digest_problem --busybox-sha256 "$busybox_sha") && refuse "$problem"
kernel_pin=$(printf '%s' "$kernel_sha" | tr '[:upper:]' '[:lower:]')
rootfs_pin=$(printf '%s' "$rootfs_sha" | tr '[:upper:]' '[:lower:]')
busybox_pin=$(printf '%s' "$busybox_sha" | tr '[:upper:]' '[:lower:]')

REQUIRED_COMMANDS=(od dd tr grep awk mktemp cp mv mkdir dirname basename wc python3)
for command in "${REQUIRED_COMMANDS[@]}"; do
  command -v "$command" >/dev/null 2>&1 || refuse "required command not found: $command"
done
if command -v sha256sum >/dev/null 2>&1; then
  hash_file() { sha256sum "$1" 2>/dev/null | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
  hash_file() { shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'; }
else
  refuse "required command not found: sha256sum (or shasum)"
fi

# --- source bundle: exactly the two regular files, digests pinned ------------
[[ -d "$from_dir" ]] || refuse "source bundle directory not found: $from_dir"
found_kernel=0 found_rootfs=0
shopt -s nullglob
for entry in "$from_dir"/* "$from_dir"/.*; do
  name=${entry##*/}
  case "$name" in .|..) continue ;; esac
  [[ -f "$entry" && ! -L "$entry" ]] ||
    refuse "source bundle must contain exactly the regular files vmlinux and rootfs.ext4; not a regular file: $name"
  case "$name" in
    vmlinux) found_kernel=1 ;;
    rootfs.ext4) found_rootfs=1 ;;
    *) refuse "source bundle must contain exactly vmlinux and rootfs.ext4; unexpected entry: $name" ;;
  esac
done
shopt -u nullglob
[[ "$found_kernel" == 1 ]] || refuse "source bundle must contain exactly vmlinux and rootfs.ext4; missing: vmlinux"
[[ "$found_rootfs" == 1 ]] || refuse "source bundle must contain exactly vmlinux and rootfs.ext4; missing: rootfs.ext4"
[[ -s "$from_dir/vmlinux" ]] || refuse "source bundle file is empty: vmlinux"
[[ -s "$from_dir/rootfs.ext4" ]] || refuse "source bundle file is empty: rootfs.ext4"

progress "verifying source bundle digests"
verify_digest() { # <label> <file> <pin>
  local label="$1" file="$2" pin="$3" actual
  actual=$(hash_file "$file")
  [[ "$actual" == "$pin" ]] ||
    refuse "$label digest mismatch: expected $pin, found $actual"
}
verify_digest "source vmlinux" "$from_dir/vmlinux" "$kernel_pin"
verify_digest "source rootfs.ext4" "$from_dir/rootfs.ext4" "$rootfs_pin"

# --- busybox APK: local file only, nothing is downloaded ----------------------
[[ -f "$apk_file" && ! -L "$apk_file" && -s "$apk_file" ]] ||
  refuse "busybox APK not found or not a regular file: $apk_file"
apk_name=$(basename -- "$apk_file")

# --- output directory: never overwrite; scratch is under its parent -----------
out_parent_dir=$(dirname -- "$out_arg")
[[ -d "$out_parent_dir" ]] || refuse "output parent directory does not exist: $out_parent_dir"
[[ -w "$out_parent_dir" ]] || refuse "output parent directory is not writable: $out_parent_dir"
out_parent=$(cd -- "$out_parent_dir" && pwd -P)
out_name=$(basename -- "$out_arg")
out="$out_parent/$out_name"
[[ ! -e "$out" && ! -L "$out" ]] ||
  refuse "refusing to overwrite existing output directory: $out (choose a new --out path)"

stage=$(mktemp -d "$out_parent/.make-e2e-bundle.XXXXXX")
bundle_dir="$stage/bundle"
cleanup() {
  local rc=$?
  trap - EXIT
  rm -rf "$stage"
  exit "$rc"
}
trap cleanup EXIT
mkdir "$bundle_dir"

# --- extract bin/busybox.static from the APK's data section -------------------
progress "extracting bin/busybox.static from $apk_name"
# An Alpine .apk is a concatenation of three gzip members (signature, control
# tar, data tar); the data tar is the last member. Decompress member by member
# and open the last one as a tar (python3 -I: no user site, no cwd import).
python3 -I - "$apk_file" bin/busybox.static "$stage/busybox.static" <<'PY' ||
import io
import sys
import tarfile
import zlib

data = open(sys.argv[1], "rb").read()
payload = b""
while data:
    d = zlib.decompressobj(31)
    try:
        payload = d.decompress(data) + d.flush()
    except zlib.error:
        sys.exit("make-e2e-bundle: APK is not a sequence of gzip members")
    data = d.unused_data
try:
    tf = tarfile.open(fileobj=io.BytesIO(payload), mode="r:")
    src = tf.extractfile(sys.argv[2])
except (tarfile.TarError, KeyError):
    sys.exit("make-e2e-bundle: APK data section is not a tar containing " + sys.argv[2])
if src is None:
    sys.exit("make-e2e-bundle: APK data section is not a tar containing " + sys.argv[2])
with open(sys.argv[3], "wb") as stream:
    stream.write(src.read())
PY
  refuse "could not extract bin/busybox.static from $apk_name"

progress "verifying busybox payload"
verify_digest "busybox payload" "$stage/busybox.static" "$busybox_pin"

# --- the payload must be a static aarch64 ELF ----------------------------------
busybox_bin="$stage/busybox.static"
ELF_MAGIC="$(od -An -tx1 -N4 "$busybox_bin" | tr -d ' \n')"
[[ "$ELF_MAGIC" == "7f454c46" ]] || refuse "busybox payload is not an ELF binary: $busybox_bin"
MACHINE_BYTES="$(dd if="$busybox_bin" bs=1 skip=18 count=2 2>/dev/null | od -An -tx1 | tr -d ' \n')"
[[ "$MACHINE_BYTES" == "b700" ]] ||
  refuse "busybox ELF machine mismatch: expected bytes b700 (aarch64) at offset 0x12, got ${MACHINE_BYTES:-unreadable}"

# Static linkage: no PT_INTERP. With readelf the check build-micro-image.sh
# does is used as well; the program headers are always also walked directly
# (od/dd), so the check never degrades to a silent pass when readelf is
# absent or cannot parse the payload.
elf_u16_le() { # <file> <offset> -> decimal, little-endian 2 bytes
  local hex
  hex=$(dd if="$1" bs=1 skip="$2" count=2 2>/dev/null | od -An -tx1 | tr -d ' \n')
  [[ ${#hex} == 4 ]] || return 1
  printf '%d\n' "$(( 16#${hex:2:2}${hex:0:2} ))"
}
elf_u32_le() { # <file> <offset> -> decimal, little-endian 4 bytes
  local hex
  hex=$(dd if="$1" bs=1 skip="$2" count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
  [[ ${#hex} == 8 ]] || return 1
  printf '%d\n' "$(( 16#${hex:6:2}${hex:4:2}${hex:2:2}${hex:0:2} ))"
}
elf_u64_le() { # <file> <offset> -> decimal, little-endian 8 bytes
  local hex le="" i
  hex=$(dd if="$1" bs=1 skip="$2" count=8 2>/dev/null | od -An -tx1 | tr -d ' \n')
  [[ ${#hex} == 16 ]] || return 1
  for (( i = 7; i >= 0; i-- )); do le="${le}${hex:$((i * 2)):2}"; done
  printf '%d\n' "$(( 16#$le ))"
}
elf_has_pt_interp() { # <file>; status 0 = PT_INTERP present (or undecidable)
  local file="$1" class phoff phentsize phnum size end i ptype
  class=$(dd if="$file" bs=1 skip=4 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
  [[ "$class" == "02" ]] || { printf 'ELF class byte %s is not ELFCLASS64' "${class:-unreadable}"; return 0; }
  phoff=$(elf_u64_le "$file" 32) || { printf 'cannot read the ELF program header offset'; return 0; }
  phentsize=$(elf_u16_le "$file" 54) || { printf 'cannot read the ELF program header entry size'; return 0; }
  phnum=$(elf_u16_le "$file" 56) || { printf 'cannot read the ELF program header count'; return 0; }
  if (( phnum == 0 )); then
    return 1
  fi
  if (( phnum > 4096 )); then
    printf 'implausible ELF program header count %d' "$phnum"; return 0
  fi
  if (( phentsize != 56 )); then
    printf 'unexpected ELF program header entry size %d' "$phentsize"; return 0
  fi
  size=$(wc -c < "$file" | tr -d ' ')
  end=$(( phoff + phnum * phentsize ))
  if (( end > size )); then
    printf 'ELF program header table truncated (end %d beyond file size %d)' "$end" "$size"; return 0
  fi
  for (( i = 0; i < phnum; i++ )); do
    ptype=$(elf_u32_le "$file" $(( phoff + i * phentsize ))) ||
      { printf 'cannot read ELF program header %d' "$i"; return 0; }
    if (( ptype == 3 )); then return 0; fi  # PT_INTERP
  done
  return 1
}
if command -v readelf >/dev/null 2>&1; then
  readelf_out=$(readelf -l "$busybox_bin" 2>/dev/null) ||
    refuse "readelf could not parse the busybox payload: $busybox_bin"
  if printf '%s\n' "$readelf_out" | grep -q INTERP; then
    refuse "busybox must be statically linked (ELF contains PT_INTERP): $busybox_bin"
  fi
fi
if reason=$(elf_has_pt_interp "$busybox_bin"); then
  if [[ -n "$reason" ]]; then
    refuse "busybox ELF program headers unusable ($reason): $busybox_bin"
  fi
  refuse "busybox must be statically linked (ELF contains PT_INTERP): $busybox_bin"
fi

# --- e2fsprogs tools: $E2FSPROGS_SBIN, then $PATH -------------------------------
find_e2fsprog() { # <name>
  local name="$1" cand
  if [[ -n "${E2FSPROGS_SBIN:-}" ]]; then
    cand="$E2FSPROGS_SBIN/$name"
    [[ -x "$cand" ]] || refuse "E2FSPROGS_SBIN is set but not executable: $cand"
    printf '%s\n' "$cand"
    return 0
  fi
  # Return the executable path, not merely the presence status: callers capture stdout.
  command -v "$name" || refuse "required command not found: $name (install e2fsprogs or set E2FSPROGS_SBIN)"
}
DEBUGFS_BIN=$(find_e2fsprog debugfs)
E2FSCK_BIN=$(find_e2fsprog e2fsck)

# --- build the new bundle in the scratch, then publish atomically ---------------
progress "copying vmlinux and rootfs.ext4 into the new bundle"
cp "$from_dir/vmlinux" "$bundle_dir/vmlinux"
copied_kernel=$(hash_file "$bundle_dir/vmlinux")
[[ "$copied_kernel" == "$kernel_pin" ]] ||
  refuse "copied vmlinux is not byte-identical to the source (expected $kernel_pin, found $copied_kernel)"
cp "$from_dir/rootfs.ext4" "$bundle_dir/rootfs.ext4"
rootfs_out="$bundle_dir/rootfs.ext4"

progress "writing /busybox into the copied rootfs with debugfs"
(
  cd "$stage"
  "$DEBUGFS_BIN" -w -R "write busybox.static busybox" "$rootfs_out" 1>&2
) || refuse "debugfs write of /busybox failed"
"$DEBUGFS_BIN" -w -R "sif /busybox mode 0100755" "$rootfs_out" 1>&2 ||
  refuse "debugfs sif mode 0100755 for /busybox failed"

progress "verifying the /busybox inode"
busybox_size=$(wc -c < "$busybox_bin" | tr -d ' ')
stat_out=$("$DEBUGFS_BIN" -R "stat /busybox" "$rootfs_out" 2>/dev/null) ||
  refuse "debugfs stat /busybox failed"
printf '%s\n' "$stat_out" | grep -Eq 'Type: regular' ||
  refuse "/busybox is not a regular file inside the rootfs"
printf '%s\n' "$stat_out" | grep -Eq 'Mode:[[:space:]]+(0100755|0755)([[:space:]]|$)' ||
  refuse "/busybox mode inside the rootfs is not 0100755"
printf '%s\n' "$stat_out" | grep -Eq "Size:[[:space:]]+$busybox_size([[:space:]]|$)" ||
  refuse "/busybox size inside the rootfs is not $busybox_size"

# --- the guest mount-point directories -----------------------------------------
# The agent runs as PID 1 and mounts devtmpfs, proc and sys itself; the
# Firecracker provider mounts the rootfs READ-ONLY, so the mount points
# must already exist in the image (a rootfs without them killed the guest:
# the kernel panicked "Attempted to kill init!"). The bundle therefore
# always carries /dev /proc /sys /run /tmp /workspace: each missing
# directory is created with debugfs (mode 0755, owned by root), each
# existing one is left untouched; a non-directory in the way refuses.
progress "ensuring the guest mount-point directories in the copied rootfs"
rootfs_dir_stat() { # <absolute path>; the debugfs stat text, empty when missing
  "$DEBUGFS_BIN" -R "stat $1" "$rootfs_out" 2>/dev/null
}
for dir in dev proc sys run tmp workspace; do
  stat_text=$(rootfs_dir_stat "/$dir")
  created=0
  if [[ -z "$stat_text" ]]; then
    "$DEBUGFS_BIN" -w -R "mkdir /$dir" "$rootfs_out" 1>&2 ||
      refuse "debugfs mkdir /$dir failed"
    "$DEBUGFS_BIN" -w -R "sif /$dir mode 040755" "$rootfs_out" 1>&2 ||
      refuse "debugfs sif mode 040755 for /$dir failed"
    "$DEBUGFS_BIN" -w -R "sif /$dir uid 0" "$rootfs_out" 1>&2 ||
      refuse "debugfs sif uid 0 for /$dir failed"
    "$DEBUGFS_BIN" -w -R "sif /$dir gid 0" "$rootfs_out" 1>&2 ||
      refuse "debugfs sif gid 0 for /$dir failed"
    created=1
  elif ! printf '%s\n' "$stat_text" | grep -Eq 'Type:[[:space:]]+directory'; then
    refuse "/$dir already exists in the rootfs and is not a directory"
  fi
  # Every directory the bundle must carry: created or pre-existing.
  stat_text=$(rootfs_dir_stat "/$dir")
  printf '%s\n' "$stat_text" | grep -Eq 'Type:[[:space:]]+directory' ||
    refuse "/$dir is not a directory inside the rootfs"
  if (( created )); then
    printf '%s\n' "$stat_text" | grep -Eq 'Mode:[[:space:]]+0?755([[:space:]]|$)' ||
      refuse "/$dir mode inside the rootfs is not 0755"
    printf '%s\n' "$stat_text" | grep -Eq 'User:[[:space:]]+0([[:space:]]|$)' ||
      refuse "/$dir is not owned by root inside the rootfs"
    printf '%s\n' "$stat_text" | grep -Eq 'Group:[[:space:]]+0([[:space:]]|$)' ||
      refuse "/$dir is not owned by group 0 inside the rootfs"
  fi
done

progress "running e2fsck -fn on the copied rootfs"
"$E2FSCK_BIN" -fn "$rootfs_out" 1>&2 ||
  refuse "e2fsck -fn failed on the copied rootfs"

rootfs_hash=$(hash_file "$rootfs_out")
stamp=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
{
  printf '%s\n' "This is a disposable end-to-end test image built by make-e2e-bundle.sh from an official micro guest bundle; it is NOT a released image."
  printf 'KERNEL_SHA256=%s\n' "$copied_kernel"
  printf 'ROOTFS_SHA256=%s\n' "$rootfs_hash"
  printf 'BUSYBOX_SHA256=%s\n' "$busybox_pin"
  printf 'APK=%s\n' "$apk_name"
  printf 'DATE=%s\n' "$stamp"
} > "$bundle_dir/E2E-BUNDLE.txt"

[[ ! -e "$out" && ! -L "$out" ]] ||
  refuse "output directory appeared during the build; refusing to overwrite: $out"
mv "$bundle_dir" "$out"
progress "published $out"

printf 'KERNEL_SHA256=%s\n' "$copied_kernel"
printf 'ROOTFS_SHA256=%s\n' "$rootfs_hash"
printf 'BUSYBOX_SHA256=%s\n' "$busybox_pin"
printf 'APK=%s\n' "$apk_name"
printf 'DATE=%s\n' "$stamp"
