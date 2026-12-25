#!/usr/bin/env bash
# No loop mounts or VM. Exercise the same offline ext4 helper as the builder.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/rootfs-mountpoints.sh"
for cmd in mke2fs e2fsck debugfs sha256sum truncate stat; do
    command -v "$cmd" >/dev/null || { echo "required tool unavailable: $cmd" >&2; exit 1; }
done
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
hash_image() { sha256sum "$1" | cut -d' ' -f1; }
fresh_image() { truncate -s 16M "$1"; mke2fs -q -F -t ext4 "$1"; }
write_inode() { LC_ALL=C debugfs -w -R "$2" "$1" >/dev/null 2>&1; }
verify_dirs() {
    local image="$1" dir mode
    rootfs_mountpoint_state "$image" / 755
    for dir in dev proc sys run tmp workspace; do
        mode=755; [[ "$dir" != tmp ]] || mode=1777
        rootfs_mountpoint_state "$image" "/$dir" "$mode"
    done
    LC_ALL=C e2fsck -fn "$image" >/dev/null 2>&1
}
assert_refused_unchanged() {
    local image="$1" label="$2" before
    before=$(hash_image "$image")
    if prepare_rootfs_mountpoints "$image" >"$work/$label.log" 2>&1; then
        echo "unexpected success: $label" >&2; exit 1
    fi
    [[ "$(hash_image "$image")" == "$before" ]] || { echo "mutated refused image: $label" >&2; exit 1; }
    printf 'PASS %s (byte-identical refusal)\n' "$label"
}

# Fresh fixture: all names missing, all created with the exact policy.
image="$work/fresh.img"; fresh_image "$image"
prepare_rootfs_mountpoints "$image" >/dev/null 2>&1
verify_dirs "$image"
initial=$(hash_image "$image")
prepare_rootfs_mountpoints "$image" >/dev/null 2>&1
[[ "$(hash_image "$image")" == "$initial" ]]
echo 'PASS full mountpoint creation and byte-identical repeat'

# A known Alpine-style root: only workspace missing. Preserve each of the
# other actual directory inode numbers and metadata across the addition.
image="$work/alpine-like.img"; fresh_image "$image"
for dir in dev proc sys run tmp; do write_inode "$image" "mkdir /$dir"; done
write_inode "$image" 'sif /tmp mode 041777'
for dir in dev proc sys run tmp; do
    LC_ALL=C debugfs -R "stat /$dir" "$image" 2>/dev/null > "$work/before-$dir"
done
prepare_rootfs_mountpoints "$image" >/dev/null 2>&1
verify_dirs "$image"
for dir in dev proc sys run tmp; do
    LC_ALL=C debugfs -R "stat /$dir" "$image" 2>/dev/null > "$work/after-$dir"
    cmp "$work/before-$dir" "$work/after-$dir"
done
echo 'PASS add only missing workspace; existing inodes unchanged'

# Each invalid terminal path is the LAST name in the scan, so refusal before
# writing any earlier missing mountpoint is covered by exact whole-file hash.
image="$work/symlink.img"; fresh_image "$image"
write_inode "$image" 'symlink /workspace /lost+found'
assert_refused_unchanged "$image" symlink
image="$work/file.img"; fresh_image "$image"
printf 'foreign' > "$work/payload"
write_inode "$image" "write $work/payload /workspace"
assert_refused_unchanged "$image" regular-file
image="$work/mode.img"; fresh_image "$image"
write_inode "$image" 'mkdir /workspace'; write_inode "$image" 'sif /workspace mode 040777'
assert_refused_unchanged "$image" foreign-mode
image="$work/uid.img"; fresh_image "$image"
write_inode "$image" 'mkdir /workspace'; write_inode "$image" 'sif /workspace uid 1000'
assert_refused_unchanged "$image" foreign-uid
image="$work/gid.img"; fresh_image "$image"
write_inode "$image" 'mkdir /workspace'; write_inode "$image" 'sif /workspace gid 1000'
assert_refused_unchanged "$image" foreign-gid
image="$work/tmp-mode.img"; fresh_image "$image"
write_inode "$image" 'mkdir /tmp'; write_inode "$image" 'sif /tmp mode 040777'
assert_refused_unchanged "$image" missing-sticky-tmp
image="$work/root-mode.img"; fresh_image "$image"
write_inode "$image" 'sif / mode 040777'
assert_refused_unchanged "$image" root-mode
image="$work/not-ext4.img"; printf 'not ext4' > "$image"
assert_refused_unchanged "$image" malformed-image
image="$work/linked.img"; fresh_image "$image"
ln "$image" "$work/hardlink.img"
assert_refused_unchanged "$image" hardlink-image
ln -s "$image" "$work/symlink-host.img"
assert_refused_unchanged "$work/symlink-host.img" symlink-image
# Read-only fresh-output checks and actual build CLI refusal before any
# package fetch, file overwrite, or root/loop-mount prerequisite.
output="$work/new-output"
require_fresh_rootfs_output "$output"
[[ ! -e "$output" ]]
mkdir "$output"; require_fresh_rootfs_output "$output"
echo 'PASS fresh and empty output preflight (no creation)'
assert_builder_refused() {
    local dir="$1" label="$2"
    if ALPINE_VERSION=3.25.0 ALPINE_MINIROOTFS_SHA256_AARCH64="$(printf '%064d' 1)" \
        KERNEL_BIN="$work/unused-kernel" OUTPUT_DIR="$dir" \
        bash "$SCRIPT_DIR/build-micro-image.sh" arm64 >"$work/$label.log" 2>&1; then
        echo "unexpected build success: $label" >&2; exit 1
    fi
    grep -q 'fresh output directory required' "$work/$label.log"
}
printf 'retained' > "$output/rootfs.ext4"
before=$(hash_image "$output/rootfs.ext4")
assert_builder_refused "$output" retained-output
[[ "$(hash_image "$output/rootfs.ext4")" == "$before" && ! -e "$output/vmlinux" && ! -e "$output/manifest" ]]
echo 'PASS existing rootfs retained by actual builder CLI'
output="$work/dangling-output"; mkdir "$output"
ln -s "$work/absent-kernel" "$output/vmlinux"
assert_builder_refused "$output" dangling-kernel
[[ -L "$output/vmlinux" && ! -e "$work/absent-kernel" && ! -e "$output/rootfs.ext4" ]]
echo 'PASS dangling output symlink refused by actual builder CLI'
output="$work/manifest-output"; mkdir "$output"; printf 'prior manifest' > "$output/manifest"
before=$(hash_image "$output/manifest"); assert_builder_refused "$output" prior-manifest
[[ "$(hash_image "$output/manifest")" == "$before" && ! -e "$output/rootfs.ext4" && ! -e "$output/vmlinux" ]]
echo 'PASS earlier manifest retained by actual builder CLI'
output="$work/output-link"; ln -s "$work/new-output" "$output"
assert_builder_refused "$output" output-link
[[ -L "$output" && "$(cat "$work/new-output/rootfs.ext4")" == retained ]]
echo 'PASS symlink output directory refused by actual builder CLI'
echo '17/17 rootfs mountpoint packaging scenarios passed'
