#!/usr/bin/env bash
# No mount, guest execution or privilege. Use actual reviewed BusyBox and
# loader from the pinned Alpine archives; test the same read-only image gate.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/rootfs-guest-tools.sh"
[[ $# == 1 || $# == 2 ]] || { echo "usage: $0 ARM64_MINIROOTFS [X86_64_MINIROOTFS]" >&2; exit 2; }
arches=(arm64)
[[ $# == 1 ]] || arches+=(x86_64)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for arch in "${arches[@]}"; do
    guest_tool_pins "$arch"
    if [[ "$arch" == arm64 ]]; then
        archive="$1"; pin=d5b86450b26f7c28fd3a9384615e5b7054d1fb16addcabd8444478598dfb7672
    else
        archive="$2"; pin=2ca566adec81d9e0002c2a50366c3a139236bfc9b5763165fd02809613bab568
    fi
    printf '%s  %s\n' "$pin" "$archive" | sha256sum --check --status
    tree="$work/tree-$arch"; mkdir -m755 "$tree"
    tar -xzf "$archive" -C "$tree" --no-same-owner \
        ./bin/busybox ./lib/ld-musl-"$GUEST_MUSL_ARCH".so.1 \
        ./lib/libc.musl-"$GUEST_MUSL_ARCH".so.1 ./bin/sh ./bin/cat ./bin/sync ./bin/stat
    chmod 0755 "$tree/bin" "$tree/lib" "$tree/bin/busybox" "$tree/lib/ld-musl-$GUEST_MUSL_ARCH.so.1"
    image="$work/$arch.ext4"; truncate -s 24M "$image"
    mke2fs -q -F -t ext4 -E root_owner=0:0 -d "$tree" "$image"
    # Set root ownership in this disposable rootless fixture, not in the
    # production image. The production build extracts the root-owned archive.
    for path in /bin /lib /bin/busybox "/lib/ld-musl-$GUEST_MUSL_ARCH.so.1" \
        "/lib/libc.musl-$GUEST_MUSL_ARCH.so.1" /bin/sh /bin/cat /bin/sync /bin/stat; do
        for field in uid gid; do
            debugfs -w -R "sif $path $field 0" "$image" >/dev/null 2>&1
        done
    done
    e2fsck -fn "$image" >/dev/null 2>&1
    before=$(sha256sum "$image")
    mkdir "$work/verified-$arch"
    verify_guest_tools "$image" "$arch" "$work/verified-$arch"
    [[ "$(sha256sum "$image")" == "$before" ]]
    echo "PASS $arch actual BusyBox/loader/link inode bytes; read-only"
    # Reject a wrong applet target with all other content retained.
    bad="$work/$arch-bad.ext4"; cp "$image" "$bad"
    debugfs -w -R 'rm /bin/sh' "$bad" >/dev/null 2>&1
    debugfs -w -R 'symlink /bin/sh /foreign' "$bad" >/dev/null 2>&1
    before=$(sha256sum "$bad"); mkdir "$work/refused-$arch"
    if verify_guest_tools "$bad" "$arch" "$work/refused-$arch"; then
        echo "unexpected foreign link acceptance" >&2; exit 1
    fi
    [[ "$(sha256sum "$bad")" == "$before" ]]
    echo "PASS $arch foreign applet target refused unchanged"
    # A cross-architecture pin must never be accepted.
    other=arm64; [[ $arch != arm64 ]] || other=x86_64
    mkdir "$work/other-$arch"
    if verify_guest_tools "$image" "$other" "$work/other-$arch"; then
        echo "unexpected foreign architecture acceptance" >&2; exit 1
    fi
    echo "PASS $arch wrong loader/architecture refused"
done
