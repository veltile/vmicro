#!/usr/bin/env bash
# Mock only: no actual mount, unmount, or image build.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/rootfs-mountpoints.sh"
work=$(mktemp -d)
trap 'command rm -rf -- "$work"' EXIT
mkdir "$work/rootfs"
printf 'retained' > "$work/rootfs/sentinel"
# The actual image builder runs on Linux. For the shell's mock-only fixture
# on Darwin, report the same real metadata with Python rather than GNU stat.
if ! command stat -c '%d:%i' -- "$work" >/dev/null 2>&1; then
    stat() {
        [[ "$1" == -c && "$3" == -- ]] || return 1
        python3 -I -c 'import os, stat, sys; m=os.lstat(sys.argv[2]); vals={"%d":m.st_dev,"%i":m.st_ino,"%u":m.st_uid,"%a":format(stat.S_IMODE(m.st_mode),"o")}; print(":".join(str(vals[x]) for x in sys.argv[1].split(":")))' "$2" "$4"
    }
fi
identity=$(stat -c '%d:%i' -- "$work")
rm_calls="$work/rm-calls"
umount_calls="$work/umount-calls"
umount() { printf '%s\n' "$*" >> "$umount_calls"; return 1; }
rm() { printf '%s\n' "$*" >> "$rm_calls"; return 1; }
if cleanup_rootfs_scratch "$work" "$identity" "$work/rootfs" 1; then
    echo 'unexpected scratch cleanup success' >&2; exit 1
fi
[[ -f "$umount_calls" && ! -e "$rm_calls" && "$(cat "$work/rootfs/sentinel")" == retained ]]
echo 'PASS unmount failure holds exact scratch without recursive removal'
# A successful unmount response alone is not proof if the mount stays active.
umount() { return 0; }
mountpoint() { return 0; }
if cleanup_rootfs_scratch "$work" "$identity" "$work/rootfs" 1; then exit 1; fi
[[ ! -e "$rm_calls" && "$(cat "$work/rootfs/sentinel")" == retained ]]
echo 'PASS active mount keeps scratch after nominal unmount'
# Unknown mount state also refuses; a substituted scratch token never reaches umount.
mountpoint() { return 1; }
if cleanup_rootfs_scratch "$work" "$identity" "$work/rootfs" 0; then exit 1; fi
if cleanup_rootfs_scratch "$work" '0:0' "$work/rootfs" 1; then exit 1; fi
[[ ! -e "$rm_calls" && "$(cat "$work/rootfs/sentinel")" == retained ]]
echo 'PASS unknown mount and foreign scratch identity fail closed'
