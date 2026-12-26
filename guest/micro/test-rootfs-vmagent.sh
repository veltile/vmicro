#!/usr/bin/env bash
# Rootless verification fixture; does not mount or execute the supplied binary.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/rootfs-guest-tools.sh"
[[ $# == 3 ]] || { echo "usage: $0 arm64|x86_64 STATIC_VMAGENT EXPECTED_SHA256" >&2; exit 2; }
arch="$1"; agent="$2"; digest="$3"
[[ "$digest" =~ ^[0-9a-f]{64}$ ]] || exit 2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
[[ "$(static_guest_agent_digest "$agent" "$arch" "$digest")" == "$digest" ]]
wrong=$(printf '%064d' 0)
if static_guest_agent_digest "$agent" "$arch" "$wrong"; then exit 1; fi
ln -s "$agent" "$work/linked-vmagent"
if static_guest_agent_digest "$work/linked-vmagent" "$arch" "$digest"; then exit 1; fi
mkdir "$work/tree"
install -m0755 "$agent" "$work/tree/vmagent"
image="$work/fixture.ext4"
truncate -s 96M "$image"
mke2fs -q -F -t ext4 -E root_owner=0:0 -d "$work/tree" "$image"
for field in uid gid; do
    debugfs -w -R "sif /vmagent $field 0" "$image" >/dev/null 2>&1
done
e2fsck -fn "$image" >/dev/null 2>&1
before=$(sha256sum "$image")
mkdir "$work/verified" "$work/refused" "$work/refuse-existing-output"
verify_image_agent "$image" "$digest" "$work/verified"
if verify_image_agent "$image" "$wrong" "$work/refused"; then exit 1; fi
printf 'retained' > "$work/refuse-existing-output/verified-vmagent"
if verify_image_agent "$image" "$digest" "$work/refuse-existing-output"; then exit 1; fi
[[ "$(cat "$work/refuse-existing-output/verified-vmagent")" == retained ]]
[[ "$(sha256sum "$image")" == "$before" ]]
echo 'PASS exact static agent pin, foreign pin/path refusal, verified ext4 inode bytes and unchanged read-only verification'
