#!/usr/bin/env bash
# Internal to build-micro-image.sh. Only prepare the newly created, unmounted
# output image before its manifest is published. Never use this as migration
# or repair of an existing guest image.

# The builder never truncates or overwrites retained output, including
# dangling symlinks whose referent does not yet exist. This is a read-only
# preflight for its fixed output names before it creates files.
require_fresh_rootfs_output() {
    local output="$1" name
    if [[ -L "$output" || ( -e "$output" && ! -d "$output" ) ]]; then
        printf 'guest image output is not an ordinary directory: %s\n' "$output" >&2
        return 1
    fi
    for name in vmlinux rootfs.ext4 manifest; do
        if [[ -e "$output/$name" || -L "$output/$name" ]]; then
            printf 'guest image output already exists: %s\n' "$output/$name" >&2
            return 1
        fi
    done
}

# 0: exact ordinary root-owned directory; 1: positively absent; 2: refusal.
rootfs_mountpoint_state() {
    local image="$1" path="$2" mode="$3" result
    local -a lines
    if ! result=$(LC_ALL=C debugfs -R "stat $path" "$image" 2>&1); then
        printf 'mountpoint %s: debugfs stat failed\n%s\n' "$path" "$result" >&2
        return 2
    fi
    mapfile -t lines <<< "$result"
    if (( ${#lines[@]} == 2 )) && [[ "${lines[0]}" == 'debugfs '* ]] &&
        [[ "${lines[1]}" =~ ^"$path: File not found by ext2_lookup"[[:space:]]*$ ]]; then
        return 1
    fi
    if [[ "${lines[0]:-}" == 'debugfs '* ]] &&
        [[ "${lines[1]:-}" =~ ^Inode:[[:space:]]+[0-9]+[[:space:]]+Type:[[:space:]]+directory[[:space:]]+Mode:[[:space:]]+0*${mode}[[:space:]]+Flags: ]] &&
        grep -Eq '^User:[[:space:]]+0[[:space:]]+Group:[[:space:]]+0[[:space:]]' <<< "$result"; then
        return 0
    fi
    printf 'mountpoint %s: expected root-owned directory mode %s; refusing existing or unreadable inode\n%s\n' "$path" "$mode" "$result" >&2
    return 2
}

rootfs_mountpoint_write() {
    local image="$1" command="$2" result
    # debugfs can exit 0 even on a failed operation. A successful command
    # here emits only its version banner; the final inode is also verified.
    if result=$(LC_ALL=C debugfs -w -R "$command" "$image" 2>&1) &&
        [[ "$result" == 'debugfs '* && "$result" != *$'\n'* ]]; then
        return 0
    fi
    printf 'mountpoint mutation failed: %s\n%s\n' "$command" "$result" >&2
    return 1
}

prepare_rootfs_mountpoints() {
    local image="$1" dir mode state inode_mode
    local -a missing=()
    if [[ ! -f "$image" || -L "$image" || "$(stat -c '%h' -- "$image")" != 1 ]]; then
        printf 'rootfs mountpoints: expected fresh regular single-link image\n' >&2
        return 1
    fi
    LC_ALL=C e2fsck -fn "$image" || return 1
    rootfs_mountpoint_state "$image" / 755 || return 1
    # Validate every existing directory before creating anything. A foreign
    # file, symlink, owner or mode is not normalized or replaced.
    for dir in dev proc sys run tmp workspace; do
        mode=755; [[ "$dir" != tmp ]] || mode=1777
        if rootfs_mountpoint_state "$image" "/$dir" "$mode"; then
            continue
        else
            state=$?
            (( state == 1 )) || return 1
            missing+=("$dir")
        fi
    done
    for dir in "${missing[@]}"; do
        mode=755; [[ "$dir" != tmp ]] || mode=1777
        # 040000 is the directory type; preserve the separate mode policy.
        printf -v inode_mode '0%o' "$(( 8#40000 + 8#$mode ))"
        rootfs_mountpoint_write "$image" "mkdir /$dir" || return 1
        rootfs_mountpoint_write "$image" "sif /$dir mode $inode_mode" || return 1
        rootfs_mountpoint_write "$image" "sif /$dir uid 0" || return 1
        rootfs_mountpoint_write "$image" "sif /$dir gid 0" || return 1
    done
    for dir in dev proc sys run tmp workspace; do
        mode=755; [[ "$dir" != tmp ]] || mode=1777
        rootfs_mountpoint_state "$image" "/$dir" "$mode" || return 1
    done
    LC_ALL=C e2fsck -fn "$image"
}

# A nominal unmount success is not evidence that the mount is gone.
require_unmounted_rootfs_mount() {
    local mount="$1" rc
    if [[ ! -d "$mount" || -L "$mount" ]]; then
        printf 'HOLD: unverified scratch mount path: %s\n' "$mount" >&2; return 1
    fi
    if mountpoint -q -- "$mount"; then
        printf 'HOLD: scratch mount remains active: %s\n' "$mount" >&2; return 1
    else
        rc=$?
        if [[ "$rc" != 32 ]]; then
            printf 'HOLD: scratch mount status unknown: %s\n' "$mount" >&2; return 1
        fi
    fi
}

# Only remove the exact scratch directory created by this invocation, after
# its sole mounted child is positively unmounted. Failure retains everything
# for an operator; no general claim against a competing root or hidden mount.
cleanup_rootfs_scratch() {
    local work="$1" identity="$2" mount="$3" mounted="$4" current
    if [[ "$mount" != "$work/rootfs" || ! -d "$work" || -L "$work" ]]; then
        printf 'HOLD: scratch path no longer verified: %s\n' "$work" >&2; return 1
    fi
    current=$(stat -c '%d:%i:%u:%a' -- "$work") || return 1
    if [[ "$current" != "$identity:$EUID:700" ]]; then
        printf 'HOLD: scratch identity changed: %s\n' "$work" >&2; return 1
    fi
    if [[ "$mounted" == 1 ]]; then
        if ! umount -- "$mount"; then
            printf 'HOLD: cannot unmount; retaining scratch and mounted input: %s\n' "$work" >&2; return 1
        fi
    elif [[ "$mounted" != 0 ]]; then
        printf 'HOLD: unknown scratch mount status: %s\n' "$work" >&2; return 1
    fi
    if [[ -e "$mount" || -L "$mount" ]]; then
        require_unmounted_rootfs_mount "$mount" || return 1
    fi
    rm -rf --one-file-system -- "$work"
}
