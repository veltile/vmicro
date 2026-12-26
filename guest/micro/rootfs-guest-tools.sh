#!/usr/bin/env bash
# Internal to the fresh guest image builder, never repair existing images.
# Alpine 3.25.0's reviewed minirootfs contains BusyBox 1.38.0-r9. Pin
# extracted regular-file bytes as well as the existing complete archive pin.
# The applet links are a convenience allowlist, not an isolation boundary:
# the multi-call BusyBox binary can invoke other compiled applets directly.
guest_tool_pins() {
    case "$1" in
        arm64)
            BUSYBOX_SHA256=9f13dddddf82f22c0c3083dba22cf37d40838323dc29c65f92e475431c4f73c0
            MUSL_LOADER_SHA256=4723e4caefd84b40d4164d62762360d3e7ab0b968eae16ea4aa6781e6d59141e
            GUEST_MUSL_ARCH=aarch64 ;;
        x86_64)
            BUSYBOX_SHA256=3ea1250fe9c1b8f11a9e5ca133d0c1b7820d0247566787d6c91ec02a8c19c21b
            MUSL_LOADER_SHA256=cc3e02006173e4d7c11c5d37deded8749cfe7786f71a70a5c87fa6f509714647
            GUEST_MUSL_ARCH=x86_64 ;;
        *) return 1 ;;
    esac
}
guest_tool_regular() {
    local file="$1" digest="$2"
    [[ -f "$file" && ! -L "$file" && "$(stat -c '%u:%g:%a:%h' -- "$file")" == "0:0:755:1" ]] &&
        printf '%s  %s\n' "$digest" "$file" | sha256sum --check --status
}
prepare_guest_tools() {
    local root="$1" arch="$2" name
    guest_tool_pins "$arch" || return 1
    # Validate every retained input before any pruning. The complete archive
    # was already verified by the caller; do not adopt a substitute binary.
    for name in bin sbin usr usr/bin usr/sbin lib; do
        [[ -d "$root/$name" && ! -L "$root/$name" && "$(stat -c '%u:%g' -- "$root/$name")" == "0:0" ]] || return 1
    done
    guest_tool_regular "$root/bin/busybox" "$BUSYBOX_SHA256" || return 1
    guest_tool_regular "$root/lib/ld-musl-$GUEST_MUSL_ARCH.so.1" "$MUSL_LOADER_SHA256" || return 1
    [[ -L "$root/lib/libc.musl-$GUEST_MUSL_ARCH.so.1" &&
       "$(readlink -- "$root/lib/libc.musl-$GUEST_MUSL_ARCH.so.1")" == "ld-musl-$GUEST_MUSL_ARCH.so.1" ]] || return 1
    for name in sh cat sync stat; do
        [[ -L "$root/bin/$name" && "$(readlink -- "$root/bin/$name")" == /bin/busybox &&
           "$(stat -c '%u:%g' -- "$root/bin/$name")" == "0:0" ]] || return 1
    done
    # Keep the four exact original links; remove all other applet links.
    # Never hide a pruning error and never touch regular unrelated files.
    find "$root/bin" "$root/sbin" "$root/usr/bin" "$root/usr/sbin" -maxdepth 1 \
        -type l -lname '*busybox*' \
        ! -path "$root/bin/sh" ! -path "$root/bin/cat" \
        ! -path "$root/bin/sync" ! -path "$root/bin/stat" -delete || return 1
    for name in sh cat sync stat; do
        [[ -L "$root/bin/$name" && "$(readlink -- "$root/bin/$name")" == /bin/busybox ]] || return 1
    done
}

guest_tool_inode() {
    local image="$1" path="$2" kind="$3" mode="$4" result
    result=$(LC_ALL=C debugfs -R "stat $path" "$image" 2>&1) || return 1
    grep -Eq "^Inode:[[:space:]]+[0-9]+[[:space:]]+Type:[[:space:]]+$kind[[:space:]]+Mode:[[:space:]]+0*$mode[[:space:]]+Flags:" <<< "$result" &&
        grep -Eq '^User:[[:space:]]+0[[:space:]]+Group:[[:space:]]+0[[:space:]]' <<< "$result" || return 1
    printf '%s\n' "$result"
}
verify_guest_tools() {
    local image="$1" arch="$2" work="$3" name result
    guest_tool_pins "$arch" || return 1
    guest_tool_inode "$image" /bin directory 755 >/dev/null || return 1
    guest_tool_inode "$image" /lib directory 755 >/dev/null || return 1
    for name in /bin/busybox "/lib/ld-musl-$GUEST_MUSL_ARCH.so.1"; do
        result=$(guest_tool_inode "$image" "$name" regular 755) || return 1
        grep -Eq '^Links:[[:space:]]+1[[:space:]]' <<< "$result" || return 1
        [[ ! -e "$work/${name##*/}" && ! -L "$work/${name##*/}" ]] || return 1
        LC_ALL=C debugfs -R "dump $name $work/${name##*/}" "$image" >/dev/null 2>&1 || return 1
    done
    printf '%s  %s\n' "$BUSYBOX_SHA256" "$work/busybox" | sha256sum --check --status || return 1
    printf '%s  %s\n' "$MUSL_LOADER_SHA256" "$work/ld-musl-$GUEST_MUSL_ARCH.so.1" | sha256sum --check --status || return 1
    for name in sh cat sync stat; do
        result=$(guest_tool_inode "$image" "/bin/$name" symlink 777) || return 1
        grep -Fxq 'Fast link dest: "/bin/busybox"' <<< "$result" || return 1
    done
    result=$(guest_tool_inode "$image" "/lib/libc.musl-$GUEST_MUSL_ARCH.so.1" symlink 777) || return 1
    grep -Fxq "Fast link dest: \"ld-musl-$GUEST_MUSL_ARCH.so.1\"" <<< "$result" || return 1
}

# Validate the static payload before mounting an image. An independently
# supplied expected hash is mandatory for reviewed assembly, as opposed to
# the local development path where the actual hash is reported.
static_guest_agent_digest() {
    local file="$1" arch="$2" expected="${3:-}" helpers
    helpers=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || return 1
    python3 -I -B "$helpers/check-static-vmagent.py" --file "$file" --arch "$arch" --sha256 "$expected"
}

# Inspect the unmounted image without changing it. The dumped inode bytes
# must be precisely the previously verified static build; no hash from the
# guest image itself can substitute for the externally supplied expectation.
verify_image_agent() {
    local image="$1" digest="$2" work="$3" result actual
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
    result=$(guest_tool_inode "$image" /vmagent regular 755) || return 1
    grep -Eq '^Links:[[:space:]]+1[[:space:]]' <<< "$result" || return 1
    [[ ! -e "$work/verified-vmagent" && ! -L "$work/verified-vmagent" ]] || return 1
    LC_ALL=C debugfs -R "dump /vmagent $work/verified-vmagent" "$image" >/dev/null 2>&1 || return 1
    [[ -f "$work/verified-vmagent" && ! -L "$work/verified-vmagent" ]] || return 1
    actual=$(sha256sum < "$work/verified-vmagent") || return 1
    [[ "${actual%% *}" == "$digest" ]]
}
