#!/usr/bin/env bash
set -euo pipefail

die() {
    printf 'build-micro-image: %s\n' "$*" >&2
    exit 1
}

require_digest() {
    local name="$1"
    local value="${!name:-}"
    [[ -n "$value" ]] || die "$name must be set to a reviewed SHA-256 digest"
    [[ "$value" != *PLACEHOLDER* ]] || die "$name still contains PLACEHOLDER"
    [[ "$value" =~ ^[[:xdigit:]]{64}$ ]] || die "$name must contain exactly 64 hexadecimal characters"
}

ARCH="${1:-}"
case "$ARCH" in
    arm64) ALPINE_ARCH="aarch64"; PIN_SUFFIX="AARCH64" ;;
    x86_64) ALPINE_ARCH="x86_64"; PIN_SUFFIX="X86_64" ;;
    *) die "usage: $0 arm64|x86_64 (set required environment variables; see README.md)" ;;
esac
MUSL_TARGET="${ALPINE_ARCH}-unknown-linux-musl"

: "${ALPINE_VERSION:?ALPINE_VERSION is required}"
ALPINE_BRANCH="${ALPINE_VERSION%.*}"
MINIROOTFS_DIGEST_VAR="ALPINE_MINIROOTFS_SHA256_${PIN_SUFFIX}"
KERNEL_URL_VAR="FETCH_KERNEL_URL_${PIN_SUFFIX}"
KERNEL_DIGEST_VAR="FETCH_KERNEL_SHA256_${PIN_SUFFIX}"
require_digest "$MINIROOTFS_DIGEST_VAR"
ALPINE_MINIROOTFS_SHA256="${!MINIROOTFS_DIGEST_VAR}"
KERNEL_BIN="${KERNEL_BIN:-}"
if [[ -z "$KERNEL_BIN" ]]; then
    require_digest "$KERNEL_DIGEST_VAR"
    FETCH_KERNEL_URL="${!KERNEL_URL_VAR:-}"
    [[ -n "$FETCH_KERNEL_URL" ]] || die "$KERNEL_URL_VAR is required"
    FETCH_KERNEL_SHA256="${!KERNEL_DIGEST_VAR}"
fi

ALPINE_MINIROOTFS_URL="${ALPINE_MINIROOTFS_URL:-https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_BRANCH}/releases/${ALPINE_ARCH}/alpine-minirootfs-${ALPINE_VERSION}-${ALPINE_ARCH}.tar.gz}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
OUTPUT_DIR="${OUTPUT_DIR:-$PWD/out-$ARCH}"
WORK_DIR="$(mktemp -d)"
ROOTFS_MOUNT="$WORK_DIR/rootfs"
ROOTFS_IMAGE="$OUTPUT_DIR/rootfs.ext4"
KERNEL_IMAGE="$OUTPUT_DIR/vmlinux"
MOUNTED=0

cleanup() {
    if (( MOUNTED )); then
        umount "$ROOTFS_MOUNT" || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

source "$SCRIPT_DIR/rootfs-mountpoints.sh"
require_fresh_rootfs_output "$OUTPUT_DIR" || die "fresh output directory required"
mkdir -p "$OUTPUT_DIR" "$ROOTFS_MOUNT"
VMAGENT_BIN="${VMAGENT_BIN:-}"
REQUIRED_COMMANDS=(curl sha256sum truncate mkfs.ext4 mount umount tar od dd tr install readelf grep stat debugfs e2fsck)
[[ -n "$KERNEL_BIN" ]] || REQUIRED_COMMANDS+=(gunzip)
if [[ -z "$VMAGENT_BIN" ]]; then
    REQUIRED_COMMANDS+=(cargo rustc rustup uname)
fi
for command in "${REQUIRED_COMMANDS[@]}"; do
    command -v "$command" >/dev/null 2>&1 || die "required command not found: $command"
done
(( EUID == 0 )) || die "run as root on Linux (loop mounts are required)"

# --- vmagent: the image's only payload, exec'd by the kernel as PID 1 -------
#
# Preferred: a static musl build (prerequisite: `rustup target add
# aarch64-unknown-linux-musl x86_64-unknown-linux-musl`). Fail-closed
# fallback: a native build is only accepted when the build host's
# architecture matches the requested image architecture; cross-arch images
# are never produced silently.
if [[ -z "$VMAGENT_BIN" ]]; then
    HOST_ARCH="$(uname -m)"
    if rustup target list --installed 2>/dev/null | grep -qx "$MUSL_TARGET"; then
        (cd "$REPO_ROOT" && cargo build --locked -p guest-agent --release --target "$MUSL_TARGET")
        VMAGENT_BIN="$REPO_ROOT/target/$MUSL_TARGET/release/vmagent"
    elif [[ "$HOST_ARCH" == "$ALPINE_ARCH" ]]; then
        printf 'build-micro-image: %s musl target not installed; building native %s vmagent\n' \
            "$MUSL_TARGET" "$ARCH" >&2
        (cd "$REPO_ROOT" && cargo build --locked -p guest-agent --release)
        VMAGENT_BIN="$REPO_ROOT/target/release/vmagent"
    else
        die "prerequisite missing: install the $MUSL_TARGET rustup target (rustup target add $MUSL_TARGET) or run this script on a $ARCH Linux host; refusing to install a mismatched-architecture vmagent"
    fi
fi
[[ -f "$VMAGENT_BIN" ]] || die "vmagent binary does not exist: $VMAGENT_BIN"
[[ -x "$VMAGENT_BIN" ]] || die "vmagent binary is not executable: $VMAGENT_BIN"
ELF_MAGIC="$(od -An -tx1 -N4 "$VMAGENT_BIN" | tr -d ' \n')"
[[ "$ELF_MAGIC" == "7f454c46" ]] || die "vmagent is not an ELF binary: $VMAGENT_BIN"
EXPECTED_MACHINE="b700"
[[ "$ARCH" == "x86_64" ]] && EXPECTED_MACHINE="3e00"
MACHINE_BYTES="$(dd if="$VMAGENT_BIN" bs=1 skip=18 count=2 2>/dev/null | od -An -tx1 | tr -d ' \n')"
[[ "$MACHINE_BYTES" == "$EXPECTED_MACHINE" ]] || die "vmagent ELF machine mismatch for $ARCH: expected bytes $EXPECTED_MACHINE at offset 0x12, got ${MACHINE_BYTES:-unreadable}"
if readelf -l "$VMAGENT_BIN" 2>/dev/null | grep -q INTERP; then
    die "vmagent must be statically linked (ELF contains PT_INTERP): $VMAGENT_BIN"
fi

curl --fail --location --silent --show-error "$ALPINE_MINIROOTFS_URL" -o "$WORK_DIR/minirootfs.tar.gz"
printf '%s  %s\n' "$ALPINE_MINIROOTFS_SHA256" "$WORK_DIR/minirootfs.tar.gz" | sha256sum --check --status || die "minirootfs digest mismatch"
if [[ -n "$KERNEL_BIN" ]]; then
    [[ -f "$KERNEL_BIN" && -s "$KERNEL_BIN" ]] || die "KERNEL_BIN does not exist or is empty: $KERNEL_BIN"
    case "$ARCH" in
        arm64)
            KERNEL_HEADER="$(dd if="$KERNEL_BIN" bs=1 skip=56 count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')"
            [[ "$KERNEL_HEADER" == "41524d64" ]] || die "prebuilt arm64 kernel lacks ARM64 Linux Image magic ARM\\x64 at offset 0x38"
            ;;
        x86_64)
            KERNEL_HEADER="$(dd if="$KERNEL_BIN" bs=1 skip=514 count=4 2>/dev/null | od -An -tc | tr -d ' \n')"
            [[ "$KERNEL_HEADER" == "HdrS" ]] || die "prebuilt x86_64 kernel lacks bzImage HdrS magic at offset 0x202"
            ;;
    esac
    install -m 0644 "$KERNEL_BIN" "$KERNEL_IMAGE"
else
    curl --fail --location --silent --show-error "$FETCH_KERNEL_URL" -o "$WORK_DIR/linux-lts.apk"
    printf '%s  %s\n' "$FETCH_KERNEL_SHA256" "$WORK_DIR/linux-lts.apk" | sha256sum --check --status || die "kernel package digest mismatch"
    mkdir "$WORK_DIR/kernel-payload"
    tar -xzf "$WORK_DIR/linux-lts.apk" -C "$WORK_DIR/kernel-payload" boot/vmlinuz-lts || die "kernel APK does not contain boot/vmlinuz-lts"
    [[ -s "$WORK_DIR/kernel-payload/boot/vmlinuz-lts" ]] || die "kernel payload is empty"
    KERNEL_MAGIC="$(od -An -tx1 -N2 "$WORK_DIR/kernel-payload/boot/vmlinuz-lts" | tr -d ' \n')"
    if [[ "$KERNEL_MAGIC" == "1f8b" ]]; then
        gunzip -c "$WORK_DIR/kernel-payload/boot/vmlinuz-lts" > "$KERNEL_IMAGE" || die "could not decompress gzip kernel payload"
    else
        install -m 0644 "$WORK_DIR/kernel-payload/boot/vmlinuz-lts" "$KERNEL_IMAGE"
    fi
fi
[[ -s "$KERNEL_IMAGE" ]] || die "kernel image is empty"

truncate -s "${ROOTFS_SIZE:-512M}" "$ROOTFS_IMAGE"
mkfs.ext4 -F -q "$ROOTFS_IMAGE"
mount -o loop "$ROOTFS_IMAGE" "$ROOTFS_MOUNT"
MOUNTED=1
tar -xzf "$WORK_DIR/minirootfs.tar.gz" -C "$ROOTFS_MOUNT"

# No init script and no shell: the kernel execs /vmagent directly
# (cmdline init=/vmagent). Retire busybox and every applet symlink so the
# image ships exactly one executable payload. (No apk packages are needed:
# the agent is a static binary, and the python relay is retired from the
# image — it stays in the repository as the reference peer for tests.)
find "$ROOTFS_MOUNT/bin" "$ROOTFS_MOUNT/sbin" "$ROOTFS_MOUNT/usr/bin" "$ROOTFS_MOUNT/usr/sbin" \
    -maxdepth 1 \( -name 'busybox*' -o -lname '*busybox*' \) -delete 2>/dev/null || true
rm -f "$ROOTFS_MOUNT/bin/busybox" "$ROOTFS_MOUNT/init"
install -m 0755 "$VMAGENT_BIN" "$ROOTFS_MOUNT/vmagent"

umount "$ROOTFS_MOUNT"
MOUNTED=0

# The Firecracker root is read-only: PID 1 cannot create absent mountpoints.
# Prepare and verify the new, unmounted ext4 image before committing its hash.
prepare_rootfs_mountpoints "$ROOTFS_IMAGE" || die "rootfs mountpoint verification failed"

ROOTFS_SHA256="$(sha256sum "$ROOTFS_IMAGE" | cut -d ' ' -f 1)"
cat > "$OUTPUT_DIR/manifest" <<EOF
KERNEL=$KERNEL_IMAGE
ROOTFS=$ROOTFS_IMAGE
CMDLINE=console=ttyS0 quiet ip=off init=/vmagent
SHA256_KERNEL=$(sha256sum "$KERNEL_IMAGE" | cut -d ' ' -f 1)
SHA256_ROOTFS=$ROOTFS_SHA256
ARCH=$ARCH
EOF

printf 'Built %s\n' "$OUTPUT_DIR/manifest"
