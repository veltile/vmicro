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
source "$SCRIPT_DIR/rootfs-mountpoints.sh"
source "$SCRIPT_DIR/rootfs-guest-tools.sh"
WORK_DIR="$(mktemp -d)"
WORK_DIR_ID="$(stat -c '%d:%i' -- "$WORK_DIR")" || die "cannot verify fresh scratch; retained $WORK_DIR"
ROOTFS_MOUNT="$WORK_DIR/rootfs"
ROOTFS_IMAGE="$OUTPUT_DIR/rootfs.ext4"
KERNEL_IMAGE="$OUTPUT_DIR/vmlinux"
MANIFEST_PATH="$OUTPUT_DIR/manifest"
MOUNTED=0
PRESERVE_SCRATCH=0
OUTPUT_ID=""

cleanup() {
    local status=$?
    trap - EXIT
    if (( PRESERVE_SCRATCH )); then
        printf 'HOLD: retaining scratch for reconciliation: %s\n' "$WORK_DIR" >&2
        exit 1
    fi
    cleanup_rootfs_scratch "$WORK_DIR" "$WORK_DIR_ID" "$ROOTFS_MOUNT" "$MOUNTED" || exit 1
    exit "$status"
}
trap cleanup EXIT

require_fresh_rootfs_output "$OUTPUT_DIR" || die "fresh output directory required"
VMAGENT_BIN="${VMAGENT_BIN:-}"
VMAGENT_SHA256="${VMAGENT_SHA256:-}"
REVIEWED_IMAGE="${VELTILE_REVIEWED_IMAGE:-0}"
KERNEL_IMAGE_PIN_VAR="KERNEL_IMAGE_SHA256_${ARCH^^}"
KERNEL_IMAGE_PIN="${!KERNEL_IMAGE_PIN_VAR:-}"
case "$REVIEWED_IMAGE" in
    0) ;;
    1)
        [[ -n "$VMAGENT_BIN" && -n "$KERNEL_BIN" ]] || die "reviewed assembly requires the exact static agent and prebuilt kernel"
        require_digest VMAGENT_SHA256
        require_digest "$KERNEL_IMAGE_PIN_VAR"
        [[ "$ALPINE_VERSION" == "3.25.0" ]] || die "reviewed assembly requires Alpine 3.25.0"
        case "$ARCH" in
            arm64) reviewed_miniroot=d5b86450b26f7c28fd3a9384615e5b7054d1fb16addcabd8444478598dfb7672 ;;
            x86_64) reviewed_miniroot=2ca566adec81d9e0002c2a50366c3a139236bfc9b5763165fd02809613bab568 ;;
        esac
        [[ "${ALPINE_MINIROOTFS_SHA256,,}" == "$reviewed_miniroot" ]] || die "reviewed minirootfs pin mismatch"
        command -v python3 >/dev/null 2>&1 || die "python3 required for reviewed kernel pin"
        reviewed_kernel=$(python3 -I -B "$SCRIPT_DIR/fetch-reviewed-kernels.py" --arch "$ARCH" --print-image-sha256) || die "reviewed kernel inventory unavailable"
        [[ "${KERNEL_IMAGE_PIN,,}" == "$reviewed_kernel" ]] || die "reviewed kernel image pin mismatch"
        ;;
    *) die "VELTILE_REVIEWED_IMAGE must be 0 or 1" ;;
esac
[[ -z "$VMAGENT_SHA256" ]] || require_digest VMAGENT_SHA256
[[ -z "$KERNEL_IMAGE_PIN" ]] || require_digest "$KERNEL_IMAGE_PIN_VAR"
mkdir -p "$ROOTFS_MOUNT"
if [[ "$REVIEWED_IMAGE" == 1 ]]; then
    OUTPUT_ID=$(python3 -I -B "$SCRIPT_DIR/reviewed-image-output.py" reserve "$OUTPUT_DIR") || die "reviewed output custody refused"
    ROOTFS_IMAGE="$WORK_DIR/rootfs.ext4"
    KERNEL_IMAGE="$WORK_DIR/vmlinux"
    MANIFEST_PATH="$WORK_DIR/manifest"
else
    mkdir -p "$OUTPUT_DIR"
fi
REQUIRED_COMMANDS=(python3 mountpoint curl sha256sum truncate mkfs.ext4 mount umount tar od dd tr install readelf grep stat debugfs e2fsck find readlink)
[[ -n "$KERNEL_BIN" ]] || REQUIRED_COMMANDS+=(gunzip)
if [[ -z "$VMAGENT_BIN" ]]; then
    REQUIRED_COMMANDS+=(cargo rustc rustup uname)
fi
for command in "${REQUIRED_COMMANDS[@]}"; do
    command -v "$command" >/dev/null 2>&1 || die "required command not found: $command"
done
(( EUID == 0 )) || die "run as root on Linux (loop mounts are required)"

# --- vmagent: exec'd directly by the kernel as PID 1 -----------------------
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
VMAGENT_ACTUAL_SHA256="$(static_guest_agent_digest "$VMAGENT_BIN" "$ARCH" "$VMAGENT_SHA256")" ||
    die "vmagent must match the selected architecture, static ELF and supplied digest"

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
    if [[ -n "$KERNEL_IMAGE_PIN" ]]; then
        printf '%s  %s\n' "$KERNEL_IMAGE_PIN" "$KERNEL_BIN" | sha256sum --check --status || die "prebuilt kernel digest mismatch"
    fi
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
if [[ -n "$KERNEL_IMAGE_PIN" ]]; then
    printf '%s  %s\n' "$KERNEL_IMAGE_PIN" "$KERNEL_IMAGE" | sha256sum --check --status || die "staged kernel digest mismatch"
fi

truncate -s "${ROOTFS_SIZE:-512M}" "$ROOTFS_IMAGE"
mkfs.ext4 -F -q "$ROOTFS_IMAGE"
mount -o loop "$ROOTFS_IMAGE" "$ROOTFS_MOUNT"
MOUNTED=1
tar -xzf "$WORK_DIR/minirootfs.tar.gz" -C "$ROOTFS_MOUNT"

# The kernel still execs /vmagent directly. Retain the exact reviewed
# BusyBox shell and minimal applet links for permitted guest Exec workloads.
prepare_guest_tools "$ROOTFS_MOUNT" "$ARCH" || die "guest tool input verification failed"
rm -f "$ROOTFS_MOUNT/init"
[[ ! -e "$ROOTFS_MOUNT/vmagent" && ! -L "$ROOTFS_MOUNT/vmagent" ]] || die "refusing to replace existing /vmagent"
install -m 0755 "$VMAGENT_BIN" "$ROOTFS_MOUNT/vmagent"

if ! umount -- "$ROOTFS_MOUNT"; then
    PRESERVE_SCRATCH=1
    die "HOLD: rootfs unmount failed; scratch retained"
fi
if ! require_unmounted_rootfs_mount "$ROOTFS_MOUNT"; then
    PRESERVE_SCRATCH=1
    die "HOLD: unmount not confirmed; scratch retained"
fi
MOUNTED=0

# The Firecracker root is read-only: PID 1 cannot create absent mountpoints.
# Prepare and verify the new, unmounted ext4 image before committing its hash.
prepare_rootfs_mountpoints "$ROOTFS_IMAGE" || die "rootfs mountpoint verification failed"
verify_guest_tools "$ROOTFS_IMAGE" "$ARCH" "$WORK_DIR" || die "guest tool image verification failed"
verify_image_agent "$ROOTFS_IMAGE" "$VMAGENT_ACTUAL_SHA256" "$WORK_DIR" || die "guest image vmagent digest or inode mismatch"

ROOTFS_SHA256="$(sha256sum "$ROOTFS_IMAGE" | cut -d ' ' -f 1)"
cat > "$MANIFEST_PATH" <<EOF
KERNEL=$OUTPUT_DIR/vmlinux
ROOTFS=$OUTPUT_DIR/rootfs.ext4
CMDLINE=console=ttyS0 quiet ip=off init=/vmagent
SHA256_KERNEL=$(sha256sum "$KERNEL_IMAGE" | cut -d ' ' -f 1)
SHA256_ROOTFS=$ROOTFS_SHA256
SHA256_VMAGENT=$VMAGENT_ACTUAL_SHA256
ARCH=$ARCH
EOF

if [[ "$REVIEWED_IMAGE" == 1 ]]; then
    python3 -I -B "$SCRIPT_DIR/reviewed-image-output.py" publish "$OUTPUT_DIR" "$OUTPUT_ID" "$WORK_DIR" "$WORK_DIR_ID" || die "reviewed output publication refused; partial files retained"
fi
printf 'Built %s\n' "$OUTPUT_DIR/manifest"
