# Micro guest images

The image uses a custom, CI-built kernel because Alpine's
`linux-lts` and `linux-virt` ship VIRTIO_BLK and EXT4_FS as modules and lack
VIRTIO_VSOCK, which cannot support this moduleless agent-as-PID-1 image. The
custom kernel builds virtio block, console, vsock, ext4, initrd, and devtmpfs
support in, with networking disabled. The guest-image workflow builds both
architectures with the custom kernel. Run 49075888991 produced arm64 and
x86_64 images; the arm64 artifact was live-booted on macOS arm64 with
Virtualization.framework on 2026-12-13.

`build-micro-image.sh` builds a Linux guest image for `arm64` or `x86_64`.
Each image consists of a `vmlinux` kernel payload and a `rootfs.ext4` filesystem. The
resulting `manifest` follows the format in `manifest.example`; a vmicro spawn
spec can point at these artifacts.

The guest image embeds the custom kernel produced by the `micro-kernel`
workflow instead of relying on Alpine's modular kernel. The arm64 kernel
SHA-256 is `53a3e6a71ed2d5f8d8b76b0d293524ee3c22828d9afdbe0651fabb9e221b0b8f`
and rootfs SHA-256 is
`1eeda8ce136597d2bff7e35f0c96517bfeaeb9ffb9060de8c0a392434f161e0e`.
The x86_64 kernel SHA-256 is
`791e3aeb479c6c166c662fd3bedfb7e0f3f29ad478eae83ca5f961c4190175a8`
and rootfs SHA-256 is
`b6cdd8fae9105aa46321c677e8feef5d898401e2fbeb9c23a4b1b2c3f3f940ec`.
Both artifacts are CI-built; only arm64 is live-verified.

## Live evidence

The guest-image workflow run 49075888991 built both architectures. The arm64
artifact was booted with `init=/vmagent --vsock` and a VZ clonefile overlay
after its kernel SHA-256 was verified against the pinned value above.

Live verification on macOS arm64: vsock PING answered and `vmicro status`
reported `running`. Copy-in of a directory snapshot landed in `/workspace`;
any other `--dst` was refused (exit 2). Exec of the copied-in static workload
exited 0 with captured stdout. Exec of a missing path returned
`cannot exec argv[0]` from the guest and host exit 127. A dotfile source was
refused (exit 126). A workload exiting 129 surfaced as 125, matching the
documented guest range. Export-diff produced a tar containing the copied-in
files. Stop completed in 109 ms with exit 0; subsequent status was 129
(unknown instance), and the helper process was gone.

PID-1 `pids.max=256` is **live-verified**. The console reported
`vmagent: pids.max=256 enforced`; a static fork probe made 400 attempts with
sleeping children and reported `fork ok=251 fail=149`. The failures were
EAGAIN once the cgroup limit was reached.

Older coarse single-run measurements on the lead's Mac, not benchmarks:
spawn to first answered PING was about 0.2 s (50 ms poll interval, including
helper start, clonefile, boot, and vsock dial); exec round-trip was 4 ms.
Helper process RSS was 15 MiB, not VM memory. These measurements belong to
the earlier run; the only new timing measured in run 49075888991 was stop at
109 ms. No repeated runs or variance measurement were made.

The kernel must have `CONFIG_CGROUPS=y` and `CONFIG_CGROUP_PIDS=y` (built in,
not modules). The cgroup v2 filesystem is provided by `CONFIG_CGROUPS`; no
separate `CONFIG_CGROUP2` option is required. The pids controller must be
available to the unified hierarchy and not attached to a v1 hierarchy.

The x86_64 image and kernel are CI-built but not live-verified because no
x86_64 VZ host was available. Windows, STREAM opcode, cancel latency,
guest memory, and restart/snapshot are also not verified live (the
Linux/Firecracker transport was exercised live on 2026-12-20 in the
laboratory — see vmicro's `docs/contract.md`).

## Agent as PID 1

The static `vmagent` (`crates/guest-agent`) is installed at `/vmagent`
and exec'd directly by the kernel via `init=/vmagent`. The builder also
retains the exact BusyBox 1.38.0-r9 binary and musl loader from the reviewed
Alpine 3.25.0 minirootfs. The four original applet links `/bin/sh`,
`/bin/cat`, `/bin/sync` and `/bin/stat` remain for explicit permitted Exec
workloads; other BusyBox links are pruned. BusyBox is multi-call: these
links do not constrain which compiled applets may be invoked. Isolation
continues to depend on the guest execution policy and no-network VM
configuration. No init script, Python relay, additional package install
or service is added. The producer verifies the pinned root-owned binary,
loader and link targets again against the unmounted ext4 image before
publishing its manifest.

vmagent reads and writes protocol frames on `/dev/console` through
stdin/stdout (default mode). On linux it also has two AF_VSOCK modes
carrying the same framed protocol; they differ in who dials — and in
connection-error policy (dial: a fatal frame error ends that stream
fail-closed — the process exits non-zero unless it is PID 1, which parks
instead; listen: the connection is dropped and the next accepted).
`--vsock [port]` (default port 1024) dials the host (CID 2) — the
transport for the macOS VZ runtime, whose helper bridges guest vsock port
1024 to an AF_UNIX socket on the host. `--vsock-listen [port]` (default
port 1024) instead listens on the guest vsock port for host-initiated
connections — the transport for the Firecracker runtime, whose host side
connects to the vsock UDS the VMM exposes, writes the text line
`connect <port>\n`, reads `OK <local_port>\n`, and from then on exchanges
raw bytes, so the guest must listen. The listener
binds `VMADDR_CID_ANY` and therefore answers on whichever CID the guest
was allocated. The agent's framed RPC protocol is identical in both modes. Booting
the image in vsock mode means `init=/vmagent --vsock` (VZ) or
`init=/vmagent --vsock-listen` (Firecracker) on the kernel cmdline (hvc0
console and virtio-socket are independent devices; nothing else on the
command line changes). While a vsock mode is active the console is
diagnostics-out only — console stdio is not served in parallel (the VZ
helper mirrors it to its stderr). Neither mode lets the agent exit on a
transport problem (it is PID 1): if the `--vsock` host listener is
unreachable after the bounded retry budget (250ms interval, ~30s —
pre-listener refusals are expected because the helper arms its listener
after VM start), or if `--vsock-listen` cannot bind or listen (port in
use, vsock unsupported in the guest), vmagent logs to stderr and serves
the console for the rest of its lifetime instead of exiting.
`--listen <path>` for an AF_UNIX listener is
supported but unused by this image (handy for host-side tests). Running as
PID 1 it also performs the minimal runtime setup the retired init script
used to do, best-effort with failures logged to stderr but never fatal:

- puts a tty console into raw mode so framing bytes survive;
- mounts `/proc`, `/sys`, `/dev` (devtmpfs, devpts fallback) when absent;
- applies the conservative `pids.max = 256` cgroup clamp when a cgroup pids
  controller is usable;
- kills all child process groups and exits 0 on SIGTERM;
- reaps reparented grandchildren (zombie reaper).

If no transport is available — every dial or bind failed, or the serving
loop ended — the agent logs one line (`vmagent: <transport> ended
(<reason>); PID 1 stays up, the host decides`) and parks in a one-second
sleep loop: a PID-1 agent ends only through its SIGTERM handler, and the
host's readiness timeout decides when the VM goes away. The PID-1 mounts
also set an image requirement: `/dev`, `/proc`, `/sys`, `/run`, `/tmp`
and `/workspace` must already be ordinary root-owned directories. The
builder verifies them inside the unmounted ext4 image before hashing it;
it creates missing directories, refuses foreign inodes, and requires
mode 0755 except for sticky `/tmp` (1777). A read-only rootfs cannot create
a missing `/workspace`, so the writable `/dev/vdb` disk would not mount.
The builder checks the completed image with `e2fsck -fn` without changing
its read-only root policy.

It has no network interface or network configuration, and the image provides
no shell login or shell access. COPY_IN creates `/workspace` on first use;
EXPORT_DIFF of a missing workspace answers an empty snapshot.

## Build prerequisites

Build on a Linux host. The recipe needs root privileges, loop mounts,
`curl`, `sha256sum`, `mkfs.ext4`, `tar`, and a Rust toolchain (`cargo`,
`rustc`, `rustup`). It downloads the Alpine minirootfs and linux-lts APK,
verifies both against explicit SHA-256 values, extracts `boot/vmlinuz-lts`,
and installs only the vmagent binary into the rootfs. The output filename is
`vmlinux`; its contents are the bootable kernel Image on aarch64 (gunzipped
when the payload's magic bytes identify gzip) or bzImage on x86_64. Set the
per-architecture digest variables to reviewed 64-character hex digests before
running; unset and `PLACEHOLDER` values are rejected.

Required environment variables:

* `ALPINE_VERSION`: Alpine release used in the minirootfs URL.
* `ALPINE_MINIROOTFS_SHA256_AARCH64` / `ALPINE_MINIROOTFS_SHA256_X86_64`:
  reviewed minirootfs digests.
* `FETCH_KERNEL_URL_AARCH64` / `FETCH_KERNEL_URL_X86_64`: URLs of the matching
  Alpine linux-lts APK packages.
* `FETCH_KERNEL_SHA256_AARCH64` / `FETCH_KERNEL_SHA256_X86_64`: reviewed APK
  digests.

`ALPINE_MINIROOTFS_URL` may override the derived minirootfs URL. The image
kernel command line is `console=ttyS0 quiet ip=off init=/vmagent`.

### Rust targets

Cross-compiling the agent needs the musl rustup target for the requested
architecture — install both up front:

```sh
rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl
```

The script prefers the musl target (static binary, any build host). When the
target is not installed, it builds a native binary and installs it only if
the build host's architecture matches the requested image architecture; a
cross-architecture image without the musl target is refused with a clear
prerequisite error (fail-closed — no silent mismatched-arch images).

## End-to-end bundle

The official micro image is deliberately agent-only: exactly one executable
(`/vmagent` as PID 1), no shell and no `printf`. The consumer runbook's
documented end-to-end marker recipe (`vmcrate project exec … -- printf
"e2e-%s\n" "$NONCE"`) therefore cannot run on it.
`guest/micro/make-e2e-bundle.sh` builds a bundle that can answer the marker:
it copies an official guest bundle (`vmlinux` + `rootfs.ext4`) into a NEW
output directory, extracts `bin/busybox.static` from a pinned Alpine
`busybox-static` APK, verifies every digest, writes the binary into the
copied rootfs as `/busybox` (mode 0100755), ensures the rootfs copy carries
the guest mount-point directories `/dev`, `/proc`, `/sys`, `/run`, `/tmp`
and `/workspace` (the Firecracker provider mounts the rootfs read-only, so
the agent as PID 1 cannot create them: each missing directory is created
with debugfs, mode 0755, owned by root, and existing ones are left
untouched), checks the inode with
`debugfs stat /busybox` and runs `e2fsck -fn`. Every digest is required,
unset and `PLACEHOLDER` values are refused, nothing is downloaded, the
source bundle is never written and an existing output directory is never
overwritten. The result is a **disposable end-to-end test image, not a
released image**.

```sh
E2FSPROGS_SBIN=/opt/homebrew/opt/e2fsprogs/sbin \
bash guest/micro/make-e2e-bundle.sh \
  --from <official bundle dir> \
  --busybox-apk <busybox-static-*.apk> \
  --out <new dir> \
  --kernel-sha256 <64 hex> --rootfs-sha256 <64 hex> --busybox-sha256 <64 hex>
```

The output directory contains `vmlinux`, `rootfs.ext4` and `E2E-BUNDLE.txt`
(the kernel and rootfs SHA-256 of the output, the busybox SHA-256, the APK
name, the date and the disposable-image sentence); the same values are
printed on stdout. The canonical bundle digest is what
`vmicro image add --path <dir>` computes — this script does not compute it.
`debugfs`/`e2fsck` are looked up in `$E2FSPROGS_SBIN`, then `$PATH`. Note:
`debugfs` stamps the injected inode (and the superblock write time) with the
wall clock, so the output `rootfs.ext4` digest is reproducible only up to
that injection timestamp; two runs from the same inputs differ in those few
metadata bytes. The self-test covers every refusal and one happy path built
from fake inputs (it skips the happy path when the e2fsprogs tools are not
installed):

```sh
bash guest/micro/test-make-e2e-bundle.sh
```
