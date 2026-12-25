# vmcrate <-> vmicro CLI / exit-code contract

**Adopted 2026-12-12.** The vmicro CLI implements `capabilities`, `spawn`,
`exec`, `status`, `stats`, `stop`, `purge`, `copy-in`, `export-diff`, and
`image add`/`image resolve`.

## Managed lifecycle boundary (current candidate)

The dated sections below describe earlier command/transport designs and historic
proof. They do not authorize a legacy path for a managed run. The current
managed operations bind name, owner, generation, attempt and disk; absence,
unknown and terminal completion are not interchangeable.

- Linux requires the trusted external engine digest and distinct pinned
  Firecracker 1.19.0, jailer and mkfs executable identities (`VMICRO_FC_SHA256`,
  `VMICRO_FC_JAILER_SHA256`, `VMICRO_FC_MKFS_SHA256`). Dynamic host reporting
  checks native KVM/PIDFS and peer identity requirements before growth.
  `native-preflight` is diagnostic, not lifecycle qualification. App metadata
  and engine-owned state are separate namespaces. Existing exact scoped
  observations and retirement do not require development tools to remain.
- Linux checked Stop requires guest shutdown acknowledgement and exact
  supervised child exit, joined into terminal v3. Resume binds the prior
  qualified terminal hash; typed `veltile.dev/firecracker-purge-completion/v2`
  seals the all-attempt ledger and CID retirement. Never infer retirement
  from a generic exit code or missing path.
- Modern Mac Stop requires authenticated same-helper control and guest
  quiescence, verified native terminal and held control cleanup; Resume binds
  the linked prior attempt. Typed `veltile.dev/vz-purge-completion/v1` is
  required before clearing the project registry.
- Guest Exec uses negotiated exact result framing; a stdout/stderr/exit
  tuple is distinct from a management failure. Agent log availability is
  explicit, not reconstructed from a provider tail. Managed Linux raw
  copy/export and live routing are not enabled.
- Old/uncertain ownership evidence is retained without adoption, force,
  fabricated receipts or path fallback. Native Hyper-V and protected NTFS
  remain unqualified. The release matrix, not a feature bit or compile-check,
  establishes supported artefact scope.

## Consuming pattern (vmcrate ADR-0001 pattern)

- vmcrate does **not** depend on vmicro as a Rust crate. It consumes a
  pinned external `vmicro` binary through a thin `backends/micro.rs`
  adapter, which invokes it for each operation.
- `MICRO_BIN` selects the runtime. When `VMCRATE_MICRO_SHA256` is configured,
  vmcrate checks a trusted expected SHA-256 against the resolved file before
  invocation. The runtime's own version response is not proof of integrity.
  With no configured expectation, local developer invocation is unverified.
- All session policy (run tokens, secret providers, wall-clock run budget,
  egress gating) stays host-side in vmcrate; vmicro never receives or
  proxies credentials.

## The verbs

Command shape: `vmicro <verb> [args]`. Human-readable diagnostics go to
stderr; machine-readable results go to stdout. Startup config, state, and
runtime diagnostics are appended to `<resolved state_dir>/vmicro.log` instead.
Logging is best-effort: failure to create the state directory or write the log
does not fail or delay a verb. For `exec`, `copy-in`, and `export-diff`, stderr
contains only verb errors and, for `exec`, the guest's forwarded stderr bytes
exactly as received. `-h/--help` and `-V/--version` exist on the top level and
per verb.

| Verb | Signature (draft) | Effect | Stdout (draft) |
|---|---|---|---|
| `capabilities` | `vmicro capabilities` | Advertise the admission contract without starting a VM; read-only (never creates the state directory or appends `vmicro.log`) | one line of compact JSON (schema below) |
| `spawn` | `vmicro spawn` (JSON spec on stdin) | Boot a microVM from a spec (image, resources, per-VM control socket path, guest agent asset) | macOS VZ only: `<name> <bridge socket path>` (one line, printed by the helper that spawn exec-replaces into); Firecracker and Hyper-V spawn print nothing on stdout |
| `exec` | `vmicro exec --name <name> [--owner ID --attempt <32-hex>] [--timeout-ms N] -- <argv...>` | Run one command in the guest over the serial control channel. A bound exec requires confirmed runtime identity and v2 EXEC2 | guest stdout as raw bytes; guest stderr goes to vmicro's stderr |
| `stats` | `vmicro stats --name <name> [--owner ID --attempt <32-hex>]` | Read optional guest metrics; a bound sample is discarded if runtime identity is unconfirmed or changes during the request | JSON schema v1 with status and optional sample |
| `copy-in` | `vmicro copy-in --name <name> --src DIR --dst /workspace` | Copy regular files into guest `/workspace` after host path policy checks; dotfiles are refused unconditionally by both peers in v1 | none |
| `export-diff` | `vmicro export-diff --name <name> --out FILE.tar` | Export a full `/workspace` snapshot as ustar (v1; true diff later) | none |
| `stop` | `vmicro stop --name <name> [--generation <hex>] [--attempt <32-hex>] [--owner ID] [--flush-guest]` | Confirm ownership, stop, and publish a stop receipt before the runner removes the runtime marker | nothing |
| `purge` | `vmicro purge --name <name> --generation <hex> [--attempt <32-hex>] [--owner ID] [--disk-id ID] [--flush-guest]` | Confirm ownership, stop, and recheck ownership under the lifecycle lock before removing the instance directory | nothing |
| `status` | `vmicro status --name <name> [--read-only]` | Report instance liveness and negotiated agent capabilities | JSON `{schema_version,name,state,pid,image,agent[,generation]}` |
| `image add` | `vmicro image add --path DIR [--digest sha256:<hex>]` | Publish a local bundle (`vmlinux` + `rootfs.ext4`) as the content-addressed store object `$STATE_DIR/images/objects/<hex>` and record it in `$STATE_DIR/images/manifest.json` under its canonical digest; the bytes are hashed while they stream into a private staging copy, and a disagreeing `--digest` expectation is refused, never overridden. Re-adding identical bytes is idempotent and prints the same digest; before success, an existing store object is re-hashed. If it no longer matches its published digest, add refuses with exit `2` and changes nothing: the previous bytes are preserved, with no overwrite or rebind | the canonical digest (one line) |
| `image resolve` | `vmicro image resolve --digest sha256:<hex>` | Print the recorded store object for a digest after re-hashing it: the object must still hold the published bytes. A legacy record pointing at an arbitrary user path is refused with a re-registration pointer | the store object path (one line) |

`capabilities` stdout is exactly one line of compact JSON, printed by
`crates/vmicro/src/main.rs` (`Command::Capabilities`); a host with no
helper configured prints the all-false form:

```json
{"delegated_spawn":false,"helpers":{"disk_id":false,"intent":false,"process_identity":false},"project_flush":false,"schema_version":1}
```

`schema_version` is always `1`. `delegated_spawn` and `project_flush`
report the configured provider (macOS: a confirmed helper handshake;
Linux: the Firecracker provider is configured; every other platform:
false). The `helpers` object forwards only the positively advertised
fields of one successful platform-helper `capabilities` handshake
(`schema_version` 1 with `owner_generation` true); an absent, failing,
slow (two-second deadline), malformed, or legacy helper reports all three
fields false. vmcrate consumes exactly these keys: `schema_version`,
`delegated_spawn`, `project_flush`, `helpers.process_identity`,
`helpers.disk_id`, and `helpers.intent`.

`image resolve` never creates the state directory, takes a lock, or appends
`vmicro.log`. An unknown digest exits `1`; malformed input, an unreadable
manifest, or a refused `image add` exits `2`.

The canonical bundle digest is content-addressed: `sha256:` hex of
`"vmicro-image-v1"` followed by, in this fixed order, `vmlinux` then
`rootfs.ext4`, each length-framed as `u64 little-endian byte count` plus the
raw file bytes. Identical bundle bytes at different paths map to one digest
and one store object; a digest is never re-pointed at an ad-hoc user path,
and manifest writes go through a bounded cross-process lock plus an atomic
same-directory rename (a stale lock file is removed by an administrator,
never stolen).

All verbs are idempotent where the semantics allow it (`stop` on a stopped
VM succeeds; `status` on an unknown id fails).

During `exec` negotiation, the host distinguishes an unreachable agent from an
old peer: an unreachable agent is a failure, while an old peer falls back to
v1 exec. Exit codes are unchanged.

Stats and `status --read-only` resolve configuration without creating the state
directory or appending `vmicro.log`. Plain `status` retains the original logging
behavior for compatibility.

Status schema v2 reports `running` after successful protocol negotiation, and
`stopped` only when the recorded PID does not exist. An existing PID with
no guest response yields `agent_unreachable`; an indeterminate process
probe yields `process_unknown`. These observations have exit code 0 but
do not indicate readiness. Only a missing record returns the structured
`absent` state (exit 129). Other read or validation failures return
`record_error` (exit 2). A legacy unstructured or ambiguous 129 is
not evidence of absence or a safe reason to spawn a replacement.

The status `agent` object reports the negotiated peer and capabilities. A v1
peer is reported as `{"peer":"v1","exec2":false,"flush":false}`. A v2
peer includes its feature byte as lowercase hex in `features`, plus boolean
`exec2` and `flush` readiness derived from the advertised EXEC2 and FLUSH_ROOT
bits. A reachable malformed peer is reported as `peer:"malformed"` with both
capabilities false. A PING alone never implies either capability. The object
is additive within schema v2 so older consumers can ignore it.

`exec --timeout-ms` is one monotonic host budget covering negotiation and the
subsequent v1 or v2 exchange. Negotiation consumes the first part; only its
remaining time is passed to the command exchange. V2 EXEC2 also carries the
corresponding guest deadline, while a host-side exchange bound remains in
force. A v1 peer falls back to v1 EXEC. A v2 peer that omits EXEC2 is refused.


## Instance registry and socket layout

### Spawn input and runtime dispatch

`vmicro spawn` reads one JSON object from stdin. Required fields are `name`
(1–128 safe ASCII letters, digits, `.`, `_`, or `-`, excluding `.` and
`..`), positive `cpu` and `memory_mb`, and `vsock_socket` (the AF_UNIX
bridge socket path). Specify exactly one of `image` or the pair `kernel` and
`rootfs`. `image` is a directory containing `vmlinux` and `rootfs.ext4`; both
files must exist. `initrd` and `overlay` are optional paths. `vsock_port_id`
is optional and defaults to 1024. `generation` is optional: up to 64 hex
digits binding this spawn to a caller-held identity. Absent means the
runtime generates one; present but invalid refuses the spawn.
`attempt_id` is optional and must be exactly 32 hex characters when present.
vmcrate mints one for every start attempt, including resume; it distinguishes
runs that reuse the same generation and is persisted in the runtime record.
`image_digest` is optional and must be `sha256:` followed by exactly 64
lowercase hexadecimal characters. With the `image` bundle form, vmicro
rehashes `vmlinux` and `rootfs.ext4` using the canonical `vmicro-image-v1`
recipe and verifies the digest before any provider side effect. A mismatch
refuses with an image-bytes error. Pinning with explicit `kernel` and
`rootfs` paths is refused because they do not identify a canonical bundle.
Omitting the digest preserves trusted local path behavior. `generation` and
`owner_run_id` are also passed through to the VZ helper. `intent` is `create`
or `resume` (default `create`). `create` may materialize a new overlay.
`resume` requires an existing nonempty overlay and its `disk.json`; it never
clones a replacement. Optional `disk_id` binds resume to a 32-character
lowercase hex disk identifier. The VZ helper records `disk_id` and
`image_digest` in `<root>/<name>/disk.json`.
vmcrate must pass `--generation` when stopping an instance whose lifecycle
is bound to a generation.

Example:

```json
{"name":"demo","image":"/images/micro","cpu":2,"memory_mb":1024,"vsock_socket":"/tmp/vmicro/demo/relay.sock"}
```

`owner_run_id` is optional and uses the instance-name identifier rules.
`forwards` is an optional array of at most eight
`{ "port": 2375, "guest_socket": "/run/service.sock" }` entries.
Forward ports must be 1025–65535, unique, and guest socket paths absolute;
port 1024 is reserved for the control channel. Invalid entries fail closed.
`owner_run_id` is retained in `instance.json`. Firecracker refuses a non-empty
`forwards` list before resolving or pinning the image. VZ refuses non-empty
lists before launching its helper. Hyper-V retains forward metadata but does
not activate forwarding. The guest agent implements bridges from vsock to
guest Unix sockets after the control channel starts. Each listener supports up
to eight simultaneous connections; excess connections are closed. Local socket
dial failures close only that connection.

On macOS, vmicro resolves image paths and exec-replaces itself with the
configured `vz-micro` runtime. Config discovery checks `VMICRO_CONFIG`, then
`$XDG_CONFIG_HOME/vmicro/config.toml`, then
`$HOME/.config/vmicro/config.toml`; if no file exists, configuration is
absent. An unreadable or malformed selected file fails closed. The optional
`platform_runtime` and `state_dir` string keys configure the runtime executable
and registry root. `VMICRO_VZ_HELPER` overrides `platform_runtime`; if neither
is set, spawn fails with an actionable diagnostic. Unknown keys produce a
warning. Every path resolution prints its selected config and state directory
to stderr; spawn also prints the resolved runtime and its source.

`VMICRO_STATE_DIR` overrides config `state_dir`; otherwise the default is
`/tmp/vmicro`. The state root is a protected root: it must be a real,
owner-private directory. Hosts without a protected state root
implementation (non-Unix platforms) refuse every VM-affecting command
before any effect with an error naming the missing protected state root;
the read-only surface (`capabilities`, `--version`/`--help`, read-only
`status`/`stats`, and `image resolve`) still works. vmicro exports the
resolved directory as `VMICRO_STATE_DIR` to
the platform runtime. The helper receives the resolved `kernel`, `rootfs`, and
other helper `SpawnSpec` fields as JSON on stdin. Because dispatch uses exec,
the helper keeps vmicro's PID and inherited stdin/stdout/stderr; the helper
writes `$VMICRO_STATE_DIR/<name>/instance.json` to register the instance.
Hosts without a platform runtime fail closed. `vmicro.log` is opened in append
mode for each invocation; the resolved config, state directory, and (for
spawn) runtime and source are recorded there. The log is optional and never
changes command success or output behavior.

### Linux Firecracker provider (FC-1)

On Linux, `spawn` selects Firecracker when `fc_bin` is configured in
`config.toml` or `VMICRO_FC_BIN` is set (configuring only the jailer does
not select the provider). `fc_jailer` / `VMICRO_FC_JAILER`
select the jailer; absent values use `firecracker` and `jailer` from PATH.
`mkfs.ext4` must also be available: it is resolved from PATH, and there
is no config key for it. The Linux state-root owner check reads the
process effective UID directly; it does not invoke an external command.
`fc_uid` and `fc_gid`
select the jailed VMM identity (default 1000); they have no environment
override. The jailer default seccomp
filter remains enabled. The provider does not configure a NIC or create or
join a host network namespace. It creates a 2 GiB ext4 writable workspace
disk and boots `vmlinux` with a read-only rootfs, a writable workspace
virtio drive and virtio-vsock; the guest PID-1 mounts `/dev/vdb` at
`/workspace` when present; failure is logged and boot continues.

`vmicro capabilities` on such a host answers
`{"schema_version":1,"delegated_spawn":true,"project_flush":true,"helpers":{"process_identity":…,"disk_id":…,"intent":true}}`,
where `disk_id` is true only when `/dev/kvm` is a character device that
opens for read and write (never a regular file) — the read-write `/dev/kvm`
open the spawn path itself requires before any effect.

**Privilege.** Before any effect, a jailed spawn decides privilege: root
(euid 0) passes; any other caller needs ALL of `CAP_SYS_CHROOT`,
`CAP_SETUID`, `CAP_SETGID` and `CAP_KILL`, plus `CAP_CHOWN` when `fc_uid`
differs from the caller's euid. No `CAP_MKNOD` is required: the jailer
creates the jail's `dev/kvm` node itself. An unreadable `CapEff` mask
counts as no capability, and the refusal
(`firecracker_jail_privilege_required`, naming what is missing) happens
before the state directory, the workspace or the jail exist. The capability
path follows from what the jailer and the provider do — `chroot(2)`, the
uid/gid drop, and stopping a failed VMM that may run as another UID.

**Jails and ids.** The attempt id is 32 hex digits (generated as 32
lowercase hex digits of the minting timestamp when omitted); the jail id is
the first 16 lowercase hex digits of SHA-256 over the attempt id's bytes,
and names both the jail directory and the jailer's `--id`. Every attempt
uses the jail `<state_dir>/<exec file name>/<jail id>` with chroot root
`<state_dir>/<exec file name>/<jail id>/root`, created exclusively
(`create_dir`): an existing directory refuses with
`firecracker_jail_already_exists`. The API socket is
`<jail root>/run/api.sock` and the recorded per-attempt vsock UDS is
`<state_dir>/<exec file name>/<jail id>/root/run/vsock.sock` (with the
default exec file name `firecracker` the concrete path is
`<state_dir>/firecracker/<jail id>/root[/run/…]`). Because a `sockaddr_un`
path is at most 108 bytes including its NUL, the operator budget is
**`len(state_dir) + len(exec file name) ≤ 69` bytes**: the vsock socket
binds first (its path is 38 bytes over the sum; the API socket would allow
71), and the layout refuses any per-attempt socket path of 108 bytes or
more, naming the offending path and its length.

**Refusals before effects** (in order): the tools and image files exist and
both images open for reading; the layout; an existing jail; a positive
vsock port; the privilege decision; the workspace ownership decision; KVM —
`/proc/misc` lists `kvm` and THIS caller can open `/dev/kvm` for read and
write (`firecracker_kvm_unavailable`); the VMM identity's mode-bit read
access to the kernel and rootfs (`firecracker_jail_access_refused: fc_uid
<n> cannot read <path> (uid <u> gid <g> mode <octal>); make the bundle
readable by that identity`); a jailer `--version` probe.

**Effects, in order:** the state directory and the workspace refusal/open;
the exclusive jail skeleton (attempt directory, `root`, `root/run` at 0755
— the jailer owns `dev`); from the exclusive create on, a failure guard is
armed; the workspace create/mkfs (`create` refuses an existing workspace;
`resume` opens the disk without truncating or formatting it and verifies
its recorded `{disk_id,digest}` first); `<state_dir>/<name>/provider.json`;
staging (pinned kernel and rootfs as hard links, or verified copies, 0644;
the workspace linked and owned per the ownership decision, 0600; staged
access re-verified by mode bits); the jailer; then the 15-second API socket
wait (`firecracker-socket-timeout`), the KVM verification, the `/` and
`/version` probes, the version comparison (`VMICRO_FC_VERSION` pin: when
set, the VMM and jailer versions must equal it exactly, or the spawn
refuses with `firecracker-version-pin-mismatch`), the
VMM identity, and configure-and-start.

**Disk identity.** `create` publishes `{disk_id,digest}` to
`<state_dir>/<name>/disk.json`: a `disk_id` omitted in the spec binds to
the attempt id, and the recorded digest is `image_digest` when supplied,
otherwise the locally computed bundle digest (or `unverified-local-image`
for explicit unpinned kernel/rootfs paths).

**The jailer's stdio and the guest console.** The jailer runs with stdin
and stdout null and stderr in `<attempt dir>/jailer.log` (created by
vmicro). A jailer that exits non-zero before daemonizing is a typed error
at once (`firecracker-preflight: jailer exited with <status>: <first 2 KiB
of jailer.log>`) — this was confirmed live on 2026-12-20. The guest console
is NOT captured: the jailer's daemonize sends the VMM's own stdio to
`/dev/null`; a guest boot failure is therefore not visible to the host
through a console log.

**KVM verification.** The provider never creates `<jail root>/dev/kvm` —
the jailer does (it exits 1 before daemonizing over an existing node). Once
the API socket proves the jailer finished, the node must be a character
device the VMM identity can read and write by mode bits; otherwise the
spawn fails `firecracker_kvm_unavailable: the jailer did not provide
dev/kvm in the jail (<what was found>)` through the failure guard.

**The failure guard.** Every failure after the guard is armed stops what
may be running and removes exactly what this spawn created, so the SAME
command can be retried: when the API socket answers, the identified VMM is
terminated first; then `/proc` is swept for processes whose
`/proc/<pid>/root`, stat-ed through the magic link, has the same
`(st_dev, st_ino)` as the jail root directory — directory identity, never
the link's path string, which renders `/` for a jailer-launched VMM on the
laboratory kernel — and what is found receives SIGKILL, with a bounded (2 s)
re-read. A process id may in theory be reused between the sweep's scan and
its `SIGKILL` (root-only path, directory-id equality against the canonical
jail root, sub-millisecond window) — a residual risk this design narrows
but does not eliminate. Removal
happens when the jailer never started or the sweep PROVES the jail empty:
for `create` the workspace, `disk.json`, `provider.json`, the (now-empty)
`<state_dir>/<name>` and the attempt directory; for `resume` the attempt
directory only. Otherwise nothing is removed and the error ends
`; the jail <path> was kept: <pid> could not be provably stopped` (or `an
unreadable process could not be provably stopped`, or `the caller is not
root; other users' processes may be invisible`). The sweep fails closed: a
proc root that cannot be stat-ed, a jail root that cannot be canonicalized
or stat-ed, or an unreadable `/proc` makes the sweep Undetermined, and a
**non-root caller never gets a removal once the jailer was started** —
under a hidepid `/proc` mount other users' processes are invisible rather
than unreadable, so an empty listing proves nothing (root is unaffected).
Removal failures are named in the error. The same guard runs for
supervisor failures after the spawn returned (the instance directory, the
record write, the identity re-verification): the recorded VMM is
terminated, the jail swept, the verdict applied, and no instance record is
kept.

**The provider manifest.** `<state_dir>/<name>/provider.json` is
`{"provider":"firecracker","jails":["<exec file name>/<16 lowercase hex>",
…],"workspace":"workspace-<name>-<generation: ≤64 lowercase hex>.ext4"}` —
every jail that may hold a live VMM at any moment, never empty, no
duplicates, every entry validated to resolve under `<state_dir>`, plus the
exact workspace file name. It is written after the workspace exists and
before the jailer starts: `create` lists this attempt's jail; `resume`
lists the previous entries ahead of the new one, and after the new VMM is
verified each previous jail is swept, removed only when proven empty, and
the manifest is rewritten with the new jail plus any jail whose retirement
did not complete (so a leftover stays named and purgeable).

**Purge.** Purge is gated by the stop receipts (name, generation, owner,
attempt; flush `confirmed` or `skipped`) before anything is removed. The
provider footprint then goes before the generic directory purge. When the
stop receipt carries an attempt id, the manifest's LAST jail entry must
equal `<exec file name>/<jail_short_id(attempt id)>` — the first 16
lowercase hex digits of SHA-256 over the receipt's attempt id bytes —
otherwise purge refuses with `provider manifest does not match the stop
receipt` and removes nothing (a corrupted-but-parseable manifest cannot aim
the purge at another instance's jail). A process still chrooted into ANY
listed jail refuses with `firecracker_jail_still_in_use: <pid>`; this
per-pid check is **defense-in-depth behind the stop receipts** (a hidepid
host can hide a resident from it). Then every listed jail directory is
removed, then the workspace file (a regular file, never a symlink), then
the generic instance-directory purge (which admits `provider.json`). The
order is retry-safe. Instances of other providers (no `provider.json`)
purge exactly as before.

**Linux project recreation.** For a fully bound project purge, the runtime
checks the provider workspace against the receipt generation before cleanup.
After the instance directory and workspace are gone it publishes
`receipts/<name>/firecracker-retired.json` under the lifecycle lock. The
record binds the exact stop receipt bytes, owner, generation, attempt and disk.
An absent status can expose `retired` only while this record matches the
current resume reference and the old workspace remains absent. A new
project create requires the same owner and new generation, attempt and disk
when scoped history exists. Retained evidence without a matching completion
(including earlier builds or interrupted publication) blocks reuse. A purge
published without the full owner, attempt, and disk binding publishes no
completion, so every later create on the name stays refused and resume with
the retained disk is the only way forward. Preserve
that state for reconciliation. Never delete the receipts to force a retry.

**Stop.** The record carries the long-lived VMM's PID (the process that
binds the per-attempt API socket, never the short-lived daemonized
launcher) and its `/proc/<pid>/stat` start-time token, re-verified right
after the record is written. The stop decision goes through the provider
planning path and then signals exactly that held PID and waits for its
confirmed exit within a bounded deadline before escalating. Terminal stop
evidence is that PID provably gone AND the per-attempt API socket provably
silent; anything less refuses and keeps every file. An identity mismatch, a
process still alive at the deadline, or an undecidable outcome refuses with
a nonzero exit and keeps every file, reporting an unknown/uncertain state.
An instance record whose `proc_start` cannot be re-derived (the
pre-identity record format) is reported `process_unknown` and its stop is
refused for manual reconciliation — a gone PID alone is never terminal
proof for such records. **VMM identity.** After connecting to the API
socket, SO_PEERCRED names the process that called listen() on it — the VMM
(`pid`, `uid`, `gid`) — cross-checked with the recorded `/proc/<pid>/stat` start
token and with `/proc/<pid>/root` stat-ed through the magic link to the
directory itself having the same `(st_dev, st_ino)` as the canonical jail
root directory. The link's string is never read or compared: on kernels
where `readlink` on a jailer-launched VMM's `/proc/<pid>/root` renders `/`
(observed three times in the laboratory, stat showing the same device and
inode on both sides), a string comparison could never hold.
This replaces the socket-inode resolver, which always failed on Linux:
the socket file's `stat()` inode and the sockfs inode behind
`/proc/<pid>/fd` are different inode spaces. The vsock guest
CID is allocated per attempt under
the lifecycle lock (smallest guest CID not held by any recorded instance;
legacy pre-CID records reserve their old name-derived CID so a fresh
allocation cannot collide with a running legacy VM), persisted as
`vsock_cid`, and dialed from the record — never from a name-derived path.

Per the **firecracker vsock UDS protocol (Firecracker v1.19.0, verified against its source,
`src/vmm/src/devices/virtio/vsock/unix/muxer.rs` at tag `v1.19.0`)**, a host-initiated
connection over the VMM's vsock UDS is not a packet. The host writes one text line,
`connect <port>\n` (the VMM accepts at most 32 bytes, parses the port as u32, and answers a
malformed line with `InvalidPortRequest` — logged as `vsock: error adding local-init
connection: InvalidPortRequest`), and must then read one line back: exactly
`OK <local_port>\n`, where `<local_port>` is the local port the VMM allocated (vmicro's
dialer accepts any decimal u32 and does not use it, bounding the line at 64 bytes). From
that line on, the stream is RAW bytes in both directions — no headers, no credit updates,
no packet boundaries; a guest RST, a missing guest listener or the VMM's kill timer simply
closes the stream, which the host reads as EOF. vmicro's dialer repeats the whole
handshake until its deadline (200 ms between attempts), so a command issued shortly
after `spawn` waits for the guest agent instead of failing on the first closed stream;
a wrong reply line still fails at once. Older Firecracker releases that expected
binary vsock packets over the UDS are **not supported** by this dialer. The handshake has
unit coverage against an equivalent fake peer (request line, reply line and its error
cases, and the raw stream) and was exercised live on 2026-12-20 in the laboratory:
Firecracker v1.19.0 answered `OK <local_port>` to every text request, refused the old
binary packet with `InvalidPortRequest`, and a nonce crossed the channel through the
product path.
Stop does not manage host network namespaces. Any namespace left by
an older build is neither adopted nor removed.

**Live evidence.** As of 2026-12-20 the jailed spawn path has been exercised only in a
disposable nested-KVM laboratory during development, as root, in six runs; it has never
been run on a production KVM host. The fifth run (Firecracker and jailer v1.19.0, a
CI-built guest kernel) reached, as product runs: the typed refusals, the failure guard, the
VMM identity (peer credentials, start token and the directory identity of the jail),
`spawn`, `stop` of a live VM, `purge`, auto-minted attempt ids and a `resume` (create →
stop → resume → stop → purge). It also found three defects, each fixed afterwards: the
host side of the vsock spoke a binary framing that current Firecracker rejects — it now
speaks the text handshake described above; after a lifecycle containing a resume was
purged, the next lifecycle of the same name could not be stopped — on macOS the purge
journal's retirement record now proves the old chain complete, while Linux production
has no purge journal and the refusal stands there; and a standalone `exec` issued about
one second after `spawn` fails while the guest agent is not listening yet (the product
surface waits for readiness and is not affected). The sixth run (2026-12-20, same
laboratory) then passed the product path's first lifecycle end to end — `apply`, `exec`
with a fresh nonce, `stats`, `stop`, `destroy --confirm` — and reproduced the Linux
limit: without the purge journal a purged name has no retirement evidence there, so
neither a resume chain's next lifecycle nor a fresh create of the same project is
admitted on Linux production. The capability path for non-root callers has never been
exercised live. The
verified status of the paired release is recorded in vmcrate's support matrix and release
notes, not here.

### Windows Hyper-V provider

Windows Hyper-V remains **compile-checked, not runtime-qualified**. Both
protected Windows state and an owned, qualified boot and guest transport are
required; the CLI currently refuses before creating registry/log files or
dispatching operations to Hyper-V. A configured macOS helper never advertises
capabilities on Windows.

The candidate adapter uses a single non-interactive PowerShell script per
step. It accepts only the unique, non-nil GUID returned by the actual
`New-VM` call; it never reacquires a created VM by name. Later operations
select this GUID and require the applicable ownership binding. The ordinary
stop takes that exact VMObject, requests guest shutdown without forced power
off, and requires an independent observation of the same owned VM as Off.
Provider errors and incomplete captures are not evidence of success.

The `hyperv_powershell` config key selects the local executable (default
`powershell`); it has no environment alias. PowerShell argv tests and native
CLI refusal tests do not attest to Hyper-V guest boot, named-pipe ownership,
or durable NTFS state.

The guest image contains a **single static `vmagent` binary as PID 1**
(kernel cmdline `init=/vmagent`; no init script, no shell, no python in the
image). vmagent speaks the vmcrate serial control protocol v2 with v1
compatibility (see `docs/protocol.md`); `crates/micro-rpc` is the reference
host client and the python relay remains a reference peer for tests. Its
transports: console stdio is the default (`init=/vmagent`), `--vsock
[port]` (default port 1024) serves the same protocol over AF_VSOCK dialed
to the host CID 2 for the VZ runtime — booted as `init=/vmagent --vsock`
(hvc0 console and virtio-socket are independent devices) — `--vsock-listen
[port]` binds the guest vsock port for host-initiated connections (the
Firecracker runtime, whose host side connects to the VMM's vsock UDS,
performs the one-line `connect <port>` handshake, and then exchanges raw
bytes; the guest CID is configured in the VMM only and appears nowhere in
the handshake) — and `--listen <path>` serves per AF_UNIX connection for
host-side tests. A Linux Hyper-V
guest uses the standard Linux `--vsock <port>` path (AF_VSOCK/CID 2) with the
kernel's Hyper-V VSOCK transport enabled. The hosted Windows side uses native
AF_HYPERV with the matching documented Linux service GUID template; the
installed Hyper-V host must separately provision that service. The guarded
bridge candidate never registers HKLM services itself. Its local server opens
one GUID-scoped named pipe with an explicit owner-only DACL and rejects a
remote client or an accepted Hyper-V connection reporting a foreign VM GUID.
These adapters are compile-checked, not native-qualified. The historical
experimental `--hypervsock` guest parser does not form a supported channel.
In vsock mode
the agent dials with bounded retries (250ms interval, ~30s; the helper
arms its listener after VM start, so early refusals are retried) and, on
exhaustion, falls back to console stdio serving instead of exiting — as
PID 1 it never dies on a dial failure.

As PID 1 the agent never ends on its own: a transport that ends or cannot
start, and a command-line error (including `-h`/`--help`), each log one
line and park the process — only the SIGTERM handler ends it (killing every
tracked child process group, exit 0), and the host's readiness timeout
decides the VM's fate. On a read-only rootfs the image must carry the
`/dev`, `/proc`, `/sys` and `/workspace` directories: the agent mounts
devtmpfs (devpts fallback), proc and sys itself but cannot create the
mount-point directories there, and it creates `/workspace` the same way
before mounting the `/dev/vdb` workspace disk.

The registry root is `$VMICRO_STATE_DIR` when set, otherwise `/tmp/vmicro`.
The VZ helper claims the name at `<root>/reservations/<name>.json` before disk
or socket setup. Schema 2 stores a unique `claim_id` and a nested binding
containing name, generation, `owner_run_id`, `attempt_id` and `disk_id` where
applicable. Create allocates its `disk_id` before cloning; resume reserves the
expected `disk_id` and the attached disk must match it. Claim inspection, marker
publication and claim release use the shared per-name lifecycle lock. Only
the creator's exact claim can be released; an interrupted or uncertain create
retains its evidence. Flat generation-only claims are not upgraded or
released by the VZ helper. Linux/Windows provider reservation adoption is
separate work.

The VZ instance marker records the disk and the `spawn_claim_id` independently
from the caller; a bound stop checks the committed marker, disk and process
birth before acting. A schema-v2 status can include observed `attempt_id` and
`disk_id` after rechecking the same process and marker. Missing fields never
prove that an expected attempt was observed. With a pending claim and no
marker the runtime remains `process_unknown`, not `absent`. For an independently
validated schema-2 reservation, status can add `pending_spawn` v1 with
`name`, `owner_run_id`, `generation`, `attempt_id`, and nullable `disk_id`.
An already-visible marker must match that reservation, including its claim ID.
The top-level state remains `process_unknown`, with exit 0 and no asserted
runtime identity. Old, unreadable or inconsistent claims carry no such
metadata. A caller may wait within the original startup deadline after
matching the exact pending binding against its persisted attempt; this is
not absence, runtime readiness, or permission for a guest operation.

Records also carry optional `proc_start` process identity: Linux stores the
`/proc/<pid>/stat` start-time tick count and macOS stores nanoseconds since the
epoch. Tokens are platform-local and never compared across platforms. Live
legacy records without a token require manual reconciliation. A confirmed
bound stop writes schema-1 evidence to `<root>/receipts/<name>/<attempt>.json`.
A separate `<root>/receipts/<name>/resume.json` points to the last completed
attempt for **historical disk resume only**. The reference is followed only
to the corresponding scoped receipt, which is checked against name, owner,
generation and disk. A resume requires a fresh attempt and an absent runtime
marker and reservation. The VZ helper rechecks the receipt and the named
overlay while holding the same lifecycle lock used for its new claim.
The reference never grants stop or purge; the current reference can
veto purge using a historical exact receipt. A retained pointer whose chain
the purge journal records as the name's completed retirement — owner,
generation, attempt and disk equal to the pointed-to receipt — does not
block the next lifecycle of the name: its first stop checkpoint proceeds
and republishes the pointer for the new attempt. A pointer to any other
binding still refuses the stop checkpoint unchanged. A modern purge with an absent
marker also refuses while a reservation is outstanding. Existing flat `<root>/receipts/<name>.json` files remain in place.
They may prove their recorded exact attempt; without an attempt they are
generation-only legacy evidence. A partial modern publication cannot fall
back to the older flat receipt for resume.

VZ helper terminal checkpoints with an attempt use
`<root>/terminals/<name>/<attempt>.json`. Another attempt's terminal event
is never substituted; missing proof leaves helper cleanup unconfirmed.
A strictly matching flat checkpoint is readable as historical evidence
only and is never upgraded into a new confirmed stop receipt. A checked
stop still requires the attempt's own scoped checkpoint with a positive
requested provider stop. The host
runner remains the sole source of guest flush confirmation. A `stop --attempt`
retry needs its own receipt, the supplied owner/generation, and flush
`confirmed` when `--flush-guest` is requested. An absent-marker replay does
not release an outstanding reservation from generation-only evidence.
Unknown/invalid evidence preserves the data and refuses the operation.
Lifecycle locks remain outside the instance directory under
`<root>/locks/<name>.lifecycle`. On Unix, the runner synchronizes the receipt
payload before atomic publication and synchronizes its parent directories
up to the existing state root. An exact receipt is synchronized before the
resume reference, and both checkpoints must succeed before runner cleanup.
The VZ helper likewise synchronizes its terminal payload and parent
directories, retaining the exclusive publication. It verifies the proof again
before its own marker/socket cleanup. A failed sync does not roll back any
already-visible evidence; the writer re-synchronizes existing matching proof
rather than treating visibility as success. I/O errors abort the current
cleanup, preserving the remaining metadata. This is a filesystem checkpoint,
not a guarantee against electrical power loss or data loss on other filesystems.
For a managed VZ stop requesting guest flush, the runner records a private
intent at <root>/vz-stop/<name>/<attempt>.intent.json. It admits no new
cooperating guest operation after that intent. The runner checks the live
helper identity and the connected socket peer before and after the same
FLUSH exchange, and records a separately synchronized .flush.json witness.
This durable witness alone does not authorize a later process to resume a
partly completed stop or add retirement credit. The same invocation must
observe the original helper's kernel NOTE_EXIT event and its exact requested,
positively stopped provider checkpoint. Only then can it exclusively publish
a new scoped receipt with vz_retirement_proof. Existing or historical
receipts are never backfilled. A failure after intent preserves the
attempt for reconciliation; there is no automatic retry, same-name adoption
or forced escalation on that path. This excludes neither writes by an
already-running guest workload nor hostile same-account control of the host.

Windows does not yet claim the same parent-directory durability. Reservation
reconciliation, missing-marker recovery, slot reuse with retained evidence,
and partial-purge recovery are separate work.

The ownership boundary is shared by spawn-resume validation, stop, and purge.
Ownership comes from runtime metadata or a matching receipt; a missing marker
alone never permits mutation. Purge rechecks owner and disk identity under the
external lock and checks `disk.json` whenever the instance directory exists.
Absent or mismatched proof refuses while preserving files. Names `locks`,
`receipts`, `images`, `reservations`, `terminals`, and `vz-stop` are reserved service names.

#### Lifecycle proof decisions

Proof validation has four explicit outcomes: `Valid` permits the matching
transition, `Missing` means no record or receipt proves ownership, `Invalid`
means a recorded identity disagrees with the requested owner, generation,
attempt, or disk, and `Unknown` means an artifact is corrupt or cannot be
interpreted. Only `Valid` can proceed. Create proceeds only for an empty slot;
resume requires a matching proof and disk; stop requires a matching record or
receipt; purge requires matching ownership and disk proof. The observable
interruption states are: before publication (reservation only) refuses stop
and purge; after stop publication (receipt present, marker removed) can
acknowledge stop and can purge only with matching proof; partial purge and
corrupt artifacts remain unknown and are preserved. A finished process is
classified as finished and is never signaled.

Receipt JSON uses this shape (the owner field is omitted when unknown):

```json
{"name":"demo","owner_run_id":"run-1","disk_id":"0123456789abcdef0123456789abcdef","attempt_id":"0123456789abcdef0123456789abcdef","generation":"aaaa1111bbbb","stopped_unix":1700000000,"flush":"confirmed","schema":1}
```

Guest access (exec, stats, copy-in, export-diff) is transport-parametric:
unix hosts dial the control socket, windows hosts dial the Hyper-V named
pipe — one shared code path over the platform dialer, no `not(linux)`
shortcut for unix. On Linux the dialer is selected only from the record's
`transport` field — never from the socket file name: Firecracker records
carry `transport: "vsock"` and dial the vsock packet protocol with the
CONNECT handshake; `transport: "unix"` dials the plain AF_UNIX socket and
`transport: "named_pipe"` is the Windows Hyper-V pipe (refused elsewhere).
A record without the field fails closed for guest operations — the single
exception is a record whose `socket_path` is exactly the VZ helper default
`<state_dir>/<name>/relay.sock`, which is a legacy macOS helper record and
dials unix. Any other legacy shape (including every legacy Firecracker
record) refuses the guest operation instead of guessing a transport.
`vmicro stop` on windows tears down Hyper-V instances
through their provider: the stop addresses the VM by its recorded GUID
(`Stop-VM -Id <guid>` — never by the reusable name), then observes the
terminal Off state through the GUID-typed capture decoder with a bounded
deadline before the receipt is written or the record is removed. A record
without a Hyper-V binding, with a binding that is not a valid VM GUID, or
whose VM does not reach Off before the deadline refuses before any effect
and keeps every file. An unconfirmed teardown (signal sent, death unproven) keeps
the record for reconciliation on every platform.

Each instance has `<root>/<name>/instance.json` containing `pid`,
`socket_path`, `image`, `created_unix`, and (for spawns since the
generation binding) an optional `generation`; spawns also record the
guest control `transport` (one of `unix`, `vsock`, `named_pipe`; absent
only for legacy records) and, for `vsock` records, the allocated
`vsock_cid`. Its running agent socket is
`<root>/<name>/relay.sock`. Names are limited to 1–128 ASCII letters, digits,
dot, underscore, and hyphen, excluding `.` and `..`.

## Exit codes

`exec` defaults to a 300-second budget; `--timeout-ms` overrides it. The
budget covers stdin collection and setup. When the agent advertises EXEC2,
vmicro forwards the remaining budget as its absolute deadline; otherwise it
bounds the v1 EXEC host exchange by the remainder. EXEC2's Unix epoch deadline
depends on host and guest clocks being close, so clock skew can shorten or
extend the guest's effective runtime. v1 bounds the host wait but cannot stop a
guest command. For `exec`, vmicro returns the guest command's exit code when it is in
`0..=125`. Codes `126..=130` are reserved for transport/tool errors:

| Code | Meaning |
|---|---|
| `126` | Frame/protocol violation |
| `127` | Dial/connect failure |
| `128` | Deadline timeout |
| `129` | Unknown instance |
| `130` | Cancelled |
| `1` | Stop could not confirm process termination; instance metadata is retained |

Other verbs use `0` for success and fail-closed nonzero errors; clap
usage errors exit `2`.

Project callers use the pinned engine with exec --result-frame and the
exact owner and attempt. In this mode the guest must advertise EXEC_RESULT.
A peer with only EXEC2 is refused before workload dispatch (management
status 131); raw standalone mode can still use that numeric shell protocol.
Exit 0 in framed mode means the management process
delivered a complete result, regardless of the guest status. Stdout is one
frame: 8-byte magic VMEX + 00 00 00 01, u8 kind (0 exit, 1 confirmed
signal), u8 status, big-endian u32 stdout length and stderr length, then
the two byte streams. The caller refuses missing, oversized, truncated,
or trailing bytes. Host diagnostics remain on stderr. A nonzero engine
exit is never a guest status in this mode. Raw standalone exec keeps
the reserved shell status behavior in the table above.

## Data and versioning decisions

- Spawn specs are JSON on stdin, never argv, so secrets and parameters do
  not appear in process listings.
- Machine-readable payloads are raw bytes with explicit length framing;
  vmicro does not require UTF-8.
- `copy-in` and `export-diff` use bounded v2 frames; each file blob is at
  most 6 MiB and each complete frame remains at most 8 MiB.
- `export-diff` validates every path and ustar name before touching the
  destination, writes the archive to a same-directory temporary file, calls
  `fsync` (`sync_all`), then atomically renames it into place. Any failure
  before publication removes the temporary file and leaves the previous
  destination byte-identical.
- `vmicro --version` prints `vmicro <semver> sha256-<hex>`, where the digest
  is SHA-256 of the running vmicro binary. Consumers pin both values.

## Non-goals

- No daemon/supervisor in v1 of this contract: one `vmicro` invocation per
  operation; `spawn`+`stop` bracket the VM lifetime. A long-lived daemon is
  a possible v2 change and would be a contract break requiring a new
  review.
- No credential plumbing, no guest networking guarantees (the v1 microVM
  path is NIC-less; the serial channel is the only guest path).

## Live evidence (2026-12-13)

The guest-image workflow built both architectures in GitHub Actions run
49075888991. The arm64 artifact was booted on macOS arm64 through the VZ
helper after verifying its kernel SHA-256
`53a3e6a71ed2d5f8d8b76b0d293524ee3c22828d9afdbe0651fabb9e221b0b8f` and
rootfs SHA-256
`1eeda8ce136597d2bff7e35f0c96517bfeaeb9ffb9060de8c0a392434f161e0e`;
`vmicro status` PING answered and reported `running`.

Contract checks on that CI image: directory snapshot copy-in landed in
`/workspace`, and any other `--dst` was refused with exit 2. Exec of the
copied-in static workload exited 0 and returned captured stdout. A missing
path produced the guest-side `cannot exec argv[0]` and host exit 127; a
dotfile source was refused with exit 126. Guest exit 129 was clamped to 125,
matching the documented 0–125 guest range. Export-diff produced a tar with
the copied-in files. Stop completed in 109 ms with exit 0; subsequent status
was 129 (unknown instance), and the helper process was gone.

PID-1 `pids.max=256` is **live-verified**: console reported
`vmagent: pids.max=256 enforced`; a static probe made 400 fork attempts with
sleeping children and reported `fork ok=251 fail=149`. Forks failed with
EAGAIN at the cgroup limit.

The x86_64 artifact is CI-built but **not live-verified** because no x86_64
VZ host was available. The earlier spawn-to-PING (~0.2 s) and exec round-trip
(4 ms) observations belong to an earlier measured run; today's only new
timing measurement is stop at 109 ms.


### VZ project stop and disk flushing

On macOS, `project_flush` is true only after a bounded helper capabilities
handshake confirms schema version 1 and owner-generation support. The helper
also advertises `process_identity`, `disk_id`, and `intent`. Linux advertises
`project_flush` when the Firecracker provider is configured (`fc_bin` or
`VMICRO_FC_BIN`): its flush dials the record's sealed transport (vsock with
the CONNECT handshake) through the same admission gate as macOS — the
per-name lifecycle lock, record and live-process identity, and the caller's
generation/attempt/owner binding — then requires v2, FLUSH_ROOT (`0x20`) and workspace flush (`0x40`) before sending the flush. Use a rebuilt guest image; an old root-only agent is refused. Other platforms report false. A
stop without `--flush-guest` skips only
the flush; it still enforces identity and generation checks.
It validates the
record generation, requires the guest to advertise `FLUSH_ROOT` (feature
bit `0x20`), and sends the one-byte request `F`. A Linux agent replies with
`F` only after `syncfs` succeeds on the root filesystem. In Firecracker listener mode the workspace must also be separately mounted and synced before acknowledgement. This exchange has
a four-second host deadline. A failed or unsupported flush performs no
stop and leaves the runtime record intact. Stop still revalidates generation
independently before signaling. This does not shut down guest applications or flush other guest-mounted volumes.
