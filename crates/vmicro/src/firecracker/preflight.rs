//! Read-only Firecracker host admission. Routine unavailable prerequisites
//! must be refused before committing an attempt or reserving its CID.

use super::{FirecrackerLayout, WorkspaceOwnership, compare_provider_versions};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const REVIEWED_VENDOR_VERSION: &str = "1.19.0";
const VERSION_TIMEOUT: Duration = Duration::from_secs(3);
const OUTPUT_LIMIT: usize = 16 * 1024;

type DigestFn<'a> = dyn Fn(&Path) -> Result<String, String> + 'a;

#[derive(Debug, PartialEq, Eq)]
struct ExecutableIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mode: u32,
    uid: u32,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn tool_identity(meta: &Metadata) -> Result<ExecutableIdentity, String> {
    let uid = super::caller_euid();
    if !meta.is_file()
        || meta.nlink() == 0
        || (meta.uid() != 0 && meta.uid() != uid)
        || meta.mode() & 0o6022 != 0
        || meta.mode() & 0o111 == 0
    {
        return Err("unsafe Firecracker executable custody".into());
    }
    Ok(ExecutableIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.size(),
        mode: meta.mode(),
        uid: meta.uid(),
        modified: (meta.mtime(), meta.mtime_nsec()),
        changed: (meta.ctime(), meta.ctime_nsec()),
    })
}
fn open_tool(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("cannot hold executable {}: {error}", path.display()))
}

/// Exact root enrollment file incarnation, not merely matching bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EnrolledToolSeal {
    pub device: u64,
    pub inode: u64,
    pub mount: u64,
    pub birth_seconds: i64,
    pub birth_nanos: u32,
}
fn enrolled_seal(file: &File) -> Result<EnrolledToolSeal, String> {
    let meta = file.metadata().map_err(|error| error.to_string())?;
    let mut raw = std::mem::MaybeUninit::<libc::statx>::uninit();
    let mask = libc::STATX_BTIME | libc::STATX_MNT_ID | libc::STATX_INO;
    // SAFETY: retained fd and valid writable statx buffer.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            mask,
            raw.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error().to_string());
    }
    // SAFETY: successful statx initialized the requested fields.
    let raw = unsafe { raw.assume_init() };
    if raw.stx_mask & mask != mask
        || raw.stx_ino != meta.ino()
        || libc::makedev(raw.stx_dev_major, raw.stx_dev_minor) != meta.dev()
        || raw.stx_mnt_id == 0
        || raw.stx_btime.tv_sec <= 0
        || raw.stx_btime.tv_nsec >= 1_000_000_000
        || meta.ino() == 0
    {
        return Err("HOLD: enrolled tool incarnation unavailable".into());
    }
    Ok(EnrolledToolSeal {
        device: meta.dev(),
        inode: meta.ino(),
        mount: raw.stx_mnt_id,
        birth_seconds: raw.stx_btime.tv_sec,
        birth_nanos: raw.stx_btime.tv_nsec,
    })
}

#[derive(Debug)]
struct HeldToolDir {
    path: PathBuf,
    file: File,
    seal: EnrolledToolSeal,
}
fn root_tool_dir(file: &File) -> Result<EnrolledToolSeal, String> {
    let meta = file.metadata().map_err(|error| error.to_string())?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o7022 != 0 {
        return Err("HOLD: enrolled tool ancestor not root-controlled".into());
    }
    no_directory_acl(file)?;
    enrolled_seal(file)
}
impl HeldToolDir {
    fn open(path: &Path) -> Result<Self, String> {
        let file = open_directory(path).map_err(|error| error.to_string())?;
        let seal = root_tool_dir(&file)?;
        Ok(Self {
            path: path.into(),
            file,
            seal,
        })
    }
    fn verify(&self) -> Result<(), String> {
        let named = open_directory(&self.path).map_err(|error| error.to_string())?;
        if root_tool_dir(&self.file)? != self.seal || root_tool_dir(&named)? != self.seal {
            return Err("HOLD: enrolled tool ancestor changed".into());
        }
        Ok(())
    }
}

#[derive(Debug)]
struct EnrolledCustody {
    seal: EnrolledToolSeal,
    ancestors: Vec<HeldToolDir>,
}

#[derive(Debug)]
struct PinnedTool {
    path: PathBuf,
    file: File,
    identity: ExecutableIdentity,
    digest: String,
    enrolled: Option<EnrolledCustody>,
}
impl PinnedTool {
    fn open(path: &Path, digest: &DigestFn<'_>) -> Result<Self, String> {
        let path = path.canonicalize().map_err(|error| error.to_string())?;
        let file = open_tool(&path)?;
        let identity = tool_identity(&file.metadata().map_err(|error| error.to_string())?)?;
        let value = digest(&path)?;
        let tool = Self {
            path,
            file,
            identity,
            digest: value,
            enrolled: None,
        };
        tool.verify(digest)?;
        Ok(tool)
    }
    fn open_enrolled(
        path: &Path,
        seal: EnrolledToolSeal,
        digest: &DigestFn<'_>,
    ) -> Result<Self, String> {
        if path.canonicalize().map_err(|error| error.to_string())? != path {
            return Err("HOLD: enrolled executable must be its exact fixed name".into());
        }
        let ancestors = path
            .ancestors()
            .skip(1)
            .map(HeldToolDir::open)
            .collect::<Result<Vec<_>, _>>()?;
        let mut tool = Self::open(path, digest)?;
        tool.enrolled = Some(EnrolledCustody { seal, ancestors });
        tool.verify(digest)?;
        Ok(tool)
    }
    fn require_external_pin(&self, variable: &str) -> Result<(), String> {
        let expected = std::env::var(variable)
            .map_err(|_| format!("required Firecracker tool pin {variable} is missing"))?;
        require_digest_pin(&self.digest, &expected).map_err(|error| format!("{variable}: {error}"))
    }
    fn verify_named(&self) -> Result<(), String> {
        let held = self.file.metadata().map_err(|error| error.to_string())?;
        let named = open_tool(&self.path)?;
        if let Some(custody) = &self.enrolled {
            for ancestor in &custody.ancestors {
                ancestor.verify()?;
            }
            if enrolled_seal(&self.file)? != custody.seal || enrolled_seal(&named)? != custody.seal
            {
                return Err("HOLD: enrolled executable incarnation changed".into());
            }
        }
        let named = named.metadata().map_err(|error| error.to_string())?;
        if tool_identity(&held)? != self.identity || tool_identity(&named)? != self.identity {
            return Err(format!(
                "Firecracker executable identity changed: {}",
                self.path.display()
            ));
        }
        Ok(())
    }
    fn verify(&self, digest: &DigestFn<'_>) -> Result<(), String> {
        self.verify_named()?;
        if digest(&self.path)? != self.digest {
            return Err(format!(
                "Firecracker executable bytes changed: {}",
                self.path.display()
            ));
        }
        self.verify_named()
    }
    fn version(&self, digest: &DigestFn<'_>) -> Result<String, String> {
        self.verify(digest)?;
        let mut command = Command::new(&self.path);
        command.arg("--version");
        let raw = capture_owned_tool(&mut command, VERSION_TIMEOUT)
            .map_err(|error| format!("cannot probe {} version: {error}", self.path.display()))?;
        self.verify(digest)?;
        let text = std::str::from_utf8(&raw).map_err(|error| error.to_string())?;
        super::parse_version_output(text)
            .ok_or_else(|| "cannot parse pinned provider version".into())
    }
}

/// These are configured native tools, not a provider identity. A later
/// effect still verifies the same direct child, same stream, and boot journal.
#[derive(Debug)]
pub(crate) struct LaunchPreflight {
    state: PathBuf,
    layout: FirecrackerLayout,
    host: HostPreflight,
}

/// Exact read-only host witness, deliberately independent of a future
/// project state path or an individual VM attempt.
#[derive(Debug)]
pub(crate) struct HostPreflight {
    firecracker: PinnedTool,
    jailer: PinnedTool,
    mkfs: PinnedTool,
    uid: u32,
    gid: u32,
    ownership: WorkspaceOwnership,
    provider_version: String,
    jailer_version: String,
}

/// Read-only paths supplied by the runner before any launch reservation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PreflightPaths<'a> {
    pub state: &'a Path,
    pub firecracker: &'a Path,
    pub jailer: &'a Path,
    pub mkfs: &'a Path,
}

/// Explicit tool paths only; host qualification must not create or
/// require the future per-project state root.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HostPaths<'a> {
    pub firecracker: &'a Path,
    pub jailer: &'a Path,
    pub mkfs: &'a Path,
}

fn require_digest_pin(actual: &str, expected: &str) -> Result<(), String> {
    if expected.len() != 64
        || expected.bytes().all(|b| b == b'0')
        || !expected
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || actual.strip_prefix("sha256:") != Some(expected)
    {
        return Err("exact lowercase SHA-256 tool pin does not match".into());
    }
    Ok(())
}

fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn verify_state_filesystem(path: &Path) -> Result<(), String> {
    let (file, observed) = match open_directory(path) {
        Ok(file) => (file, path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or("missing Firecracker state parent")?;
            (
                open_directory(parent).map_err(|error| error.to_string())?,
                parent,
            )
        }
        Err(error) => return Err(error.to_string()),
    };
    if observed.canonicalize().map_err(|e| e.to_string())? != observed {
        return Err("Firecracker state path has a noncanonical ancestor".into());
    }
    let meta = file.metadata().map_err(|error| error.to_string())?;
    if !meta.is_dir() || meta.uid() != super::caller_euid() || meta.mode() & 0o7777 != 0o700 {
        return Err("Firecracker state must be a private owner-controlled directory".into());
    }
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: file descriptor is held, statfs buffer writable.
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    // SAFETY: fstatfs succeeded and initialized the result.
    if i128::from(unsafe { info.assume_init() }.f_type) != 0xef53 {
        return Err("Firecracker state requires a local ext-family filesystem".into());
    }
    no_directory_acl(&file)
}

fn no_directory_acl(file: &File) -> Result<(), String> {
    for name in [c"system.posix_acl_access", c"system.posix_acl_default"] {
        // SAFETY: valid held fd and NUL-terminated attribute, size query only.
        let length =
            unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) };
        if length >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA) {
            return Err("Firecracker state ACL custody is unverified".into());
        }
    }
    Ok(())
}

fn mount_identity(file: &File) -> Result<(u64, u64), String> {
    let mut info = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: held fd, empty-path metadata query, writable statx buffer.
    let status = unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID,
            info.as_mut_ptr(),
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    // SAFETY: successful statx initializes the requested fields.
    let info = unsafe { info.assume_init() };
    if info.stx_mask & libc::STATX_MNT_ID == 0 || info.stx_mnt_id == 0 {
        return Err("Firecracker state mount identity is unavailable".into());
    }
    Ok((
        libc::makedev(info.stx_dev_major, info.stx_dev_minor),
        info.stx_mnt_id,
    ))
}

/// Existing provider namespace must be an owner-controlled same-mount
/// directory, not a symlink/bind or foreign filesystem. A missing name
/// remains a read-only observation; never adopt the target of an alias.
fn verify_jail_namespace(state: &Path, layout: &FirecrackerLayout) -> Result<(), String> {
    let root = match open_directory(state) {
        Ok(root) => root,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    };
    let parent = layout
        .attempt_dir
        .parent()
        .ok_or("missing jail namespace")?;
    let held = match open_directory(parent) {
        Ok(held) => held,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    };
    let meta = held.metadata().map_err(|error| error.to_string())?;
    if !meta.is_dir()
        || meta.uid() != super::caller_euid()
        || meta.mode() & 0o6022 != 0
        || mount_identity(&root)? != mount_identity(&held)?
        || parent.canonicalize().map_err(|e| e.to_string())? != parent
    {
        return Err("Firecracker jail namespace custody is unverified".into());
    }
    no_directory_acl(&held)
}

fn host_requirements(uid: u32, gid: u32) -> Result<WorkspaceOwnership, String> {
    if uid == 0 || gid == 0 {
        return Err("Firecracker jailed VMM must use a non-root UID and GID".into());
    }
    let euid = super::caller_euid();
    let capabilities = super::effective_capabilities();
    // The actual jailer changes ownership/credentials, constructs devices,
    // enters a mount namespace and chroots. Root in a restricted container
    // is not exempt from the effective kernel capability check.
    require_jailer_capabilities(capabilities)?;
    // The held provider must re-read /proc/<pid>/root and executable
    // even after the configured credential drop. Without the necessary
    // ptrace privilege, do not claim an attempt that cannot be attested.
    if euid != uid && !super::capability_bit_set(capabilities, 19 /* CAP_SYS_PTRACE */) {
        return Err(
            "firecracker_jail_privilege_required: SYS_PTRACE for exact cross-UID peer proof".into(),
        );
    }
    super::jail_privilege_decision(euid, capabilities, uid)?;
    let ownership =
        super::workspace_ownership_decision(super::can_chown(euid, capabilities), euid, uid)
            .map_err(str::to_string)?;
    super::kvm_available().map_err(|error| format!("firecracker_kvm_unavailable: {error}"))?;
    super::held_peer::probe_kernel_peer_identity()
        .map_err(|error| format!("firecracker_pidfs_unavailable: {error}"))?;
    Ok(ownership)
}

fn require_jailer_capabilities(capabilities: Option<u64>) -> Result<(), String> {
    const REQUIRED: &[u32] = &[
        super::CAP_CHOWN,
        super::CAP_SETUID,
        super::CAP_SETGID,
        super::CAP_SYS_CHROOT,
        21, /* CAP_SYS_ADMIN */
        27, /* CAP_MKNOD */
    ];
    if REQUIRED
        .iter()
        .any(|bit| !super::capability_bit_set(capabilities, *bit))
    {
        return Err("firecracker_jail_privilege_required: effective CHOWN, SETUID, SETGID, SYS_CHROOT, SYS_ADMIN and MKNOD are required".into());
    }
    Ok(())
}

fn verify_reviewed_versions(
    actual: &str,
    jailer: &str,
    expected: Option<&str>,
) -> Result<(), String> {
    if expected.is_some_and(|version| version != REVIEWED_VENDOR_VERSION) {
        return Err("configured Firecracker version is not the reviewed direct-child ABI".into());
    }
    compare_provider_versions(actual, jailer, Some(REVIEWED_VENDOR_VERSION))
}

/// No state root/lock/cache/jail creation, CID assignment, or provider
/// launch. Capture exact tool identities and a real kernel prerequisite
/// observation before returning a preflight witness.
pub(crate) fn preflight_launch(
    paths: PreflightPaths<'_>,
    jail_id: &str,
    uid: u32,
    gid: u32,
    digest: &DigestFn<'_>,
) -> Result<LaunchPreflight, String> {
    let host = preflight_host(
        HostPaths {
            firecracker: paths.firecracker,
            jailer: paths.jailer,
            mkfs: paths.mkfs,
        },
        uid,
        gid,
        digest,
    )?;
    finish_launch(paths.state, jail_id, host)
}

fn finish_launch(
    state: &Path,
    jail_id: &str,
    host: HostPreflight,
) -> Result<LaunchPreflight, String> {
    let layout = super::firecracker_layout(state, "firecracker", jail_id)?;
    super::refuse_existing_jail(&layout.attempt_dir)?;
    verify_state_filesystem(state)?;
    verify_jail_namespace(state, &layout)?;
    Ok(LaunchPreflight {
        state: state.into(),
        layout,
        host,
    })
}

/// Exact administrator-enrolled tool pins. They are not an authorization
/// to launch; the private root worker still requires a verified dispatch.
#[derive(Debug)]
pub(crate) struct EnrolledPins<'a> {
    pub firecracker: &'a str,
    pub jailer: &'a str,
    pub mkfs: &'a str,
    pub version: &'a str,
    pub seals: &'a [EnrolledToolSeal; 3],
    pub uid: u32,
    pub gid: u32,
}

/// Worker-only real host preflight, with no PATH, caller env or CLI pin.
pub(crate) fn preflight_enrolled_launch(
    paths: PreflightPaths<'_>,
    jail_id: &str,
    pins: &EnrolledPins<'_>,
    digest: &DigestFn<'_>,
) -> Result<LaunchPreflight, String> {
    let (uid, gid) = (pins.uid, pins.gid);
    for (path, fixed) in [
        (paths.firecracker, "/usr/libexec/veltile/firecracker"),
        (paths.jailer, "/usr/libexec/veltile/jailer"),
        (paths.mkfs, "/usr/libexec/veltile/mkfs.ext4"),
    ] {
        if path != Path::new(fixed) || path.canonicalize().map_err(|e| e.to_string())? != path {
            return Err("worker tool path must be an absolute canonical enrolled object".into());
        }
    }
    let firecracker = PinnedTool::open_enrolled(paths.firecracker, pins.seals[0], digest)?;
    let jailer = PinnedTool::open_enrolled(paths.jailer, pins.seals[1], digest)?;
    let mkfs = PinnedTool::open_enrolled(paths.mkfs, pins.seals[2], digest)?;
    require_digest_pin(&firecracker.digest, pins.firecracker)?;
    require_digest_pin(&jailer.digest, pins.jailer)?;
    require_digest_pin(&mkfs.digest, pins.mkfs)?;
    if super::exec_file_name(&firecracker.path).map_err(str::to_string)? != "firecracker" {
        return Err("worker provider basename is not the reviewed firecracker".into());
    }
    let ownership = host_requirements(uid, gid)?;
    let provider_version = firecracker.version(digest)?;
    let jailer_version = jailer.version(digest)?;
    verify_reviewed_versions(&provider_version, &jailer_version, Some(pins.version))?;
    finish_launch(
        paths.state,
        jail_id,
        HostPreflight {
            firecracker,
            jailer,
            mkfs,
            uid,
            gid,
            ownership,
            provider_version,
            jailer_version,
        },
    )
}

/// Check exact tools, reviewed vendor versions, privileges, KVM API and
/// same-stream PIDFD mechanism without consulting project state.
pub(crate) fn preflight_host(
    paths: HostPaths<'_>,
    uid: u32,
    gid: u32,
    digest: &DigestFn<'_>,
) -> Result<HostPreflight, String> {
    let tools = super::resolve_launch_tools(
        paths.firecracker,
        paths.jailer,
        paths.mkfs,
        super::resolve_executable,
    )?;
    let configured_name = super::exec_file_name(&tools.firecracker).map_err(str::to_string)?;
    let firecracker = PinnedTool::open(&tools.firecracker, digest)?;
    let jailer = PinnedTool::open(&tools.jailer, digest)?;
    let mkfs = PinnedTool::open(&tools.mkfs, digest)?;
    firecracker.require_external_pin("VMICRO_FC_SHA256")?;
    jailer.require_external_pin("VMICRO_FC_JAILER_SHA256")?;
    mkfs.require_external_pin("VMICRO_FC_MKFS_SHA256")?;
    let exec = super::exec_file_name(&firecracker.path).map_err(str::to_string)?;
    if exec != configured_name || exec != "firecracker" {
        return Err(
            "pinned Firecracker must use the canonical reviewed jail basename 'firecracker'".into(),
        );
    }
    let ownership = host_requirements(uid, gid)?;
    let provider_version = firecracker.version(digest)?;
    let jailer_version = jailer.version(digest)?;
    let expected = std::env::var("VMICRO_FC_VERSION").ok();
    verify_reviewed_versions(&provider_version, &jailer_version, expected.as_deref())?;
    Ok(HostPreflight {
        firecracker,
        jailer,
        mkfs,
        uid,
        gid,
        ownership,
        provider_version,
        jailer_version,
    })
}

impl LaunchPreflight {
    pub(crate) fn verify_provider_extent(
        &self,
        expected: u64,
        digest: &DigestFn<'_>,
    ) -> Result<(), String> {
        self.host.firecracker.verify(digest)?;
        if self
            .host
            .firecracker
            .file
            .metadata()
            .map_err(|error| error.to_string())?
            .len()
            != expected
        {
            return Err("HOLD: held Firecracker extent differs from root enrollment".into());
        }
        Ok(())
    }
    pub(crate) fn revalidate(&self, digest: &DigestFn<'_>) -> Result<(), String> {
        verify_state_filesystem(&self.state)?;
        verify_jail_namespace(&self.state, &self.layout)?;
        self.host.revalidate(digest)?;
        super::refuse_existing_jail(&self.layout.attempt_dir)
    }
    pub(crate) fn check_bundle(&self, kernel: &Path, rootfs: &Path) -> Result<(), String> {
        for (what, file) in [("kernel", kernel), ("rootfs", rootfs)] {
            let file_handle = open_tool(file)?;
            if !file_handle
                .metadata()
                .map_err(|error| error.to_string())?
                .is_file()
            {
                return Err(format!("required pinned {what} is not a regular file"));
            }
            super::bundle_readable_by(file, self.host.uid, self.host.gid, what)?;
        }
        Ok(())
    }
    /// An observation, not runtime authorization. The actual effect must
    /// re-run this preflight and verify the held launch/ownership chain.
    pub(crate) fn diagnostic(&self) -> serde_json::Value {
        let mut report = self.host.diagnostic();
        report["state_filesystem"] = "ext_family_private".into();
        report
    }

    /// Recheck the formatter immediately before formatting the new disk.
    pub(super) fn verify_formatter(&self, digest: &DigestFn<'_>) -> Result<(), String> {
        self.host.mkfs.verify(digest)
    }
    /// Actual jailer/Firecracker tool custody immediately before launch.
    pub(super) fn verify_provider_tools(&self, digest: &DigestFn<'_>) -> Result<(), String> {
        self.host.firecracker.verify(digest)?;
        self.host.jailer.verify(digest)
    }
    /// Return the actual enrolled immutable jailer descriptor, not a
    /// pathname or diagnostic pin. Even execveat is refused for dynamic
    /// executable content or a hash differing from the held raw bytes.
    pub(super) fn held_static_jailer(&self, digest: &DigestFn<'_>) -> Result<&File, String> {
        let tool = &self.host.jailer;
        if tool.enrolled.is_none() {
            return Err("HOLD: native launcher requires enrolled jailer".into());
        }
        tool.verify(digest)?;
        let held_path = PathBuf::from(format!("/proc/self/fd/{}", tool.file.as_raw_fd()));
        if digest(&held_path)? != tool.digest {
            return Err("HOLD: held jailer bytes differ from enrollment".into());
        }
        super::supervisor::verify_static_aarch64(&tool.file).map_err(|error| error.to_string())?;
        tool.verify(digest)?;
        Ok(&tool.file)
    }

    pub(super) fn provider_digest(&self) -> &str {
        &self.host.firecracker.digest
    }

    pub(super) fn state(&self) -> &Path {
        &self.state
    }
    pub(super) fn firecracker(&self) -> &Path {
        &self.host.firecracker.path
    }
    pub(super) fn jailer(&self) -> &Path {
        &self.host.jailer.path
    }
    pub(super) fn mkfs(&self) -> &Path {
        &self.host.mkfs.path
    }
    pub(super) const fn layout(&self) -> &FirecrackerLayout {
        &self.layout
    }
    pub(super) const fn identity(&self) -> (u32, u32) {
        (self.host.uid, self.host.gid)
    }
    pub(super) const fn ownership(&self) -> WorkspaceOwnership {
        self.host.ownership
    }
    pub(super) fn provider_version(&self) -> &str {
        &self.host.provider_version
    }
    pub(super) fn jailer_version(&self) -> &str {
        &self.host.jailer_version
    }
}

impl HostPreflight {
    fn revalidate(&self, digest: &DigestFn<'_>) -> Result<(), String> {
        if host_requirements(self.uid, self.gid)? != self.ownership {
            return Err("Firecracker host ownership preflight changed".into());
        }
        for tool in [&self.firecracker, &self.jailer, &self.mkfs] {
            tool.verify(digest)?;
        }
        Ok(())
    }

    pub(crate) fn diagnostic(&self) -> serde_json::Value {
        serde_json::json!({
            "provider": {
                "firecracker_version": self.provider_version,
                "jailer_version": self.jailer_version,
                "firecracker_sha256": self.firecracker.digest,
                "jailer_sha256": self.jailer.digest,
                "mkfs_sha256": self.mkfs.digest,
            },
            "kernel": {
                "arch": std::env::consts::ARCH,
                "kvm_api": 12,
                "pidfs": true,
                "so_peerpidfd": true
            },
            "jailer_uid": self.uid,
            "jailer_gid": self.gid,
        })
    }
}

fn query_pidfd(child: &Child) -> io::Result<OwnedFd> {
    // SAFETY: child is ours, has not been reaped, and no other thread waits
    // for it. No PID reuse can occur before this child is reaped.
    let result = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0_u32) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = i32::try_from(result).map_err(io::Error::other)?;
    // SAFETY: successful pidfd_open returns an owned fd.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    super::held_peer::require_pidfs(&fd)?;
    Ok(fd)
}

/// Bounded native vendor version query or fresh owned workspace formatter.
/// On failure only the exact, unreaped tool child may be cancelled; no
/// provider launch or numeric-PID signal path is used here.
pub(super) fn capture_owned_tool(command: &mut Command, budget: Duration) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + budget;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let held = query_pidfd(&child)?;
    let output = read_query(&mut child, deadline);
    if output.is_err() && matches!(child.try_wait(), Ok(None)) {
        // SAFETY: exact held PIDFD for our disposable tool child.
        let _ = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                held.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            )
        };
        let end = Instant::now() + Duration::from_millis(100);
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    output
}
fn read_query(child: &mut Child, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut pipe = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing version query pipe"))?;
    // SAFETY: held pipe descriptor, fcntl cannot take ownership.
    let flags = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: held pipe; preserving flags and adding nonblocking reads.
    if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut raw = Vec::new();
    let mut buffer = [0_u8; 4096];
    let mut eof = false;
    while Instant::now() < deadline {
        let status = child.try_wait()?;
        if status.is_some_and(|status| !status.success()) {
            return Err(io::Error::other("version query returned failure"));
        }
        if eof && status.is_some() {
            return Ok(raw);
        }
        if !eof {
            match pipe.read(&mut buffer) {
                Ok(0) => eof = true,
                Ok(n) if raw.len() + n <= OUTPUT_LIMIT => {
                    raw.extend_from_slice(&buffer[..n]);
                    continue;
                }
                Ok(_) => return Err(io::Error::other("version query output exceeds bound")),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Err(io::ErrorKind::TimedOut.into())
}

#[cfg(test)]
#[path = "preflight/tests.rs"]
mod tests;
