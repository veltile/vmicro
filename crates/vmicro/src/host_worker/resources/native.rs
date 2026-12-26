//! Independently held worker-side native sampling on Linux ARM64.
//! The worker independently authenticates the root installation, policy and
//! host namespace before constructing this scope. The root broker retains
//! the same ledger lock, and no descriptor originates from caller input.
use super::{Budget, Decision, Refusal};
use super::{
    CgroupText, HostSample, HostText, MAX_CGROUP_DEPTH, MAX_TEXT, ResourceCapacity, SampleClock,
    boot_id, sample_from_text,
};
use crate::Sha256State;
use crate::firecracker::CgroupSeal;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::io::Read as _;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::fs::MetadataExt as _;

const PROCFS: i128 = 0x9fa0;
const SYSFS: i128 = 0x6265_6572;
const CGROUP2: i128 = 0x6367_7270;
const EXT_FAMILY: i128 = 0xef53;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    device: u64,
    inode: u64,
    mount: u64,
}

fn identity(file: &File) -> Decision<Identity> {
    let metadata = file.metadata()?;
    let mut value = MaybeUninit::<libc::statx>::uninit();
    // SAFETY: held descriptor, static empty leaf, bounded statx output.
    let status = unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            value.as_mut_ptr(),
        )
    };
    if status != 0 {
        return Err(Refusal::UnknownHeadroom);
    }
    // SAFETY: successful statx initialized the output.
    let stat = unsafe { value.assume_init() };
    if stat.stx_mask & libc::STATX_MNT_ID == 0 || stat.stx_mnt_id == 0 || metadata.ino() == 0 {
        return Err(Refusal::UnknownHeadroom);
    }
    Ok(Identity {
        device: metadata.dev(),
        inode: metadata.ino(),
        mount: stat.stx_mnt_id,
    })
}

fn fs_type(file: &File) -> Decision<i128> {
    let mut value = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: held fd and correctly sized statfs output.
    if unsafe { libc::fstatfs(file.as_raw_fd(), value.as_mut_ptr()) } != 0 {
        return Err(Refusal::UnknownHeadroom);
    }
    // SAFETY: successful fstatfs initialized the output.
    let stat = unsafe { value.assume_init() };
    Ok(i128::from(stat.f_type))
}

fn root_credentials() -> Decision<()> {
    // SAFETY: native credential getters are read-only and accept no arguments.
    if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
        return Err(Refusal::Identity);
    }
    Ok(())
}

fn shape(file: &File, directory: bool) -> Decision<()> {
    let m = file.metadata()?;
    let kind = if directory { m.is_dir() } else { m.is_file() };
    if !kind || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(Refusal::Identity);
    }
    Ok(())
}

fn open_held(parent: &File, leaf: &CStr, directory: bool) -> Decision<File> {
    let bytes = leaf.to_bytes();
    if bytes.is_empty() || bytes.contains(&b'/') || bytes == b"." || (bytes == b".." && !directory)
    {
        return Err(Refusal::Invalid);
    }
    let flags = libc::O_RDONLY
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC
        | libc::O_NONBLOCK
        | if directory { libc::O_DIRECTORY } else { 0 };
    // SAFETY: live held parent, NUL-terminated single relative component;
    // read-only flags never create, truncate, write or follow a symlink.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), leaf.as_ptr(), flags) };
    if fd < 0 {
        return Err(Refusal::UnknownHeadroom);
    }
    // SAFETY: uniquely owned fd just returned by openat.
    let file = unsafe { File::from_raw_fd(fd) };
    shape(&file, directory)?;
    Ok(file)
}

fn walk(root: &File, parts: &[&CStr]) -> Decision<File> {
    let mut current = root.try_clone()?;
    for part in parts {
        if part.to_bytes() == b".." {
            return Err(Refusal::Invalid);
        }
        current = open_held(&current, part, true)?;
    }
    Ok(current)
}

fn same_mount(left: &File, right: &File) -> Decision<()> {
    let a = identity(left)?;
    let b = identity(right)?;
    if a.device != b.device || a.mount != b.mount {
        return Err(Refusal::Identity);
    }
    Ok(())
}

fn read_text(parent: &File, leaf: &CStr, expected_fs: i128) -> Decision<String> {
    let file = open_held(parent, leaf, false)?;
    same_mount(parent, &file)?;
    if fs_type(&file)? != expected_fs {
        return Err(Refusal::Identity);
    }
    let mut text = String::new();
    // Kernel pseudo-files report zero or implementation-specific size. Stop
    // after a fixed maximum and do not trust st_size as content length.
    (&file)
        .take((MAX_TEXT + 1) as u64)
        .read_to_string(&mut text)?;
    if text.is_empty() || text.len() > MAX_TEXT {
        return Err(Refusal::UnknownHeadroom);
    }
    let current = open_held(parent, leaf, false)?;
    if identity(&current)? != identity(&file)? {
        return Err(Refusal::Identity);
    }
    Ok(text)
}

fn verify_mount(text: &str, expected: Identity, target: &str, kind: &str) -> Decision<()> {
    let mut matching = 0;
    for line in text.lines() {
        let (left, right) = line.split_once(" - ").ok_or(Refusal::UnknownHeadroom)?;
        let left: Vec<_> = left.split_ascii_whitespace().collect();
        let right: Vec<_> = right.split_ascii_whitespace().collect();
        if left.len() < 6 || right.len() < 3 {
            return Err(Refusal::UnknownHeadroom);
        }
        let id = super::number(left[0])?;
        if id == expected.mount {
            if left[3] != "/" || left[4] != target || right[0] != kind {
                return Err(Refusal::Identity);
            }
            matching += 1;
        }
    }
    if matching != 1 {
        return Err(Refusal::Identity);
    }
    Ok(())
}

fn now(boot: [u8; 16]) -> Decision<SampleClock> {
    let mut value = MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: bounded writable timespec, fixed read-only boot clock.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, value.as_mut_ptr()) } != 0 {
        return Err(Refusal::UnknownHeadroom);
    }
    // SAFETY: successful clock query initialized timespec.
    let t = unsafe { value.assume_init() };
    let seconds = u64::try_from(t.tv_sec).map_err(|_| Refusal::UnknownHeadroom)?;
    let nanos = u64::try_from(t.tv_nsec).map_err(|_| Refusal::UnknownHeadroom)?;
    if nanos >= 1_000_000_000 {
        return Err(Refusal::UnknownHeadroom);
    }
    let monotonic_ns = seconds
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(nanos))
        .ok_or(Refusal::UnknownHeadroom)?;
    Ok(SampleClock { boot, monotonic_ns })
}

fn disk(store: &File) -> Decision<(u64, u64, u64)> {
    let mut value = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: held directory fd and bounded statvfs output. Query only.
    if unsafe { libc::fstatvfs(store.as_raw_fd(), value.as_mut_ptr()) } != 0 {
        return Err(Refusal::UnknownHeadroom);
    }
    // SAFETY: successful fstatvfs initialized result.
    let v = unsafe { value.assume_init() };
    if v.f_flag & libc::ST_RDONLY != 0
        || v.f_bavail > v.f_blocks
        || v.f_favail > v.f_files
        || v.f_frsize == 0
    {
        return Err(Refusal::UnknownHeadroom);
    }
    Ok((v.f_bavail, v.f_frsize, v.f_favail))
}

struct CgroupOwned {
    cpuset: String,
    cpu_max: String,
    memory_max: String,
    memory_high: String,
    memory_current: String,
}
impl CgroupOwned {
    fn read(file: &File) -> Decision<Self> {
        Ok(Self {
            cpuset: read_text(file, c"cpuset.cpus.effective", CGROUP2)?,
            cpu_max: read_text(file, c"cpu.max", CGROUP2)?,
            memory_max: read_text(file, c"memory.max", CGROUP2)?,
            memory_high: read_text(file, c"memory.high", CGROUP2)?,
            memory_current: read_text(file, c"memory.current", CGROUP2)?,
        })
    }
    fn borrowed(&self) -> CgroupText<'_> {
        CgroupText {
            cpuset: &self.cpuset,
            cpu_max: &self.cpu_max,
            memory_max: &self.memory_max,
            memory_high: &self.memory_high,
            memory_current: &self.memory_current,
        }
    }
}

/// All supplied fds remain borrowed. The caller must be the reviewed root
/// broker, not the user CLI, and must hold the native journal lock for this
/// object's entire lifetime. `cgroup_root` is the canonical cgroup-v2 mount and `chain` contains
/// every named nonroot ancestor down to the actual allocation cgroup, in order. The administrator must prove namespace identity and target cgroup
/// membership, not simply supply a path or this type as a permit. The store
/// fd must cover the same qualified filesystem as all VM disk allocations.
/// Native root broker-owned named ancestor; not an IPC type.
#[derive(Debug)]
struct CgroupAncestor<'a> {
    leaf: &'a CStr,
    directory: &'a File,
}

#[derive(Debug)]
struct HostResources<'a> {
    root: &'a File,
    cgroup_root: &'a File,
    chain: &'a [CgroupAncestor<'a>],
    store: &'a File,
    scope: [u8; 32],
}

struct Opened {
    proc_dir: File,
    boot_dir: File,
    cpu_dir: File,
    sys_dir: File,
    cgroup_root: File,
}

impl Opened {
    fn open(root: &File) -> Decision<Self> {
        let proc_dir = walk(root, &[c"proc"])?;
        let boot_dir = walk(&proc_dir, &[c"sys", c"kernel", c"random"])?;
        let sys_dir = walk(root, &[c"sys"])?;
        let cpu_dir = walk(&sys_dir, &[c"devices", c"system", c"cpu"])?;
        let cgroup_root = walk(&sys_dir, &[c"fs", c"cgroup"])?;
        same_mount(&proc_dir, &boot_dir)?;
        same_mount(&sys_dir, &cpu_dir)?;
        if fs_type(&proc_dir)? != PROCFS
            || fs_type(&sys_dir)? != SYSFS
            || fs_type(&cgroup_root)? != CGROUP2
        {
            return Err(Refusal::Identity);
        }
        let id = CString::new(std::process::id().to_string()).map_err(|_| Refusal::Identity)?;
        let self_proc = open_held(&proc_dir, &id, true)?;
        same_mount(&proc_dir, &self_proc)?;
        let mountinfo = read_text(&self_proc, c"mountinfo", PROCFS)?;
        verify_mount(&mountinfo, identity(&proc_dir)?, "/proc", "proc")?;
        verify_mount(&mountinfo, identity(&sys_dir)?, "/sys", "sysfs")?;
        verify_mount(
            &mountinfo,
            identity(&cgroup_root)?,
            "/sys/fs/cgroup",
            "cgroup2",
        )?;
        Ok(Self {
            proc_dir,
            boot_dir,
            cpu_dir,
            sys_dir,
            cgroup_root,
        })
    }
}

impl<'a> HostResources<'a> {
    fn new(
        root: &'a File,
        cgroup_root: &'a File,
        chain: &'a [CgroupAncestor<'a>],
        store: &'a File,
    ) -> Decision<Self> {
        root_credentials()?;
        shape(root, true)?;
        // This is the broker's own namespace root. The installation must
        // separately establish that it is the real host namespace.
        let named_root = File::open("/")?;
        if identity(root)? != identity(&named_root)? {
            return Err(Refusal::Identity);
        }
        shape(store, true)?;
        if chain.is_empty() || chain.len() > MAX_CGROUP_DEPTH || fs_type(store)? != EXT_FAMILY {
            return Err(Refusal::Identity);
        }
        let opened = Opened::open(root)?;
        let mut resource = Self {
            root,
            cgroup_root,
            chain,
            store,
            scope: [0; 32],
        };
        resource.scope = resource.scope_digest(&opened)?;
        Ok(resource)
    }

    fn scope_digest(&self, opened: &Opened) -> Decision<[u8; 32]> {
        root_credentials()?;
        let named_root = File::open("/")?;
        if identity(self.root)? != identity(&named_root)? {
            return Err(Refusal::Identity);
        }
        if identity(self.cgroup_root)? != identity(&opened.cgroup_root)? {
            return Err(Refusal::Identity);
        }
        let mut parent = self.cgroup_root;
        for ancestor in self.chain {
            let child = ancestor.directory;
            if ancestor.leaf.to_bytes() == b".." {
                return Err(Refusal::Invalid);
            }
            shape(child, true)?;
            if fs_type(child)? != CGROUP2 {
                return Err(Refusal::Identity);
            }
            same_mount(parent, child)?;
            let named = open_held(parent, ancestor.leaf, true)?;
            let actual_parent = open_held(child, c"..", true)?;
            if identity(&named)? != identity(child)?
                || identity(&actual_parent)? != identity(parent)?
            {
                return Err(Refusal::Identity);
            }
            parent = child;
        }
        shape(self.store, true)?;
        if fs_type(self.store)? != EXT_FAMILY {
            return Err(Refusal::Identity);
        }
        let mut hash = Sha256State::new();
        hash.update(b"veltile-host-resources-v3\0");
        hash.update(&(self.chain.len() as u64).to_le_bytes());
        for file in [
            self.root,
            &opened.proc_dir,
            &opened.boot_dir,
            &opened.sys_dir,
            &opened.cpu_dir,
            &opened.cgroup_root,
            self.store,
        ]
        .into_iter()
        .chain(self.chain.iter().map(|entry| entry.directory))
        {
            let i = identity(file)?;
            hash.update(&i.device.to_le_bytes());
            hash.update(&i.inode.to_le_bytes());
            hash.update(&i.mount.to_le_bytes());
        }
        for entry in self.chain {
            let name = entry.leaf.to_bytes();
            hash.update(&(name.len() as u64).to_le_bytes());
            hash.update(name);
        }
        Ok(hash.finish_bytes())
    }

    /// The administrator-enrolled resource scope is not a caller assertion.
    /// Reopen the exact native root/cgroup/store chain and compare the full
    /// previously held scope identity before an admission sample or dispatch.
    fn require_scope(&self, expected: [u8; 32]) -> Decision<()> {
        let opened = Opened::open(self.root)?;
        if expected == [0; 32] || expected != self.scope || self.scope_digest(&opened)? != expected
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }

    /// Require the actual allocation parent to be within the very filesystem
    /// sampled for headroom. Its complete held named custody is a separate
    /// broker responsibility and cannot be inferred from a mount match.
    fn require_store_mount(&self, allocation: &File) -> Decision<()> {
        if !allocation.metadata()?.is_dir() || fs_type(allocation)? != EXT_FAMILY {
            return Err(Refusal::Identity);
        }
        same_mount(self.store, allocation)
    }

    fn collect(&self) -> Decision<HostSample> {
        let opened = Opened::open(self.root)?;
        if self.scope_digest(&opened)? != self.scope {
            return Err(Refusal::Stale);
        }
        let start = now(boot_id(&read_text(&opened.boot_dir, c"boot_id", PROCFS)?)?)?;
        let meminfo = read_text(&opened.proc_dir, c"meminfo", PROCFS)?;
        let online = read_text(&opened.cpu_dir, c"online", SYSFS)?;
        let root_cpuset = read_text(self.cgroup_root, c"cpuset.cpus.effective", CGROUP2)?;
        let groups = self
            .chain
            .iter()
            .map(|group| CgroupOwned::read(group.directory))
            .collect::<Decision<Vec<_>>>()?;
        let ancestors = groups.iter().map(CgroupOwned::borrowed).collect::<Vec<_>>();
        let (disk_available_blocks, disk_fragment_size, disk_available_inodes) = disk(self.store)?;
        let reopened = Opened::open(self.root)?;
        if self.scope_digest(&reopened)? != self.scope {
            return Err(Refusal::Stale);
        }
        let finish = now(boot_id(&read_text(
            &reopened.boot_dir,
            c"boot_id",
            PROCFS,
        )?)?)?;
        sample_from_text(
            &HostText {
                meminfo: &meminfo,
                online: &online,
                root_cpuset: &root_cpuset,
                ancestors: &ancestors,
                disk_available_blocks,
                disk_fragment_size,
                disk_available_inodes,
            },
            start,
            finish,
            self.scope,
        )
    }

    /// Native capacity snapshot only. The ledger must also enforce its
    /// administrator logical quota and complete generation lifecycle rules.
    fn sample_and_check(&self, charged: Budget, floor: ResourceCapacity) -> Decision<HostSample> {
        let sample = self.collect()?;
        sample.require_capacity(now(sample.finished.boot)?, self.scope, charged, floor)?;
        Ok(sample)
    }

    /// Invoke under the very same held journal lock before and after a durable
    /// append, and immediately before a future provider effect. This rejects
    /// a boot/scope change and expired prior observation, then independently
    /// re-samples all physical/cgroup limits using the caller's complete
    /// current charged total (do not add the same reservation twice).
    /// A failed post-append observation retains charges; no rollback credit.
    fn revalidate(
        &self,
        previous: &HostSample,
        charged: Budget,
        floor: ResourceCapacity,
    ) -> Decision<HostSample> {
        let fresh = self.collect()?;
        let observed = now(fresh.finished.boot)?;
        previous.current(observed, self.scope)?;
        fresh.require_capacity(observed, self.scope, charged, floor)?;
        Ok(fresh)
    }
}

/// Independently opened fixed allocation parent, not a caller-selected
/// cgroup. Owns the descriptors across all short-lived `HostResources` borrows.
struct OwnedAllocation {
    root: File,
    cgroup: File,
    veltile: File,
    provider: File,
    store: File,
}
impl OwnedAllocation {
    fn open(store: File, expected: [u64; 3]) -> Decision<Self> {
        root_credentials()?;
        let root = File::open("/")?;
        let opened = Opened::open(&root)?;
        let cgroup = opened.cgroup_root;
        let veltile = open_held(&cgroup, c"veltile", true)?;
        let provider = open_held(&veltile, c"provider", true)?;
        let seal = identity(&provider)?;
        if [seal.device, seal.inode, seal.mount] != expected {
            return Err(Refusal::Identity);
        }
        let held = Self {
            root,
            cgroup,
            veltile,
            provider,
            store,
        };
        held.with_resources(|_| Ok(()))?;
        Ok(held)
    }
    fn with_resources<T>(
        &self,
        run: impl FnOnce(&HostResources<'_>) -> Decision<T>,
    ) -> Decision<T> {
        let ancestors = [
            CgroupAncestor {
                leaf: c"veltile",
                directory: &self.veltile,
            },
            CgroupAncestor {
                leaf: c"provider",
                directory: &self.provider,
            },
        ];
        let resources = HostResources::new(&self.root, &self.cgroup, &ancestors, &self.store)?;
        run(&resources)
    }
}

/// Worker-held independent allocation scope and its separately verified
/// enrolled peer. The original cgroup and root store remain held by the
/// authenticated worker authority, not arbitrary sender input.
pub(in crate::host_worker) struct WorkerResources {
    allocation: OwnedAllocation,
    expected_allocation: File,
    scope: [u8; 32],
    boot: [u8; 16],
}

impl std::fmt::Debug for WorkerResources {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkerResources")
            .finish_non_exhaustive()
    }
}

impl WorkerResources {
    pub(in crate::host_worker) fn open(
        store: File,
        cgroup_allocation: &File,
        expected: CgroupSeal,
        scope: [u8; 32],
        boot: &str,
    ) -> io::Result<Self> {
        let allocation =
            OwnedAllocation::open(store, [expected.device, expected.inode, expected.mount])?;
        let boot = boot_id(&format!("{boot}\n"))?;
        let held = Self {
            allocation,
            expected_allocation: cgroup_allocation.try_clone()?,
            scope,
            boot,
        };
        held.with_verified(|_| Ok(()))?;
        Ok(held)
    }

    fn with_verified<T>(
        &self,
        operation: impl FnOnce(&HostResources<'_>) -> Decision<T>,
    ) -> Decision<T> {
        if identity(&self.allocation.provider)? != identity(&self.expected_allocation)? {
            return Err(Refusal::Identity);
        }
        self.allocation.with_resources(|resources| {
            resources.require_scope(self.scope)?;
            self.require_current_boot(resources)?;
            let result = operation(resources)?;
            resources.require_scope(self.scope)?;
            self.require_current_boot(resources)?;
            if identity(&self.allocation.provider)? != identity(&self.expected_allocation)? {
                return Err(Refusal::Identity);
            }
            Ok(result)
        })
    }

    fn require_current_boot(&self, resources: &HostResources<'_>) -> Decision<()> {
        let opened = Opened::open(resources.root)?;
        let current = boot_id(&read_text(&opened.boot_dir, c"boot_id", PROCFS)?)?;
        if current != self.boot {
            return Err(Refusal::Stale);
        }
        Ok(())
    }

    /// Read-only fresh measurement of the complete charged ledger total plus
    /// authenticated administrator floor. The actual disk allocation must
    /// be the authenticated held engine directory on the sampled store mount.
    pub(in crate::host_worker) fn sample_and_check(
        &self,
        disk_allocation: &File,
        charged: Budget,
        floor: ResourceCapacity,
    ) -> io::Result<HostSample> {
        let sample = self.with_verified(|resources| {
            resources.require_store_mount(disk_allocation)?;
            let sample = resources.sample_and_check(charged, floor)?;
            resources.require_store_mount(disk_allocation)?;
            Ok(sample)
        })?;
        sample.current(now(self.boot)?, self.scope)?;
        Ok(sample)
    }

    /// Reject an expired previous observation and obtain a fresh sample
    /// immediately before the next privileged effect. Never subtract the
    /// same reservation twice from the logical ledger total, or credit it
    /// while an effect may have occurred.
    pub(in crate::host_worker) fn revalidate(
        &self,
        previous: &HostSample,
        disk_allocation: &File,
        charged: Budget,
        floor: ResourceCapacity,
    ) -> io::Result<HostSample> {
        let sample = self.with_verified(|resources| {
            resources.require_store_mount(disk_allocation)?;
            let sample = resources.revalidate(previous, charged, floor)?;
            resources.require_store_mount(disk_allocation)?;
            Ok(sample)
        })?;
        let observed = now(self.boot)?;
        previous.current(observed, self.scope)?;
        sample.current(observed, self.scope)?;
        Ok(sample)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Budget, CgroupSeal, File, HostSample, Identity, Refusal, ResourceCapacity, WorkerResources,
        io, verify_mount,
    };

    const ID: Identity = Identity {
        device: 1,
        inode: 2,
        mount: 77,
    };

    #[test]
    fn resource_mountinfo_requires_exact_mount_root_type_and_unique_id() {
        // Compile-only worker API witnesses; never open native files.
        let _: fn(File, &File, CgroupSeal, [u8; 32], &str) -> io::Result<WorkerResources> =
            WorkerResources::open;
        let _: fn(&WorkerResources, &File, Budget, ResourceCapacity) -> io::Result<HostSample> =
            WorkerResources::sample_and_check;
        let _: fn(
            &WorkerResources,
            &HostSample,
            &File,
            Budget,
            ResourceCapacity,
        ) -> io::Result<HostSample> = WorkerResources::revalidate;
        let row = "77 66 0:28 / /sys/fs/cgroup rw,nosuid,nodev - cgroup2 cgroup rw\n";
        assert!(verify_mount(row, ID, "/sys/fs/cgroup", "cgroup2").is_ok());
        for wrong in [
            "77 66 0:28 /delegated /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
            "77 66 0:28 / /elsewhere rw - cgroup2 cgroup rw\n",
            "77 66 0:28 / /sys/fs/cgroup rw - tmpfs tmpfs rw\n",
            "78 66 0:28 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
        ] {
            assert_eq!(
                verify_mount(wrong, ID, "/sys/fs/cgroup", "cgroup2"),
                Err(Refusal::Identity)
            );
        }
        assert_eq!(
            verify_mount(&format!("{row}{row}"), ID, "/sys/fs/cgroup", "cgroup2"),
            Err(Refusal::Identity)
        );
        assert_eq!(
            verify_mount("77 malformed\n", ID, "/sys/fs/cgroup", "cgroup2"),
            Err(Refusal::UnknownHeadroom)
        );
    }
}
