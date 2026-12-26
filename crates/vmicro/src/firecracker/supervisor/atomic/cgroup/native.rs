use super::{
    CgroupEnrollment, CgroupSeal, ProviderLimits, hold, line, number, parse_cpu, require_empty,
    require_leaf, scope_digest,
};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read as _};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt as _;

const CGROUP2: i128 = 0x6367_7270;
const PROCFS: i128 = 0x9fa0;
const SYSFS: i128 = 0x6265_6572;
const EXT_FAMILY: i128 = 0xef53;
const CONTROL_LIMIT: u64 = 4096;
const MOUNTINFO_LIMIT: u64 = 1024 * 1024;

fn identity(file: &File) -> io::Result<CgroupSeal> {
    let metadata = file.metadata()?;
    let mut value = MaybeUninit::<libc::statx>::uninit();
    let mask = libc::STATX_INO | libc::STATX_MNT_ID;
    // SAFETY: exact live held fd, empty static name, writable statx.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            mask,
            value.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful statx initialized output.
    let stat = unsafe { value.assume_init() };
    if stat.stx_mask & mask != mask
        || stat.stx_ino != metadata.ino()
        || libc::makedev(stat.stx_dev_major, stat.stx_dev_minor) != metadata.dev()
        || stat.stx_ino == 0
        || stat.stx_mnt_id == 0
    {
        return Err(hold("descriptor identity unavailable"));
    }
    Ok(CgroupSeal {
        device: metadata.dev(),
        inode: metadata.ino(),
        mount: stat.stx_mnt_id,
    })
}

fn kind(file: &File) -> io::Result<i128> {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: held fd, writable native statfs.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs returned initialized output.
    Ok(i128::from(unsafe { stat.assume_init() }.f_type))
}

fn shape(file: &File, directory: bool, root_owned: bool) -> io::Result<()> {
    let m = file.metadata()?;
    if (directory && !m.is_dir())
        || (!directory && !m.is_file())
        || (root_owned && m.uid() != 0)
        || m.mode() & 0o7022 != 0
    {
        return Err(hold("unowned or mutable named object"));
    }
    Ok(())
}

fn open_at(parent: &File, leaf: &CStr, directory: bool, root_owned: bool) -> io::Result<File> {
    let leaf_bytes = leaf.to_bytes();
    if leaf_bytes.is_empty()
        || leaf_bytes.contains(&b'/')
        || leaf_bytes == b"."
        || (leaf_bytes == b".." && !directory)
    {
        return Err(hold("invalid private path component"));
    }
    let flags = libc::O_RDONLY
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_CLOEXEC
        | if directory { libc::O_DIRECTORY } else { 0 };
    // SAFETY: held parent and one fixed relative NUL-terminated component.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), leaf.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat returned uniquely owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    shape(&file, directory, root_owned)?;
    Ok(file)
}

fn walk(root: &File, parts: &[&CStr]) -> io::Result<File> {
    let mut current = root.try_clone()?;
    for part in parts {
        if part.to_bytes() == b".." {
            return Err(hold("noncanonical path"));
        }
        current = open_at(&current, part, true, true)?;
    }
    Ok(current)
}

fn same_mount(left: &File, right: &File) -> io::Result<()> {
    let a = identity(left)?;
    let b = identity(right)?;
    if a.device != b.device || a.mount != b.mount {
        return Err(hold("mount changed"));
    }
    Ok(())
}

fn require_kind(file: &File, expected: i128) -> io::Result<()> {
    if kind(file)? != expected {
        return Err(hold("filesystem type changed"));
    }
    Ok(())
}

fn require_child(parent: &File, child: &File, name: &CStr) -> io::Result<()> {
    same_mount(parent, child)?;
    require_kind(parent, CGROUP2)?;
    require_kind(child, CGROUP2)?;
    let named = open_at(parent, name, true, true)?;
    let actual_parent = open_at(child, c"..", true, true)?;
    if identity(&named)? != identity(child)? || identity(&actual_parent)? != identity(parent)? {
        return Err(hold("named cgroup chain changed"));
    }
    Ok(())
}

fn read_text(
    parent: &File,
    name: &CStr,
    filesystem: i128,
    limit: u64,
    root_owned: bool,
) -> io::Result<String> {
    let file = open_at(parent, name, false, root_owned)?;
    same_mount(parent, &file)?;
    require_kind(&file, filesystem)?;
    let mut value = String::new();
    (&file).take(limit + 1).read_to_string(&mut value)?;
    if value.len() as u64 > limit {
        return Err(hold("control text exceeds bound"));
    }
    let named = open_at(parent, name, false, root_owned)?;
    if identity(&file)? != identity(&named)? {
        return Err(hold("named control changed"));
    }
    Ok(value)
}

fn verify_mount(
    mountinfo: &str,
    actual: CgroupSeal,
    target: &str,
    filesystem: &str,
) -> io::Result<()> {
    let mut found = 0;
    for line in mountinfo.lines() {
        let (left, right) = line
            .split_once(" - ")
            .ok_or_else(|| hold("mountinfo shape"))?;
        let left = left.split_ascii_whitespace().collect::<Vec<_>>();
        let right = right.split_ascii_whitespace().collect::<Vec<_>>();
        if left.len() < 6 || right.len() < 3 {
            return Err(hold("mountinfo fields"));
        }
        if number(left[0])? == actual.mount {
            if left[3] != "/" || left[4] != target || right[0] != filesystem {
                return Err(hold("noncanonical host mount"));
            }
            found += 1;
        }
    }
    if found != 1 {
        return Err(hold("host mount identity absent or ambiguous"));
    }
    Ok(())
}

#[derive(Debug)]
struct HostPaths {
    root: File,
    proc_dir: File,
    boot_dir: File,
    sys_dir: File,
    cpu_dir: File,
    cgroup_root: File,
    store: File,
}
impl HostPaths {
    fn open(store: &File) -> io::Result<Self> {
        // SAFETY: native root credential getters only.
        if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
            return Err(hold("requires enrolled root worker"));
        }
        let root = File::open("/")?;
        shape(&root, true, true)?;
        let proc_dir = walk(&root, &[c"proc"])?;
        let boot_dir = walk(&proc_dir, &[c"sys", c"kernel", c"random"])?;
        let sys_dir = walk(&root, &[c"sys"])?;
        let cpu_dir = walk(&sys_dir, &[c"devices", c"system", c"cpu"])?;
        let cgroup_root = walk(&sys_dir, &[c"fs", c"cgroup"])?;
        same_mount(&proc_dir, &boot_dir)?;
        same_mount(&sys_dir, &cpu_dir)?;
        require_kind(&proc_dir, PROCFS)?;
        require_kind(&sys_dir, SYSFS)?;
        require_kind(&cgroup_root, CGROUP2)?;
        let named_store = walk(&root, &[c"var", c"lib", c"veltile", c"host-v3"])?;
        shape(store, true, true)?;
        require_kind(store, EXT_FAMILY)?;
        if identity(&named_store)? != identity(store)? {
            return Err(hold("root store identity differs from enrolled descriptor"));
        }
        let paths = Self {
            root,
            proc_dir,
            boot_dir,
            sys_dir,
            cpu_dir,
            cgroup_root,
            store: store.try_clone()?,
        };
        paths.mounts()?;
        Ok(paths)
    }

    fn mounts(&self) -> io::Result<()> {
        let name = CString::new(std::process::id().to_string()).map_err(io::Error::other)?;
        let self_proc = open_at(&self.proc_dir, &name, true, true)?;
        same_mount(&self.proc_dir, &self_proc)?;
        let mountinfo = read_text(&self_proc, c"mountinfo", PROCFS, MOUNTINFO_LIMIT, true)?;
        verify_mount(&mountinfo, identity(&self.proc_dir)?, "/proc", "proc")?;
        verify_mount(&mountinfo, identity(&self.sys_dir)?, "/sys", "sysfs")?;
        verify_mount(
            &mountinfo,
            identity(&self.cgroup_root)?,
            "/sys/fs/cgroup",
            "cgroup2",
        )
    }

    fn identities(&self) -> io::Result<[CgroupSeal; 7]> {
        Ok([
            identity(&self.root)?,
            identity(&self.proc_dir)?,
            identity(&self.boot_dir)?,
            identity(&self.sys_dir)?,
            identity(&self.cpu_dir)?,
            identity(&self.cgroup_root)?,
            identity(&self.store)?,
        ])
    }
}

#[derive(Debug)]
pub(super) struct Opened {
    host: HostPaths,
    veltile: File,
    pub(super) allocation: File,
    management: File,
    pub(super) provider: File,
    pub(super) store: File,
}
impl Opened {
    pub(super) fn open(store: &File) -> io::Result<Self> {
        let host = HostPaths::open(store)?;
        let veltile = open_at(&host.cgroup_root, c"veltile", true, true)?;
        let allocation = open_at(&veltile, c"provider", true, true)?;
        let management = open_at(&veltile, c"management", true, true)?;
        let provider = open_at(&allocation, c"catalog", true, true)?;
        require_child(&host.cgroup_root, &veltile, c"veltile")?;
        require_child(&veltile, &allocation, c"provider")?;
        require_child(&veltile, &management, c"management")?;
        require_child(&allocation, &provider, c"catalog")?;
        Ok(Self {
            host,
            veltile,
            allocation,
            management,
            provider,
            store: store.try_clone()?,
        })
    }

    fn identities(&self) -> io::Result<[CgroupSeal; 11]> {
        let [
            root,
            proc_dir,
            boot_dir,
            sys_dir,
            cpu_dir,
            cgroup_root,
            store,
        ] = self.host.identities()?;
        Ok([
            root,
            proc_dir,
            boot_dir,
            sys_dir,
            cpu_dir,
            cgroup_root,
            store,
            identity(&self.veltile)?,
            identity(&self.allocation)?,
            identity(&self.management)?,
            identity(&self.provider)?,
        ])
    }

    pub(super) fn require_same(&self, current: &Self) -> io::Result<()> {
        if self.identities()? != current.identities()?
            || identity(&self.store)? != identity(&current.store)?
        {
            return Err(hold("retained named chain changed"));
        }
        Ok(())
    }

    pub(super) fn require_enrollment(&self, expected: &CgroupEnrollment) -> io::Result<()> {
        let [
            root,
            proc_dir,
            boot_dir,
            sys_dir,
            cpu_dir,
            cgroup_root,
            store,
            veltile,
            allocation,
            management,
            provider,
        ] = self.identities()?;
        let boot = read_text(&self.host.boot_dir, c"boot_id", PROCFS, CONTROL_LIMIT, true)?;
        if line(&boot)? != expected.boot_id
            || allocation != expected.allocation_cgroup_seal
            || management != expected.management_cgroup_seal
            || provider != expected.provider_cgroup_seal
            || scope_digest([
                root,
                proc_dir,
                boot_dir,
                sys_dir,
                cpu_dir,
                cgroup_root,
                store,
                veltile,
                allocation,
            ]) != expected.resource_scope_sha256
        {
            return Err(hold("root enrolled resource scope differs"));
        }
        Ok(())
    }

    fn control(&self, name: &CStr) -> io::Result<String> {
        read_text(&self.provider, name, CGROUP2, CONTROL_LIMIT, true)
    }

    pub(super) fn limits(&self) -> io::Result<ProviderLimits> {
        let (cpu_quota_micros, cpu_period_micros) = parse_cpu(&self.control(c"cpu.max")?)?;
        let value = ProviderLimits {
            cpu_quota_micros,
            cpu_period_micros,
            memory_max_bytes: number(line(&self.control(c"memory.max")?)?)?,
            memory_high_bytes: number(line(&self.control(c"memory.high")?)?)?,
            memory_swap_max_bytes: number(line(&self.control(c"memory.swap.max")?)?)?,
            pids_max: number(line(&self.control(c"pids.max")?)?)?,
            cpuset_cpus_effective: line(&self.control(c"cpuset.cpus.effective")?)?.into(),
        };
        value.validate()?;
        Ok(value)
    }

    pub(super) fn require_leaf(&self) -> io::Result<()> {
        if self.control(c"cgroup.type")? != "domain\n" {
            return Err(hold("provider type is not domain"));
        }
        require_leaf(&self.control(c"cgroup.stat")?)
    }

    pub(super) fn require_empty(&self) -> io::Result<()> {
        require_empty(
            &self.control(c"cgroup.procs")?,
            &self.control(c"cgroup.threads")?,
            &self.control(c"cgroup.events")?,
            &self.control(c"pids.current")?,
        )
    }

    pub(super) fn verify_process_path(&self, pid: u32, expected: &str) -> io::Result<()> {
        if pid < 2 {
            return Err(hold("invalid observed child PID"));
        }
        let leaf = CString::new(pid.to_string()).map_err(io::Error::other)?;
        let proc = open_at(&self.host.proc_dir, &leaf, true, false)?;
        same_mount(&self.host.proc_dir, &proc)?;
        let membership = read_text(&proc, c"cgroup", PROCFS, CONTROL_LIMIT, false)?;
        let current = open_at(&self.host.proc_dir, &leaf, true, false)?;
        if identity(&proc)? != identity(&current)? || membership != format!("0::/{expected}\n") {
            return Err(hold("exact held child cgroup membership differs"));
        }
        Ok(())
    }
    pub(super) fn verify_membership(&self, pid: u32, expected: &str) -> io::Result<()> {
        self.verify_process_path(pid, expected)?;
        if self.control(c"cgroup.procs")? != format!("{pid}\n") {
            return Err(hold("exact held child cgroup population differs"));
        }
        self.verify_process_path(pid, expected)
    }
}
