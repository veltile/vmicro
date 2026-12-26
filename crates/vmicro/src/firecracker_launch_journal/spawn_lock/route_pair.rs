//! Private, separately enrolled route boot reservation. Not a provider launch.
#![allow(dead_code, reason = "No production coordinator enrollment yet")]
#![allow(clippy::redundant_pub_crate, reason = "Private binary module")]
use super::{Identity, hold, no_acl, open_private_child, private_directory, read_private_lock};
use crate::firecracker_launch_journal::{component, publish_record, read_record, require_absent};
use serde::Serialize;
use std::{
    ffi::{CStr, CString},
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
};

#[cfg(test)]
use {super::try_lock, std::time::Duration};

const SOURCE: &CStr = c"source-intent-v2.json";
const DESTINATION: &CStr = c"destination-intent-v2.json";
const SEAL: &CStr = c"pair-seal-v2.json";
const AREA: &CStr = c"route-boot-v2";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
struct Pin {
    device: u64,
    inode: u64,
    mount: u64,
}
impl From<Identity> for Pin {
    fn from(id: Identity) -> Self {
        Self {
            device: id.device,
            inode: id.inode,
            mount: id.mount,
        }
    }
}

/// Exact pre-boot authority binding minted by `PreparedPair` after checking
/// reciprocal full approvals; serialized fields alone confer no authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub(crate) struct ApprovalPin {
    pub(crate) source_name: String,
    pub(crate) destination_name: String,
    pub(crate) source_hash: String,
    pub(crate) destination_hash: String,
    pub(crate) complete_approval_sha256: String,
    pub(crate) installation: [u8; 16],
    pub(crate) incarnation: [u8; 16],
    pub(crate) policy_epoch: [u8; 32],
    pub(crate) anchor_sequence: u32,
    pub(crate) anchor_digest: [u8; 32],
}

/// Test enrollment of isolated filesystem locks only. It is explicitly not
/// the actual app account/project or engine lifecycle guard registry.
#[cfg_attr(test, derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct Enrollment {
    parent: Pin,
    area: Pin,
    approval: ApprovalPin,
    locks: Vec<Pin>,
}
/// Independent exact seal published by the outer coordinator after both
/// intent leaves and the seal have been durably written, never self-derived
/// by the reservation verifier. No production constructor yet.
pub(crate) struct ExternalSeal {
    hash: String,
}

struct Lock {
    leaf: CString,
    held: File,
    pin: Pin,
}
impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: this type is only constructed after exclusive acquisition.
        unsafe { libc::flock(self.held.as_raw_fd(), libc::LOCK_UN) };
    }
}
fn lock_names(a: &str, b: &str) -> io::Result<Vec<CString>> {
    crate::validate_name(a).map_err(io::Error::other)?;
    crate::validate_name(b).map_err(io::Error::other)?;
    if a == b {
        return Err(hold("identical route peers"));
    }
    let mut names = [a, b];
    names.sort_unstable();
    Ok(vec![
        component("account.lock")?,
        component("project.lock")?,
        component(&format!("{}.lifecycle", names[0]))?,
        component(&format!("{}.lifecycle", names[1]))?,
        component("route.lock")?,
    ])
}
struct Scope<'a> {
    path: &'a Path,
    parent: File,
    area: File,
    enrollment: &'a Enrollment,
    locks: Vec<Lock>,
}
#[cfg(test)]
impl<'a> Scope<'a> {
    fn acquire(path: &'a Path, enrollment: &'a Enrollment) -> io::Result<Self> {
        let parent = super::open_root(path)?;
        let area = open_private_child(&parent, AREA)?;
        if Pin::from(private_directory(&parent)?) != enrollment.parent
            || Pin::from(private_directory(&area)?) != enrollment.area
            || path.canonicalize()? != path
        {
            return Err(hold("route enrollment is not the exact named namespace"));
        }
        let names = lock_names(
            &enrollment.approval.source_name,
            &enrollment.approval.destination_name,
        )?;
        if names.len() != enrollment.locks.len() {
            return Err(hold("route lock enrollment incomplete"));
        }
        let mut locks = Vec::with_capacity(names.len());
        for (leaf, pin) in names.into_iter().zip(&enrollment.locks) {
            let held = read_private_lock(&area, &leaf)?;
            if Pin::from(Identity::of(&held)?) != *pin {
                return Err(hold("route enrolled lock changed"));
            }
            try_lock(&held, Duration::ZERO)?;
            locks.push(Lock {
                leaf,
                held,
                pin: *pin,
            });
        }
        let scope = Self {
            path,
            parent,
            area,
            enrollment,
            locks,
        };
        scope.verify()?;
        Ok(scope)
    }
}
impl Scope<'_> {
    fn verify(&self) -> io::Result<()> {
        if self.path.canonicalize()? != self.path
            || Pin::from(private_directory(&super::open_root(self.path)?)?)
                != self.enrollment.parent
            || Pin::from(private_directory(&self.parent)?) != self.enrollment.parent
            || Pin::from(private_directory(&open_private_child(&self.parent, AREA)?)?)
                != self.enrollment.area
            || Pin::from(private_directory(&self.area)?) != self.enrollment.area
        {
            return Err(hold("route namespace changed during reservation"));
        }
        for entry in super::entries(&self.area)? {
            let leaf = entry?.file_name();
            if !self
                .locks
                .iter()
                .any(|lock| leaf.as_encoded_bytes() == lock.leaf.as_bytes())
                && ![SOURCE, DESTINATION, SEAL]
                    .iter()
                    .any(|part| leaf.as_encoded_bytes() == part.to_bytes())
            {
                return Err(hold("unknown leaf in enrolled route namespace"));
            }
        }
        for lock in &self.locks {
            if Pin::from(Identity::of(&lock.held)?) != lock.pin
                || Pin::from(Identity::of(&read_private_lock(&self.area, &lock.leaf)?)?) != lock.pin
            {
                return Err(hold("route lock rebound"));
            }
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
struct Birth {
    seconds: i64,
    nanos: u32,
}
fn record_birth(file: &File) -> io::Result<Birth> {
    let mut raw = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: live fd, static empty path and writable statx result.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_BTIME,
            raw.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful statx initializes result.
    let raw = unsafe { raw.assume_init() };
    if raw.stx_mask & libc::STATX_BTIME == 0
        || raw.stx_btime.tv_sec <= 0
        || raw.stx_btime.tv_nsec >= 1_000_000_000
    {
        return Err(hold("route record birth is unverified"));
    }
    Ok(Birth {
        seconds: raw.stx_btime.tv_sec,
        nanos: raw.stx_btime.tv_nsec,
    })
}
// Owned creation descriptor never serialized or reconstructed. Durable file
// metadata alone is insufficient to resume or adopt a pending pair.
#[derive(Serialize)]
struct Record {
    sha256: String,
    pin: Pin,
    birth: Birth,
    boot: String,
    #[serde(skip)]
    held: File,
}
fn verify_record_handle(scope: &Scope<'_>, file: &File, expected: &Record) -> io::Result<()> {
    crate::firecracker_launch_journal::file_identity(file)?;
    let mode = file.metadata()?.mode() & 0o7777;
    let id = Identity::of(file)?;
    if mode != 0o600
        || !id.same_mount(Identity::of(&scope.area)?)
        || Pin::from(id) != expected.pin
        || record_birth(file)? != expected.birth
        || crate::firecracker_launch_journal::boot_id()? != expected.boot
        || crate::sha256_hex(&read_record(file)?) != expected.sha256
    {
        return Err(hold(
            "route intent/seal held bytes or birth identity changed",
        ));
    }
    no_acl(file, false)
}
fn verify_record(scope: &Scope<'_>, name: &CStr, expected: &Record) -> io::Result<()> {
    verify_record_handle(scope, &expected.held, expected)?;
    let copy = super::open_runtime_record(&scope.area, name)?;
    verify_record_handle(scope, &copy, expected)?;
    // Recheck the held object after opening named readback. The creator's
    // descriptor stays live for the full PendingPair lifetime.
    verify_record_handle(scope, &expected.held, expected)
}
fn publish(scope: &Scope<'_>, name: &CStr, bytes: &[u8]) -> io::Result<Record> {
    scope.verify()?;
    let held = publish_record(&scope.area, name, bytes)?;
    let record = Record {
        sha256: crate::sha256_hex(bytes),
        pin: Identity::of(&held)?.into(),
        birth: record_birth(&held)?,
        boot: crate::firecracker_launch_journal::boot_id()?,
        held,
    };
    verify_record(scope, name, &record)?;
    scope.verify()?;
    Ok(record)
}
#[derive(Serialize)]
struct Seal<'a> {
    schema: &'static str,
    parent: Pin,
    namespace: Pin,
    namespace_birth: Birth,
    boot: &'a str,
    locks: &'a [Pin],
    source: &'a Record,
    destination: &'a Record,
    approval: &'a ApprovalPin,
}

/// Retains all locks through independent outer receipt. No boot method, no
/// resume/adoption, no deletion. Any failure leaves the exclusive leaves
/// (if present) in HOLD and cannot produce a route-capable configuration.
pub(crate) struct PendingPair<'a> {
    scope: Scope<'a>,
    source: Record,
    destination: Record,
    seal: Record,
    namespace_birth: Birth,
    boot: String,
    poisoned: std::cell::Cell<bool>,
}
impl PendingPair<'_> {
    /// Candidate hash for the independent coordinator to persist while locks
    /// are retained; this is not itself a trusted external seal.
    pub(crate) fn candidate_digest(&self) -> &str {
        &self.seal.sha256
    }

    pub(crate) fn verify_external(&self, retained: &ExternalSeal) -> io::Result<()> {
        if self.poisoned.get() {
            return Err(hold(
                "route pending pair remains HOLD after failed verification",
            ));
        }
        let result = self.verify_once(retained);
        if result.is_err() {
            self.poisoned.set(true);
        }
        result
    }
    fn verify_once(&self, retained: &ExternalSeal) -> io::Result<()> {
        self.scope.verify()?;
        if record_birth(&self.scope.area)? != self.namespace_birth
            || crate::firecracker_launch_journal::boot_id()? != self.boot
        {
            return Err(hold("route reservation namespace birth or boot changed"));
        }
        if retained.hash != self.seal.sha256 {
            return Err(hold("missing exact independently retained pair seal"));
        }
        verify_record(&self.scope, SOURCE, &self.source)?;
        verify_record(&self.scope, DESTINATION, &self.destination)?;
        verify_record(&self.scope, SEAL, &self.seal)?;
        self.scope.verify()
    }
}

/// Opaque identity inventory originating from actual held sealed records.
/// Fields private; no receiving descriptor or raw caller value constructs it.
type FileIdentityParts = (u64, u64, u64, i64, u32);
pub(crate) struct VerifiedRecordInventory {
    directory: FileIdentityParts,
    source: FileIdentityParts,
    destination: FileIdentityParts,
    source_sha256: String,
    destination_sha256: String,
    boot: String,
}
const fn identity_parts(pin: Pin, birth: Birth) -> FileIdentityParts {
    (pin.device, pin.inode, pin.mount, birth.seconds, birth.nanos)
}
impl VerifiedRecordInventory {
    pub(crate) const fn identities(
        &self,
    ) -> (FileIdentityParts, FileIdentityParts, FileIdentityParts) {
        (self.directory, self.source, self.destination)
    }
    pub(crate) fn digests(&self) -> (&str, &str, &str) {
        (&self.source_sha256, &self.destination_sha256, &self.boot)
    }
}

/// Borrows the original `O_EXCL` `PendingPair` and external seal through the
/// transport lifetime. All reopened files are read-only; no lock or mutable
/// FD API escapes. A verified inventory is not boot authority.
pub(crate) struct VerifiedTransfer<'a, 'scope> {
    pending: &'a PendingPair<'scope>,
    retained: &'a ExternalSeal,
    records: crate::firecracker_routes::host_channel::Records,
    expected: crate::firecracker_routes::host_channel::ExpectedRecords,
}
impl<'scope> PendingPair<'scope> {
    pub(crate) fn prepare_verified_transfer<'a>(
        &'a self,
        retained: &'a ExternalSeal,
    ) -> io::Result<VerifiedTransfer<'a, 'scope>> {
        use crate::firecracker_routes::host_channel::{ExpectedRecords, Records};
        self.verify_external(retained)?;
        let result = (|| -> io::Result<_> {
            let pin = VerifiedRecordInventory {
                directory: identity_parts(self.scope.enrollment.area, self.namespace_birth),
                source: identity_parts(self.source.pin, self.source.birth),
                destination: identity_parts(self.destination.pin, self.destination.birth),
                source_sha256: self.source.sha256.clone(),
                destination_sha256: self.destination.sha256.clone(),
                boot: self.boot.clone(),
            };
            let expected = ExpectedRecords::from_sealed_pair(&pin);
            let records = Records {
                directory: self.scope.area.try_clone()?,
                source: super::open_runtime_record(&self.scope.area, SOURCE)?,
                destination: super::open_runtime_record(&self.scope.area, DESTINATION)?,
            };
            records.verify_named(&expected)?;
            self.verify_external(retained)?;
            Ok(VerifiedTransfer {
                pending: self,
                retained,
                records,
                expected,
            })
        })();
        if result.is_err() {
            self.poisoned.set(true);
        }
        result
    }
}
impl VerifiedTransfer<'_, '_> {
    /// No send method until genuine live authenticated coordinator channel
    /// can be required by type, rather than accepting arbitrary `UnixStream`.
    pub(crate) fn verify(&self) -> io::Result<()> {
        let result = (|| -> io::Result<()> {
            self.pending.verify_external(self.retained)?;
            self.records.verify_named(&self.expected)?;
            self.pending.verify_external(self.retained)
        })();
        if result.is_err() {
            self.pending.poisoned.set(true);
        }
        result
    }
}

/// Test-only shadow guard acquisition. Real producer cannot call this path.
#[cfg(test)]
pub(crate) fn reserve_fixture<'a>(
    path: &'a Path,
    enrollment: &'a Enrollment,
    approval: &ApprovalPin,
    source: &[u8],
    destination: &[u8],
) -> io::Result<PendingPair<'a>> {
    if approval != &enrollment.approval {
        return Err(hold(
            "route enrollment approval does not match prepared pair",
        ));
    }
    let scope = Scope::acquire(path, enrollment)?;
    prepare(scope, source, destination)
}

fn prepare<'a>(scope: Scope<'a>, source: &[u8], destination: &[u8]) -> io::Result<PendingPair<'a>> {
    // The external pre-enrollment pins both complete canonical Intent values
    // (including boot nonce, CID, projection, policy anchor and Binding).
    if crate::sha256_hex(source) != scope.enrollment.approval.source_hash
        || crate::sha256_hex(destination) != scope.enrollment.approval.destination_hash
    {
        return Err(hold("route intentions differ from independent enrollment"));
    }
    for name in [SOURCE, DESTINATION, SEAL] {
        require_absent(&scope.area, name)?;
    }
    let source = publish(&scope, SOURCE, source)?;
    let destination = publish(&scope, DESTINATION, destination)?;
    let namespace_birth = record_birth(&scope.area)?;
    let boot = crate::firecracker_launch_journal::boot_id()?;
    let seal = serde_json::to_vec(&Seal {
        schema: "veltile.dev/firecracker-route-boot-pair-seal/v2",
        parent: scope.enrollment.parent,
        namespace: scope.enrollment.area,
        namespace_birth,
        boot: &boot,
        locks: &scope.enrollment.locks,
        source: &source,
        destination: &destination,
        approval: &scope.enrollment.approval,
    })?;
    let seal = publish(&scope, SEAL, &seal)?;
    Ok(PendingPair {
        scope,
        source,
        destination,
        seal,
        namespace_birth,
        boot,
        poisoned: std::cell::Cell::new(false),
    })
}

#[cfg(test)]
pub(crate) fn fixture_enrollment(path: &Path, approval: &ApprovalPin) -> io::Result<Enrollment> {
    let parent = super::open_root(path)?;
    let area = super::make_child(&parent, AREA)?;
    let mut locks = Vec::new();
    for leaf in lock_names(&approval.source_name, &approval.destination_name)? {
        locks.push(Identity::of(&super::create_private_lock(&area, &leaf)?)?.into());
    }
    Ok(Enrollment {
        parent: private_directory(&parent)?.into(),
        area: private_directory(&area)?.into(),
        approval: approval.clone(),
        locks,
    })
}

#[cfg(test)]
pub(crate) fn fixture_external(hash: &str) -> ExternalSeal {
    ExternalSeal { hash: hash.into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::DirBuilderExt as _, process::Command};
    const A: &[u8] = b"fixture source immutable bytes";
    const B: &[u8] = b"fixture destination immutable bytes";
    fn fixture(name: &str) -> io::Result<(std::path::PathBuf, Enrollment)> {
        let dir = std::env::temp_dir().join(format!("route-boot-{name}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        // Low-level filesystem fault fixture, not a PreparedPair or authority.
        let approval = ApprovalPin {
            source_name: "zeta".into(),
            destination_name: "alpha".into(),
            source_hash: crate::sha256_hex(A),
            destination_hash: crate::sha256_hex(B),
            complete_approval_sha256: "01".repeat(32),
            installation: [1; 16],
            incarnation: [2; 16],
            policy_epoch: [3; 32],
            anchor_sequence: 1,
            anchor_digest: [4; 32],
        };
        let enrollment = fixture_enrollment(&dir, &approval)?;
        Ok((dir, enrollment))
    }
    #[test]
    fn route_pair_crash_after_first_intent_is_hold() -> io::Result<()> {
        let (dir, enrollment) = fixture("crash")?;
        // Parent retains independently constructed enrollment; subprocess
        // receives an exact serialization solely as a test transport.
        let fixture_pin = dir.join("test-coordinator-enrollment.json");
        fs::write(&fixture_pin, serde_json::to_vec(&enrollment)?)?;
        let owner = Scope::acquire(&dir, &enrollment)?;
        let blocked = Command::new(std::env::current_exe()?)
            .args(["--exact", "firecracker_launch_journal::spawn_lock::route_pair::tests::child_publish_one_then_exit", "--nocapture"])
            .env("VELTILE_TEST_ROUTE_CRASH_DIR", &dir)
            .env("VELTILE_TEST_ROUTE_EXPECT_BUSY", "1")
            .status()?;
        assert_eq!(blocked.code(), Some(78));
        assert!(!dir.join("route-boot-v2/source-intent-v2.json").exists());
        owner.verify()?;
        drop(owner);
        let status = Command::new(std::env::current_exe()?)
            .args(["--exact", "firecracker_launch_journal::spawn_lock::route_pair::tests::child_publish_one_then_exit", "--nocapture"])
            .env("VELTILE_TEST_ROUTE_CRASH_DIR", &dir)
            .status()?;
        assert_eq!(status.code(), Some(77));
        assert_eq!(
            fs::read(dir.join("route-boot-v2/source-intent-v2.json"))?,
            A
        );
        assert!(
            !dir.join("route-boot-v2/destination-intent-v2.json")
                .exists()
        );
        assert!(!dir.join("route-boot-v2/pair-seal-v2.json").exists());
        assert!(reserve_fixture(&dir, &enrollment, &enrollment.approval, A, B).is_err());
        assert_eq!(
            fs::read(dir.join("route-boot-v2/source-intent-v2.json"))?,
            A
        );
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn child_publish_one_then_exit() -> io::Result<()> {
        let Some(dir) = std::env::var_os("VELTILE_TEST_ROUTE_CRASH_DIR") else {
            return Ok(());
        };
        let dir = std::path::PathBuf::from(dir);
        if dir.parent() != Some(std::env::temp_dir().as_path())
            || !dir
                .file_name()
                .is_some_and(|leaf| leaf.as_encoded_bytes().starts_with(b"route-boot-crash-"))
        {
            return Err(hold("child fixture outside owned temp scope"));
        }
        let enrollment: Enrollment =
            serde_json::from_slice(&fs::read(dir.join("test-coordinator-enrollment.json"))?)?;
        if std::env::var_os("VELTILE_TEST_ROUTE_EXPECT_BUSY").is_some() {
            if Scope::acquire(&dir, &enrollment)
                .is_err_and(|err| err.kind() == io::ErrorKind::WouldBlock)
            {
                std::process::exit(78);
            }
            return Err(hold("second process unexpectedly acquired the pair"));
        }
        let scope = Scope::acquire(&dir, &enrollment)?;
        publish(&scope, SOURCE, A)?;
        std::process::exit(77);
    }

    #[test]
    fn route_pair_refuses_rebound_namespace_and_tampered_external_receipt() -> io::Result<()> {
        let (dir, enrollment) = fixture("rebound")?;
        assert!(reserve_fixture(&dir, &enrollment, &enrollment.approval, B, A).is_err());
        let area = dir.join("route-boot-v2");
        assert!(!area.join("source-intent-v2.json").exists());
        let pending = reserve_fixture(&dir, &enrollment, &enrollment.approval, A, B)?;
        let valid = fixture_external(pending.candidate_digest());
        pending.verify_external(&valid)?;
        let transfer = pending.prepare_verified_transfer(&valid)?;
        transfer.verify()?;
        drop(transfer);
        fs::write(area.join("destination-intent-v2.json"), A)?;
        assert!(pending.verify_external(&valid).is_err());
        fs::write(area.join("destination-intent-v2.json"), B)?;
        assert!(pending.verify_external(&valid).is_err());
        // Replacing same bytes with a different inode is not authority.
        let original = pending.source.pin;
        fs::remove_file(area.join("source-intent-v2.json"))?;
        assert_eq!(pending.source.held.metadata()?.nlink(), 0);
        assert!(verify_record(&pending.scope, SOURCE, &pending.source).is_err());
        assert!(pending.verify_external(&valid).is_err());
        fs::write(area.join("source-intent-v2.json"), A)?;
        assert_ne!(
            Identity::of(&File::open(area.join("source-intent-v2.json"))?)?.inode,
            original.inode
        );
        assert!(verify_record(&pending.scope, SOURCE, &pending.source).is_err());
        assert!(pending.verify_external(&valid).is_err());
        fs::rename(&area, dir.join("old-area"))?;
        fs::DirBuilder::new().mode(0o700).create(&area)?;
        assert!(pending.scope.verify().is_err());
        assert!(pending.verify_external(&valid).is_err());
        drop(pending);
        assert!(reserve_fixture(&dir, &enrollment, &enrollment.approval, A, B).is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn route_pair_concurrent_locks_do_not_unlock_owner() -> io::Result<()> {
        let (dir, enrollment) = fixture("lock")?;
        let held = Scope::acquire(&dir, &enrollment)?;
        for _ in 0..2 {
            assert!(Scope::acquire(&dir, &enrollment).is_err());
        }
        held.verify()?;
        drop(held);
        let after = Scope::acquire(&dir, &enrollment)?;
        after.verify()?;
        drop(after);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
