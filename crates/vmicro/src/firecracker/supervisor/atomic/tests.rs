//! Inert test executable exits with an exact code; never a provider.
use super::*;
use crate::firecracker::WaitOutcome;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

pub(super) struct Scratch(pub(super) PathBuf);
impl Scratch {
    pub(super) fn create() -> io::Result<Self> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vmicro-atomic-fixture-{}-{now}",
            std::process::id()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    fn file(&self, name: &str, bytes: &[u8]) -> io::Result<File> {
        let mut out = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o700)
            .open(self.0.join(name))?;
        out.write_all(bytes)?;
        out.sync_all()?;
        drop(out);
        File::open(self.0.join(name))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// AArch64: mov x0,#37; mov x8,#93; svc #0. The ELF has one RX PT_LOAD.
fn inert_elf() -> Vec<u8> {
    let mut raw = vec![0_u8; 132];
    raw[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    raw[16..18].copy_from_slice(&2_u16.to_le_bytes());
    raw[18..20].copy_from_slice(&183_u16.to_le_bytes());
    raw[20..24].copy_from_slice(&1_u32.to_le_bytes());
    raw[24..32].copy_from_slice(&0x0040_0078_u64.to_le_bytes());
    raw[32..40].copy_from_slice(&64_u64.to_le_bytes());
    raw[52..54].copy_from_slice(&64_u16.to_le_bytes());
    raw[54..56].copy_from_slice(&56_u16.to_le_bytes());
    raw[56..58].copy_from_slice(&1_u16.to_le_bytes());
    raw[64..68].copy_from_slice(&1_u32.to_le_bytes());
    raw[68..72].copy_from_slice(&5_u32.to_le_bytes());
    raw[80..88].copy_from_slice(&0x0040_0000_u64.to_le_bytes());
    raw[88..96].copy_from_slice(&0x0040_0000_u64.to_le_bytes());
    raw[96..104].copy_from_slice(&132_u64.to_le_bytes());
    raw[104..112].copy_from_slice(&132_u64.to_le_bytes());
    raw[112..120].copy_from_slice(&4096_u64.to_le_bytes());
    raw[120..124].copy_from_slice(&0xd280_04a0_u32.to_le_bytes());
    raw[124..128].copy_from_slice(&0xd280_0ba8_u32.to_le_bytes());
    raw[128..132].copy_from_slice(&0xd400_0001_u32.to_le_bytes());
    raw
}

#[test]
fn held_static_elf_rejects_wrong_arch_dynamic_and_non_executable_entry() -> io::Result<()> {
    let scratch = Scratch::create()?;
    let valid = inert_elf();
    verify_static_aarch64(&scratch.file("valid", &valid)?)?;
    for (index, offset, value) in [
        (0, 4, 1),
        (1, 5, 2),
        (2, 16, 1),
        (3, 18, 62),
        (4, 64, 3),
        (5, 68, 4),
        (6, 27, 1),
    ]
    .into_iter()
    {
        let mut raw = valid.clone();
        raw[offset] = value;
        assert!(verify_static_aarch64(&scratch.file(&format!("bad-{index}"), &raw)?).is_err());
    }
    let mut dynamic = valid;
    // A bounded second program header with one DT_NEEDED entry.
    dynamic.resize(208, 0);
    dynamic[56..58].copy_from_slice(&2_u16.to_le_bytes());
    dynamic[120..124].copy_from_slice(&2_u32.to_le_bytes());
    dynamic[128..136].copy_from_slice(&192_u64.to_le_bytes());
    dynamic[152..160].copy_from_slice(&16_u64.to_le_bytes());
    dynamic[160..168].copy_from_slice(&16_u64.to_le_bytes());
    dynamic[192..200].copy_from_slice(&1_u64.to_le_bytes());
    assert!(verify_static_aarch64(&scratch.file("needed", &dynamic)?).is_err());
    Ok(())
}

#[cfg(target_arch = "aarch64")]
#[test]
fn native_clone_pidfd_gate_refusal_never_executes_inert_child() -> io::Result<()> {
    let scratch = Scratch::create()?;
    let exe = scratch.file("fixture", &inert_elf())?;
    let log = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(scratch.0.join("jailer.log"))?;
    let audit = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(scratch.0.join("jailer.log.audit.json"))?;
    let plan = ExecPlan::new(&exe, &log, &audit, vec!["fixture".into()])?;
    let pending = clone_gated(&plan, Placement::Fixture)
        .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let Err(LaunchError::After { child, .. }) =
        pending.activate(|_, _| Err(hold("fixture rejected before release")))
    else {
        return Err(hold("fixture gate unexpectedly granted"));
    };
    let mut retained = child.retain_uncommitted();
    let identity = retained.identity()?;
    retained.observe_and_reap(identity, Instant::now() + Duration::from_secs(3), |exit| {
        assert_eq!(exit.outcome(), WaitOutcome::Exited { status: 127 });
        Ok(())
    })
}

#[cfg(target_arch = "aarch64")]
#[test]
fn native_clone_pidfd_held_execveat_reports_exact_inert_exit() -> io::Result<()> {
    let scratch = Scratch::create()?;
    let exe = scratch.file("fixture", &inert_elf())?;
    let log = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(scratch.0.join("jailer.log"))?;
    let audit = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(scratch.0.join("jailer.log.audit.json"))?;
    let plan = ExecPlan::new(&exe, &log, &audit, vec!["fixture".into()])?;
    let PendingDirectChild {
        child,
        release,
        errors,
    } = clone_gated(&plan, Placement::Fixture)
        .map_err(|error| io::Error::other(format!("{error:?}")))?;
    require_pidfs(&child.pidfd)?;
    let _ = child.pending_seal()?;
    // Rename the fixture, then install non-ELF bytes at the old name.
    // The actual exec must use the held descriptor, not the path.
    std::fs::rename(scratch.0.join("fixture"), scratch.0.join("held"))?;
    let _ = scratch.file("fixture", b"not an executable")?;
    release_gate(&release)?;
    drop(release);
    read_exec_error(&errors, Instant::now() + Duration::from_secs(3))?;
    let mut retained = child.retain_uncommitted();
    let identity = retained.identity()?;
    retained.observe_and_reap(identity, Instant::now() + Duration::from_secs(3), |exit| {
        assert_eq!(exit.outcome(), WaitOutcome::Exited { status: 37 });
        Ok(())
    })
}
