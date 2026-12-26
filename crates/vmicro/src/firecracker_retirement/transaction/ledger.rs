//! Immutable, synced and read-back checked journal primitives. Not a
//! production reconciliation entry point; callers still need exact plan,
//! pending-fence binding and a typed admission proof.
use super::paths::{self, Identity, invalid};
use serde::{Deserialize, Serialize};
use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    StageIntent,
    StageDone,
    DeleteIntent,
    DeleteDone,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    plan_sha256: String,
    sequence: u32,
    previous_sha256: String,
    object: Identity,
    phase: Phase,
}

impl Record {
    /// Encode one immutable checkpoint; a valid digest is not mutation authority.
    pub(super) fn canonical_bytes(&self) -> io::Result<Vec<u8>> {
        if self.sequence == 0
            || !super::plan::hex(&self.plan_sha256, 64)
            || !super::plan::hex(&self.previous_sha256, 64)
            || self.object.inode == 0
        {
            return Err(invalid("invalid retirement checkpoint"));
        }
        serde_json::to_vec(self).map_err(invalid)
    }
}

/// A phase/object expectation derived from the complete immutable plan.
/// The planner must enumerate all stage pairs before all delete pairs;
/// this verifier only compares an exact canonical prefix of that schedule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ExpectedCheckpoint {
    pub(super) object: Identity,
    pub(super) phase: Phase,
}
impl ExpectedCheckpoint {
    pub(super) const fn new(object: Identity, phase: Phase) -> Self {
        Self { object, phase }
    }
}

/// Verify complete records in their original order and return the next
/// expected sequence. This is never a mutation or absence authority.
pub(super) fn verify_prefix(
    plan_sha: &str,
    expected: &[ExpectedCheckpoint],
    records: &[Vec<u8>],
) -> io::Result<usize> {
    if !super::plan::hex(plan_sha, 64) || expected.len() > 20_000 || records.len() > expected.len()
    {
        return Err(invalid("invalid retirement ledger length or digest"));
    }
    let mut previous = "0".repeat(64);
    for (index, (raw, target)) in records.iter().zip(expected).enumerate() {
        if raw.len() > 4096 {
            return Err(invalid("checkpoint exceeds byte bound"));
        }
        let record: Record = serde_json::from_slice(raw).map_err(invalid)?;
        if record.canonical_bytes()? != *raw
            || record.plan_sha256 != plan_sha
            || record.previous_sha256 != previous
            || usize::try_from(record.sequence).map_err(invalid)? != index + 1
            || record.object != target.object
            || record.phase != target.phase
        {
            return Err(invalid("checkpoint is not the exact ordered plan prefix"));
        }
        previous = crate::sha256_hex(raw);
    }
    Ok(records.len() + 1)
}

/// Create an immutable file relative to a held private directory. No
/// replacement, no pathname lookup. When this fails it is intentionally
/// not cleaned up: a partial record is a HOLD, never retry-as-new.
pub(super) fn publish_record(directory: &File, name: &CStr, record: &Record) -> io::Result<()> {
    let bytes = record.canonical_bytes()?;
    paths::leaf(name)?;
    let named = paths::properties(directory)?;
    paths::owned(named, true)?;
    paths::no_acl(directory, true)?;
    if named.mode & 0o7777 != 0o700 {
        return Err(invalid("retirement ledger directory not private"));
    }
    match paths::open_at(directory, name, libc::O_PATH) {
        Ok(_) => return Err(invalid("retirement checkpoint already exists")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let stage =
        std::ffi::CString::new(format!(".{}.prepare", name.to_string_lossy())).map_err(invalid)?;
    paths::leaf(&stage)?;
    let mut file = paths::open_at(
        directory,
        &stage,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
    )?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    check_record(directory, &stage, &file, &bytes)?;
    // A valid name is published only after the staged bytes are synced and
    // independently re-read. A crash with a remaining stage is HOLD.
    paths::rename_noreplace(directory, &stage, directory, name)?;
    directory.sync_all()?;
    check_record(directory, name, &file, &bytes)?;
    Ok(())
}

fn check_record(directory: &File, name: &CStr, file: &File, bytes: &[u8]) -> io::Result<()> {
    let observed = paths::open_owned(directory, name, false)?;
    if paths::properties(file)? != observed.properties
        || observed.file.metadata()?.nlink() != 1
        || observed.properties.mode & 0o7777 != 0o600
        || paths::bounded_bytes(&observed.file, 4096)? != bytes
    {
        return Err(invalid("retirement checkpoint readback failed"));
    }
    Ok(())
}

/// Future opaque permit: only the durable sequence reconciler may construct
/// it after the exact pending plan and a read-back stage-intent match. No
/// constructor exists in this slice; raw record publishing is not enough.
pub(super) struct DurableStageIntent {
    expected: paths::Properties,
    original_parent: Identity,
    destination_parent: Identity,
    original: std::ffi::CString,
    destination: std::ffi::CString,
}

impl DurableStageIntent {
    pub(super) fn verify(
        &self,
        parent: &File,
        original: &CStr,
        escrow: &File,
        destination: &CStr,
    ) -> io::Result<paths::Properties> {
        if paths::properties(parent)?.identity != self.original_parent
            || paths::properties(escrow)?.identity != self.destination_parent
            || self.original.as_c_str() != original
            || self.destination.as_c_str() != destination
        {
            return Err(invalid("stage intent does not bind the exact endpoints"));
        }
        Ok(self.expected)
    }
}

/// Read/re-sync an exact canonical checkpoint prefix from a held private
/// directory. A leftover stage, extra entry or missing middle sequence is
/// HOLD. The actual pending-plan validator lives at the transaction boundary.
pub(super) fn read_prefix(
    directory: &File,
    plan_sha: &str,
    expected: &[ExpectedCheckpoint],
) -> io::Result<Vec<Vec<u8>>> {
    let names = paths::names(directory, expected.len())?;
    let mut records = Vec::new();
    for index in 1..=names.len() {
        let name = checkpoint_name(index)?;
        if !names.contains(name.to_bytes()) {
            return Err(invalid("missing or foreign retirement checkpoint"));
        }
        let held = paths::open_owned(directory, &name, false)?;
        if held.properties.mode & 0o7777 != 0o600 || held.file.metadata()?.nlink() != 1 {
            return Err(invalid("retirement checkpoint not private"));
        }
        let bytes = paths::bounded_bytes(&held.file, 4096)?;
        held.file.sync_all()?;
        check_record(directory, &name, &held.file, &bytes)?;
        records.push(bytes);
    }
    directory.sync_all()?;
    verify_prefix(plan_sha, expected, &records)?;
    Ok(records)
}

fn checkpoint_name(index: usize) -> io::Result<std::ffi::CString> {
    std::ffi::CString::new(format!("{index:05}.json")).map_err(invalid)
}

pub(super) fn append_expected(
    directory: &File,
    plan_sha: &str,
    expected: &[ExpectedCheckpoint],
    records: &[Vec<u8>],
) -> io::Result<()> {
    let next = verify_prefix(plan_sha, expected, records)?;
    let target = expected
        .get(next - 1)
        .ok_or_else(|| invalid("already completed retirement schedule"))?;
    let record = Record {
        plan_sha256: plan_sha.to_owned(),
        sequence: u32::try_from(next).map_err(invalid)?,
        previous_sha256: records
            .last()
            .map_or_else(|| "0".repeat(64), |raw| crate::sha256_hex(raw)),
        object: target.object,
        phase: target.phase,
    };
    publish_record(directory, &checkpoint_name(next)?, &record)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn immutable_record_refuses_existing_or_malformed_checkpoint() {
        let path =
            std::env::temp_dir().join(format!("retirement-ledger-{}", crate::fresh_generation()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let directory = File::open(&path).unwrap();
        let record = Record {
            plan_sha256: "a".repeat(64),
            sequence: 1,
            previous_sha256: "0".repeat(64),
            object: paths::properties(&directory).unwrap().identity,
            phase: Phase::StageIntent,
        };
        publish_record(&directory, c"001", &record).unwrap();
        let before = std::fs::read(path.join("001")).unwrap();
        assert!(publish_record(&directory, c"001", &record).is_err());
        assert_eq!(std::fs::read(path.join("001")).unwrap(), before);
        let malformed = Record {
            sequence: 0,
            ..record
        };
        assert!(publish_record(&directory, c"002", &malformed).is_err());
        assert!(!path.join("002").exists());
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn checkpoint_prefix_refuses_reordered_missing_and_corrupt_records() {
        let dir = File::open(std::env::temp_dir()).unwrap();
        let object = paths::properties(&dir).unwrap().identity;
        let digest = "a".repeat(64);
        let first = Record {
            plan_sha256: digest.clone(),
            sequence: 1,
            previous_sha256: "0".repeat(64),
            object,
            phase: Phase::StageIntent,
        };
        let raw = first.canonical_bytes().unwrap();
        let second = Record {
            sequence: 2,
            previous_sha256: crate::sha256_hex(&raw),
            phase: Phase::StageDone,
            ..first
        };
        let done = second.canonical_bytes().unwrap();
        let expected = [
            ExpectedCheckpoint {
                object,
                phase: Phase::StageIntent,
            },
            ExpectedCheckpoint {
                object,
                phase: Phase::StageDone,
            },
        ];
        assert_eq!(verify_prefix(&digest, &expected, &[]).unwrap(), 1);
        assert_eq!(
            verify_prefix(&digest, &expected, std::slice::from_ref(&raw)).unwrap(),
            2
        );
        assert_eq!(
            verify_prefix(&digest, &expected, &[raw.clone(), done.clone()]).unwrap(),
            3
        );
        assert!(verify_prefix(&digest, &expected, std::slice::from_ref(&done)).is_err());
        assert!(verify_prefix(&digest, &expected, &[raw.clone(), raw.clone()]).is_err());
        let mut corrupt = done;
        corrupt.push(b'\n');
        assert!(verify_prefix(&digest, &expected, &[raw, corrupt]).is_err());
    }
}
