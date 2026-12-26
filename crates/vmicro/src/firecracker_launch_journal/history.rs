//! Immutable per-attempt launch history. Resume never overwrites a previous
//! record, never sorts attempt IDs as time and never retires a jail.

use super::Binding;
use super::INTENT_SCHEMA;
use super::INTENT_SUFFIX;
use super::IntentRecord;
use super::LaunchScope;
use super::boot_id;
use super::canonical_run_id;
use super::component;
use super::read_record;
use crate::purge_history::open_at;
use crate::purge_history::open_directory_at;
use crate::purge_history::owned_lock_directory;
use crate::purge_history::private_directory;
use serde::Deserialize;
use serde::Serialize;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

const MAX_ATTEMPTS: usize = 32;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreviousAttempt {
    pub(super) attempt: String,
    pub(super) commit_sha256: String,
    pub(super) terminal_sha256: String,
    pub(super) backing: StorageIdentity,
}

impl LaunchScope<'_> {
    pub(super) fn intent_leaf(&self, attempt: &str) -> io::Result<CString> {
        if !canonical_run_id(attempt) {
            return Err(io::Error::other("invalid Linux attempt history key"));
        }
        component(&format!("{}.{attempt}{INTENT_SUFFIX}", self.name))
    }

    pub(super) fn open_attempt(&self, attempt: &str) -> io::Result<File> {
        if !canonical_run_id(attempt) {
            return Err(io::Error::other("invalid Linux attempt storage key"));
        }
        let slot = open_directory_at(&self.root, &component(self.name)?)?;
        let attempts = open_directory_at(&slot, c"attempts")?;
        let entry = open_directory_at(&attempts, &component(attempt)?)?;
        let root_device = private_directory(&self.root)?.device;
        for directory in [&slot, &attempts, &entry] {
            if owned_lock_directory(directory)?.device != root_device {
                return Err(io::Error::other("HOLD: launch attempt crossed filesystem"));
            }
        }
        Ok(entry)
    }

    pub(super) fn all_intents(&self) -> io::Result<Vec<IntentRecord>> {
        self.verify_scope()?;
        let prefix = format!("{}.", self.name);
        let directory = format!("/proc/self/fd/{}", self.locks.as_raw_fd());
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(attempt) = name
                .strip_suffix(INTENT_SUFFIX)
                .and_then(|stem| stem.strip_prefix(&prefix))
            else {
                continue;
            };
            // A dot in another machine's name is not part of this slot.
            if attempt.contains('.') {
                continue;
            }
            if !canonical_run_id(attempt) || entries.len() >= MAX_ATTEMPTS * 64 {
                return Err(io::Error::other(
                    "HOLD: malformed or oversized launch history",
                ));
            }
            let file = open_at(&self.locks, &component(name)?, libc::O_RDONLY, 0)?;
            let record: IntentRecord =
                serde_json::from_slice(&read_record(&file)?).map_err(io::Error::other)?;
            record.binding.validate().map_err(io::Error::other)?;
            if record.schema != INTENT_SCHEMA
                || record.binding.name != self.name
                || record.binding.attempt != attempt
                || !canonical_run_id(&record.shutdown_nonce)
                || record.cid < 3
            {
                return Err(io::Error::other("HOLD: launch history binding mismatch"));
            }
            entries.push(record);
        }
        entries.sort_unstable_by_key(|record| record.ordinal);
        self.verify_scope()?;
        Ok(entries)
    }

    pub(super) fn intents_for(&self, generation: &str) -> io::Result<Vec<IntentRecord>> {
        let mut records: Vec<_> = self
            .all_intents()?
            .into_iter()
            .filter(|record| record.binding.generation == generation)
            .collect();
        if records.len() > MAX_ATTEMPTS {
            return Err(io::Error::other(
                "HOLD: generation launch history exceeds bound",
            ));
        }
        records.sort_unstable_by_key(|record| record.ordinal);
        Ok(records)
    }

    pub(super) fn intents(&self) -> io::Result<Vec<IntentRecord>> {
        let chain = self.generations()?;
        let all = self.all_intents()?;
        if all.iter().any(|record| {
            !chain
                .iter()
                .any(|generation| generation.matches_binding(&record.binding))
        }) {
            return Err(io::Error::other(
                "HOLD: unclaimed or foreign historical attempt",
            ));
        }
        chain.last().map_or_else(
            || Ok(Vec::new()),
            |last| self.intents_for(last.generation()),
        )
    }

    pub(super) fn verify_prior_attempts(
        &self,
        records: &[IntentRecord],
        next: &Binding,
    ) -> io::Result<Option<PreviousAttempt>> {
        let boot = boot_id()?;
        let mut previous = None;
        for (ordinal, record) in records.iter().enumerate() {
            if record.ordinal as usize != ordinal
                || record.binding.name != self.name
                || record.binding.owner != next.owner
                || record.binding.generation != next.generation
                || record.binding.disk != next.disk
                || record.binding.image_digest != next.image_digest
                || record.boot != boot
                || record.previous != previous
                || (ordinal == 0 && record.binding.attempt != record.binding.disk)
            {
                return Err(io::Error::other(
                    "HOLD: earlier launch chain is incomplete or foreign",
                ));
            }
            let terminal = self.verify_terminal(record)?;
            if previous
                .as_ref()
                .is_some_and(|earlier: &PreviousAttempt| earlier.backing != terminal.backing)
            {
                return Err(io::Error::other(
                    "HOLD: launch history changed backing inode",
                ));
            }
            previous = Some(terminal);
        }
        Ok(previous)
    }

    pub(crate) fn validate_resume(&self, next: &Binding) -> io::Result<()> {
        self.require_resume(next).map(|_| ())
    }

    pub(super) fn require_resume(&self, next: &Binding) -> io::Result<(PreviousAttempt, u32)> {
        let records = self.intents()?;
        if records.is_empty() || records.len() >= MAX_ATTEMPTS {
            return Err(io::Error::other(
                "HOLD: no room for an exact retained attempt",
            ));
        }
        next.validate().map_err(io::Error::other)?;
        super::require_absent(
            &self.locks,
            &component(&format!(
                "{}.{}.firecracker-purge",
                self.name, next.generation
            ))?,
        )?;
        if records
            .iter()
            .any(|record| record.binding.attempt == next.attempt)
        {
            return Err(io::Error::other("HOLD: repeated Resume attempt"));
        }
        let previous = self.verify_prior_attempts(&records, next)?;
        // Each committed attempt has one alias of the same backing disk.
        let retained = self.retained_backing(next, records.len())?;
        if retained.disk != next.disk
            || !previous
                .as_ref()
                .is_some_and(|terminal| terminal.backing == retained.identity)
        {
            return Err(io::Error::other("HOLD: retained backing disk changed"));
        }
        let ordinal = u32::try_from(records.len()).map_err(io::Error::other)?;
        previous
            .map(|record| (record, ordinal))
            .ok_or_else(|| io::Error::other("missing previous attempt"))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StorageIdentity {
    device: u64,
    inode: u64,
    mount: u64,
}

impl StorageIdentity {
    pub(super) const fn parts(self) -> (u64, u64, u64) {
        (self.device, self.inode, self.mount)
    }
}

#[derive(Debug)]
pub(super) struct RetainedBacking {
    pub(super) disk: String,
    pub(super) identity: StorageIdentity,
}

impl LaunchScope<'_> {
    /// Exact engine-owned workspace, not the overlay path supplied by
    /// the caller. One link per retained attempt plus the backing name.
    pub(super) fn retained_backing(
        &self,
        binding: &Binding,
        attempts: usize,
    ) -> io::Result<RetainedBacking> {
        let slot = open_directory_at(&self.root, &component(self.name)?)?;
        let disk = open_at(&slot, c"disk.json", libc::O_RDONLY, 0)?;
        let disk: crate::firecracker::WorkspaceIdentity =
            serde_json::from_slice(&read_record(&disk)?).map_err(io::Error::other)?;
        if disk.disk_id != binding.disk || disk.digest != binding.image_digest {
            return Err(io::Error::other(
                "HOLD: retained workspace metadata changed",
            ));
        }
        let leaf = component(&format!(
            "workspace-{}-{}.ext4",
            self.name, binding.generation
        ))?;
        let workspace = open_at(&self.root, &leaf, libc::O_PATH, 0)?;
        let metadata = workspace.metadata()?;
        if !metadata.is_file() || metadata.nlink() != (attempts as u64).saturating_add(1) {
            return Err(io::Error::other("HOLD: workspace aliases changed"));
        }
        let identity = same_mount(&self.root, &workspace)?;
        Ok(RetainedBacking {
            disk: disk.disk_id,
            identity,
        })
    }

    pub(super) fn physical_jail(
        &self,
        binding: &Binding,
        manifest: &[u8],
        expected_backing: StorageIdentity,
    ) -> io::Result<StorageIdentity> {
        let parsed =
            crate::firecracker::ProviderArtifacts::parse(manifest, self.state_path, self.name)
                .map_err(io::Error::other)?;
        if parsed.workspace != format!("workspace-{}-{}.ext4", self.name, binding.generation) {
            return Err(io::Error::other("HOLD: manifest has a foreign workspace"));
        }
        let [jail] = parsed.jails.as_slice() else {
            return Err(io::Error::other(
                "HOLD: per-attempt manifest must have one jail",
            ));
        };
        let (exec, id) = jail
            .split_once('/')
            .ok_or_else(|| io::Error::other("invalid jail key"))?;
        if id != crate::jail_short_id(&binding.attempt) {
            return Err(io::Error::other("HOLD: manifest jail is not this attempt"));
        }
        let executable = open_directory_at(&self.root, &component(exec)?)?;
        let jail = open_directory_at(&executable, &component(id)?)?;
        let root = open_directory_at(&jail, c"root")?;
        same_mount(&self.root, &executable)?;
        let jail_id = same_mount(&self.root, &jail)?;
        same_mount(&self.root, &root)?;
        let link = open_at(&root, c"workspace.img", libc::O_PATH, 0)?;
        if !link.metadata()?.is_file() || same_mount(&self.root, &link)? != expected_backing {
            return Err(io::Error::other(
                "HOLD: jail does not hold the exact workspace alias",
            ));
        }
        Ok(jail_id)
    }
}

fn same_mount(root: &File, child: &File) -> io::Result<StorageIdentity> {
    let root = identity(root)?;
    let child = identity(child)?;
    if root.device != child.device || root.mount != child.mount {
        return Err(io::Error::other(
            "HOLD: provider object crossed a mount boundary",
        ));
    }
    Ok(child)
}

pub(super) fn identity(file: &File) -> io::Result<StorageIdentity> {
    let metadata = file.metadata()?;
    if metadata.ino() == 0 {
        return Err(io::Error::other("HOLD: missing provider inode identity"));
    }
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    let mount = info
        .lines()
        .find_map(|line| {
            line.strip_prefix("mnt_id:")
                .and_then(|id| id.trim().parse::<u64>().ok())
        })
        .filter(|&id| id != 0)
        .ok_or_else(|| io::Error::other("HOLD: missing provider mount identity"))?;
    Ok(StorageIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        mount,
    })
}
