//! State-root bounded CID inventory from durable intent records. Files and
//! process markers are evidence to check, never a source of allocation credit.

use super::IntentRecord;
use super::LaunchScope;
use super::component;
use super::read_record;
use super::spawn_lock::{inspect_entry, open_runtime_directory, open_runtime_record};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

const ROOT_LIMIT: usize = 16384;

fn hold(message: &str) -> io::Error {
    io::Error::other(format!("HOLD: Firecracker CID inventory {message}"))
}

fn names(directory: &File) -> io::Result<Vec<String>> {
    std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))?
        .take(ROOT_LIMIT + 1)
        .map(|entry| {
            entry?
                .file_name()
                .into_string()
                .map_err(|_| hold("noncanonical directory entry"))
        })
        .collect::<io::Result<Vec<_>>>()
        .and_then(|names| {
            if names.len() > ROOT_LIMIT {
                Err(hold("entry count exceeds the safe inventory bound"))
            } else {
                Ok(names)
            }
        })
}

fn child_name(name: &str) -> io::Result<CString> {
    if name.is_empty() || matches!(name, "." | "..") || name.contains('/') {
        return Err(hold("invalid inventory leaf"));
    }
    component(name)
}

fn workspace(record: &IntentRecord) -> String {
    format!(
        "workspace-{}-{}.ext4",
        record.binding.name, record.binding.generation
    )
}

#[derive(Debug)]
struct Inventory<'a> {
    machines: BTreeMap<&'a str, BTreeMap<&'a str, &'a IntentRecord>>,
    workspaces: BTreeSet<String>,
    jails: BTreeSet<String>,
}

impl<'a> Inventory<'a> {
    fn new(records: &'a [IntentRecord]) -> io::Result<Self> {
        let mut inventory = Self {
            machines: BTreeMap::new(),
            workspaces: BTreeSet::new(),
            jails: BTreeSet::new(),
        };
        for record in records {
            let binding = &record.binding;
            let attempts = inventory.machines.entry(&binding.name).or_default();
            if attempts.values().any(|earlier| {
                earlier.binding.generation != binding.generation
                    || earlier.binding.disk != binding.disk
                    || earlier.binding.owner != binding.owner
                    || earlier.binding.image_digest != binding.image_digest
            }) || attempts.insert(&binding.attempt, record).is_some()
                || !inventory
                    .jails
                    .insert(crate::jail_short_id(&binding.attempt))
            {
                return Err(hold("ambiguous retained generation, attempt or jail"));
            }
            inventory.workspaces.insert(workspace(record));
        }
        Ok(inventory)
    }

    fn inspect(&self, root: &File) -> io::Result<()> {
        for name in names(root)? {
            let leaf = child_name(&name)?;
            let entry = inspect_entry(root, &leaf)?;
            match name.as_str() {
                // Shared immutable cache and fixed lock namespace are not guests.
                "images" | "locks" if entry.is_dir() => {
                    open_runtime_directory(root, &leaf)?;
                }
                "vmicro.log" if entry.is_file() => {
                    open_runtime_record(root, &leaf)?;
                }
                "firecracker" if entry.is_dir() => self.inspect_jails(root, &leaf)?,
                _ if self.workspaces.contains(&name) && entry.is_file() => {}
                _ if self.machines.contains_key(name.as_str()) && entry.is_dir() => {
                    self.inspect_slot(root, &name, &leaf)?;
                }
                _ => {
                    return Err(hold(
                        "unexplained state object or foreign machine namespace",
                    ));
                }
            }
        }
        Ok(())
    }

    fn inspect_jails(&self, root: &File, leaf: &std::ffi::CStr) -> io::Result<()> {
        let directory = open_runtime_directory(root, leaf)?;
        for jail in names(&directory)? {
            if !self.jails.contains(&jail) {
                return Err(hold("unexplained provider jail"));
            }
            // The jail root itself is private namespace custody; inner live
            // guest files are not read here and cannot authorize CID release.
            open_runtime_directory(&directory, &child_name(&jail)?)?;
        }
        Ok(())
    }

    fn inspect_slot(&self, root: &File, name: &str, leaf: &std::ffi::CStr) -> io::Result<()> {
        let slot = open_runtime_directory(root, leaf)?;
        let records = self
            .machines
            .get(name)
            .ok_or_else(|| hold("missing exact machine intent"))?;
        let first = records
            .values()
            .next()
            .ok_or_else(|| hold("empty machine intent set"))?;
        for entry in names(&slot)? {
            match entry.as_str() {
                "disk.json" => inspect_disk(&slot, first)?,
                "attempts" => inspect_attempts(&slot, records)?,
                _ => return Err(hold("mixed, legacy or unexplained machine record")),
            }
        }
        Ok(())
    }
}

fn inspect_disk(slot: &File, record: &IntentRecord) -> io::Result<()> {
    let file = open_runtime_record(slot, c"disk.json")?;
    let actual: crate::firecracker::WorkspaceIdentity =
        serde_json::from_slice(&read_record(&file)?).map_err(io::Error::other)?;
    if actual.disk_id != record.binding.disk || actual.digest != record.binding.image_digest {
        return Err(hold("workspace identity differs from retained intent"));
    }
    Ok(())
}

fn inspect_attempts(slot: &File, records: &BTreeMap<&str, &IntentRecord>) -> io::Result<()> {
    let attempts = open_runtime_directory(slot, c"attempts")?;
    for attempt in names(&attempts)? {
        let record = records
            .get(attempt.as_str())
            .ok_or_else(|| hold("unexplained attempt storage"))?;
        let directory = open_runtime_directory(&attempts, &child_name(&attempt)?)?;
        for entry in names(&directory)? {
            match entry.as_str() {
                "provider.json" => inspect_manifest(&directory, record)?,
                "instance.json" => inspect_marker(&directory, record)?,
                _ => return Err(hold("unexplained attempt leaf")),
            }
        }
    }
    Ok(())
}

fn inspect_manifest(directory: &File, record: &IntentRecord) -> io::Result<()> {
    let file = open_runtime_record(directory, c"provider.json")?;
    let actual: serde_json::Value =
        serde_json::from_slice(&read_record(&file)?).map_err(io::Error::other)?;
    let expected = serde_json::json!({
        "provider": "firecracker",
        "workspace": workspace(record),
        "jails": [format!("firecracker/{}", crate::jail_short_id(&record.binding.attempt))],
    });
    if actual != expected {
        return Err(hold("provider footprint differs from exact intent"));
    }
    Ok(())
}

fn inspect_marker(directory: &File, record: &IntentRecord) -> io::Result<()> {
    let file = open_runtime_record(directory, c"instance.json")?;
    let marker: crate::Instance =
        serde_json::from_slice(&read_record(&file)?).map_err(io::Error::other)?;
    let binding = &record.binding;
    if marker.generation.as_deref() != Some(&binding.generation)
        || marker.attempt_id.as_deref() != Some(&binding.attempt)
        || marker.owner_run_id.as_deref() != Some(&binding.owner)
        || marker.disk_id.as_deref() != Some(&binding.disk)
        || marker.vsock_cid != Some(record.cid)
        || marker.transport != Some(crate::Transport::Vsock)
        || marker.pid <= 1
        || marker.proc_start.is_none()
        || !marker.forwards.is_empty()
    {
        return Err(hold("marker does not bind exact intent and CID"));
    }
    Ok(())
}

impl LaunchScope<'_> {
    /// Caller holds the state-root CID lock. Missing provider markers never
    /// free a durable intent. Unexplained material is HOLD, not legacy adoption.
    #[allow(
        clippy::redundant_pub_crate,
        reason = "Private held CID inventory consumed by the CLI"
    )]
    pub(crate) fn inventory_cids(&self) -> io::Result<Vec<u32>> {
        let records = self.retained_cid_intents()?;
        Inventory::new(&records)?.inspect(&self.root)?;
        self.verify_scope()?;
        Ok(records.iter().map(|record| record.cid).collect())
    }
}

#[cfg(test)]
mod tests;
