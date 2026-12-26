//! Exact machine-name exclusion in the private Linux bootstrap namespace.
//! An unrelated sibling is not launch authority. Unknown, malformed or
//! same-name evidence remains HOLD; the CID/owner/jail gates still apply.

use super::{
    Identity, component, entries, hold, inspect_entry, open_private_child, open_runtime_record,
    private_lock,
};
use crate::firecracker_launch_journal::{
    Binding, canonical_owner, canonical_run_id, generations::Completed, read_record,
};
use crate::purge_history::open_at;
use serde::Deserialize;
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;

fn sibling_name(candidate: &str, name: &str) -> bool {
    candidate != name
        && candidate.len() <= 40
        && !matches!(candidate, "firecracker" | "vmicro.log")
        && !candidate.starts_with("workspace-")
        && crate::validate_name(candidate).is_ok()
}

fn sibling_lock(locks: &File, sibling: &str) -> io::Result<File> {
    let leaf = component(&format!("{sibling}.lifecycle"))?;
    let observed = open_at(locks, &leaf, libc::O_PATH, 0)?;
    let identity = private_lock(&observed, locks, false)?;
    // Observe a separate sibling with a read-only descriptor, never flock it.
    let held = open_at(locks, &leaf, libc::O_RDONLY, 0)?;
    if private_lock(&held, locks, true)? != identity {
        return Err(hold("sibling lifecycle lock changed"));
    }
    Ok(held)
}

fn verify_sibling_lock(locks: &File, sibling: &str, held: &File) -> io::Result<()> {
    if Identity::of(held)? != Identity::of(&sibling_lock(locks, sibling)?)? {
        return Err(hold("sibling lifecycle lock was replaced"));
    }
    Ok(())
}

// These projections identify a distinct name only. They deliberately do
// not validate or authorize the sibling's launch, CID, Stop, or retirement.
#[derive(Clone, Copy)]
enum Key {
    BoundAttempt,
    DirectAttempt,
    Generation,
    Completion,
}

const RECORDS: [(&str, &str, Key); 8] = [
    (
        ".firecracker-intent.json",
        "veltile.dev/firecracker-launch-intent/v1",
        Key::BoundAttempt,
    ),
    (
        ".firecracker-commit.json",
        "veltile.dev/firecracker-launch-commit/v1",
        Key::BoundAttempt,
    ),
    (
        ".firecracker-stop-intent.json",
        "veltile.dev/firecracker-stop-intent/v2",
        Key::DirectAttempt,
    ),
    (
        ".firecracker-terminal.json",
        "veltile.dev/firecracker-terminal/v2",
        Key::DirectAttempt,
    ),
    (
        ".firecracker-child-wait.json",
        "veltile.dev/firecracker-child-wait/v1",
        Key::DirectAttempt,
    ),
    (
        ".firecracker-qualified-terminal.json",
        "veltile.dev/firecracker-terminal/v3",
        Key::DirectAttempt,
    ),
    (
        ".firecracker-generation.json",
        "veltile.dev/firecracker-generation/v1",
        Key::Generation,
    ),
    (
        ".firecracker-cid-release.json",
        "veltile.dev/firecracker-cid-release/v1",
        Key::Completion,
    ),
];

#[derive(Deserialize)]
struct BoundIdentity {
    schema: String,
    binding: Binding,
}

#[derive(Deserialize)]
struct DirectIdentity {
    schema: String,
    name: String,
    generation: String,
    attempt: Option<String>,
    owner: String,
    disk: String,
}

#[derive(Deserialize)]
struct CompletionIdentity {
    schema: String,
    completion: Completed,
}

#[derive(Deserialize)]
struct PurgeIdentity {
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
}

fn decode<T: for<'a> Deserialize<'a>>(raw: &[u8]) -> io::Result<T> {
    serde_json::from_slice(raw)
        .map_err(|error| hold(&format!("malformed sibling evidence: {error}")))
}

fn direct_matches(record: &DirectIdentity, sibling: &str, id: &str, key: Key) -> bool {
    record.name == sibling
        && canonical_run_id(&record.generation)
        && canonical_owner(&record.owner)
        && canonical_run_id(&record.disk)
        && match key {
            Key::DirectAttempt => record.attempt.as_deref() == Some(id),
            Key::Generation => record.generation == id && record.attempt.is_none(),
            _ => false,
        }
}

fn record_matches(raw: &[u8], sibling: &str, id: &str, schema: &str, key: Key) -> io::Result<bool> {
    match key {
        Key::BoundAttempt => {
            let record: BoundIdentity = decode(raw)?;
            Ok(record.schema == schema
                && record.binding.validate().is_ok()
                && record.binding.name == sibling
                && record.binding.attempt == id)
        }
        Key::DirectAttempt | Key::Generation => {
            let record: DirectIdentity = decode(raw)?;
            Ok(record.schema == schema && direct_matches(&record, sibling, id, key))
        }
        Key::Completion => {
            let record: CompletionIdentity = decode(raw)?;
            let completion = record.completion;
            Ok(record.schema == schema
                && completion.name == sibling
                && completion.generation == id
                && canonical_run_id(&completion.attempt_id)
                && canonical_run_id(&completion.disk_id)
                && canonical_owner(&completion.owner_run_id))
        }
    }
}

fn full_record_shape(raw: &[u8], schema: &str) -> io::Result<bool> {
    match schema {
        super::super::INTENT_SCHEMA => {
            let record: super::super::IntentRecord = decode(raw)?;
            Ok(record.schema == schema
                && record.binding.validate().is_ok()
                && canonical_run_id(&record.shutdown_nonce)
                && record.cid >= 3
                && !record.boot.is_empty()
                && record.ordinal < 32
                && (record.ordinal == 0) == record.previous.is_none()
                && serde_json::to_vec(&record).map_err(io::Error::other)? == raw)
        }
        "veltile.dev/firecracker-generation/v1" => {
            super::super::generations::sibling_generation_shape(raw)
        }
        "veltile.dev/firecracker-cid-release/v1" => {
            super::super::cid_release::sibling_release_shape(raw)
        }
        _ => super::super::runtime::sibling_record_shape(raw, schema),
    }
}

fn verify_record(
    locks: &File,
    leaf: &str,
    sibling: &str,
    id: &str,
    schema_key: (&str, Key),
) -> io::Result<()> {
    let lock = sibling_lock(locks, sibling)?;
    let leaf = component(leaf)?;
    let held = open_runtime_record(locks, &leaf)?;
    let raw = read_record(&held)?;
    if !full_record_shape(&raw, schema_key.0)?
        || !record_matches(&raw, sibling, id, schema_key.0, schema_key.1)?
    {
        return Err(hold("sibling record identity differs from filename"));
    }
    let named = open_runtime_record(locks, &leaf)?;
    if Identity::of(&held)? != Identity::of(&named)? || read_record(&named)? != raw {
        return Err(hold("sibling record changed during observation"));
    }
    verify_sibling_lock(locks, sibling, &lock)
}

fn verify_purge(locks: &File, leaf: &str, sibling: &str, id: &str) -> io::Result<()> {
    let lock = sibling_lock(locks, sibling)?;
    let directory = open_private_child(locks, &component(leaf)?)?;
    let held = open_runtime_record(&directory, c"binding.json")?;
    let raw = read_record(&held)?;
    let record: PurgeIdentity = decode(&raw)?;
    let named = open_runtime_record(&directory, c"binding.json")?;
    if !crate::firecracker_retirement::sibling_purge_binding_shape(&raw)?
        || record.name != sibling
        || record.generation != id
        || !canonical_owner(&record.owner_run_id)
        || !canonical_run_id(&record.attempt_id)
        || !canonical_run_id(&record.disk_id)
        || Identity::of(&held)? != Identity::of(&named)?
        || read_record(&named)? != raw
        || Identity::of(&directory)?
            != Identity::of(&open_private_child(locks, &component(leaf)?)?)?
    {
        return Err(hold("sibling purge identity differs from filename"));
    }
    verify_sibling_lock(locks, sibling, &lock)
}

fn scoped_sibling<'a>(stem: &'a str, name: &str) -> io::Result<(&'a str, &'a str)> {
    stem.rsplit_once('.')
        .filter(|(sibling, id)| sibling_name(sibling, name) && canonical_run_id(id))
        .ok_or_else(|| hold("retained evidence lacks its lifecycle lock"))
}

fn exclude_sibling_lock(locks: &File, leaf: &str, name: &str) -> io::Result<()> {
    if let Some(sibling) = leaf.strip_suffix(".lifecycle") {
        if sibling_name(sibling, name) {
            return sibling_lock(locks, sibling).map(|_| ());
        }
        return Err(hold("retained lifecycle evidence"));
    }
    for (suffix, schema, key) in RECORDS {
        if let Some(stem) = leaf.strip_suffix(suffix) {
            let (sibling, id) = scoped_sibling(stem, name)?;
            return verify_record(locks, leaf, sibling, id, (schema, key));
        }
    }
    if let Some(stem) = leaf.strip_suffix(".firecracker-purge") {
        let (sibling, id) = scoped_sibling(stem, name)?;
        return verify_purge(locks, leaf, sibling, id);
    }
    Err(hold("retained evidence lacks its lifecycle lock"))
}

fn exclude_sibling_workspace(
    root: &File,
    locks: Option<&File>,
    leaf: &str,
    name: &str,
) -> io::Result<()> {
    let (sibling, generation) = leaf
        .strip_prefix("workspace-")
        .and_then(|stem| stem.strip_suffix(".ext4"))
        .and_then(|stem| stem.rsplit_once('-'))
        .filter(|(sibling, generation)| sibling_name(sibling, name) && canonical_run_id(generation))
        .ok_or_else(|| hold("retained workspace lacks its lifecycle lock"))?;
    let leaf = component(leaf)?;
    let observed = inspect_entry(root, &leaf)?;
    if !observed.is_file() {
        return Err(hold("sibling workspace is not an ordinary file"));
    }
    let locks = locks.ok_or_else(|| hold("sibling workspace lacks the lock namespace"))?;
    let claim = format!("{sibling}.{generation}.firecracker-generation.json");
    verify_record(
        locks,
        &claim,
        sibling,
        generation,
        ("veltile.dev/firecracker-generation/v1", Key::Generation),
    )?;
    let current = inspect_entry(root, &leaf)?;
    if !current.is_file() || (current.dev(), current.ino()) != (observed.dev(), observed.ino()) {
        return Err(hold("sibling workspace changed during observation"));
    }
    Ok(())
}

pub(in crate::firecracker_launch_journal) fn require_no_workspace_evidence(
    root: &File,
    locks: Option<&File>,
    name: &str,
) -> io::Result<()> {
    let prefix = format!("workspace-{name}-");
    for entry in entries(root)? {
        let leaf = entry?.file_name();
        let leaf = leaf
            .to_str()
            .ok_or_else(|| hold("noncanonical workspace entry"))?;
        if leaf.starts_with(&prefix) {
            exclude_sibling_workspace(root, locks, leaf, name)
                .map_err(|error| hold(&format!("workspace evidence not attributable: {error}")))?;
        }
    }
    Ok(())
}

pub(in crate::firecracker_launch_journal) fn require_no_lock_evidence(
    locks: &File,
    name: &str,
) -> io::Result<()> {
    let prefix = format!("{name}.");
    for entry in entries(locks)? {
        let leaf = entry?.file_name();
        let leaf = leaf
            .to_str()
            .ok_or_else(|| hold("noncanonical lock entry"))?;
        if leaf == name || leaf.starts_with(&prefix) {
            exclude_sibling_lock(locks, leaf, name)
                .map_err(|error| hold(&format!("lock evidence not attributable: {error}")))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Key, RECORDS, full_record_shape, record_matches};
    use serde_json::{Value, json};
    use std::io;

    fn fixture_identity(schema: &str, key: Key, name: &str, id: &str) -> Value {
        let owner = format!("p{}", "a".repeat(64));
        match key {
            Key::BoundAttempt => json!({
                "schema":schema,"binding":{"name":name,"generation":id,"attempt":id,
                "owner":owner,"disk":id,"image_digest":format!("sha256:{}", "1".repeat(64)),
                "spec_sha256":"2".repeat(64)}
            }),
            Key::DirectAttempt => json!({
                "schema":schema,"name":name,"generation":id,"attempt":id,"owner":owner,"disk":id
            }),
            Key::Generation => json!({
                "schema":schema,"name":name,"generation":id,"owner":owner,"disk":id
            }),
            Key::Completion => json!({
                "schema":schema,"completion":{"name":name,"generation":id,
                "attempt_id":id,"owner_run_id":owner,"disk_id":id,"completion_sha256":"3".repeat(64)}
            }),
        }
    }

    #[test]
    fn every_recognized_record_suffix_requires_matching_identity_projection() -> io::Result<()> {
        let id = "a".repeat(32);
        let foreign = "b".repeat(32);
        for (suffix, schema, key) in RECORDS {
            let bytes = |s, n, i| {
                serde_json::to_vec(&fixture_identity(s, key, n, i)).map_err(io::Error::other)
            };
            let valid = bytes(schema, "db.replica", &id)?;
            assert!(
                record_matches(&valid, "db.replica", &id, schema, key)?,
                "{suffix}"
            );
            // The projection alone matches, but these deliberately partial
            // bytes never pass complete wire shape and cannot exclude a leaf.
            assert!(
                !full_record_shape(&valid, schema).unwrap_or(false),
                "{suffix}: incomplete record wrongly accepted"
            );
            assert!(!record_matches(&valid, "db", &id, schema, key)?, "{suffix}");
            assert!(
                !record_matches(&valid, "db.replica", &foreign, schema, key)?,
                "{suffix}"
            );
            let wrong = bytes("foreign-schema", "db.replica", &id)?;
            assert!(
                !record_matches(&wrong, "db.replica", &id, schema, key)?,
                "{suffix}"
            );
            assert!(
                record_matches(b"{}", "db.replica", &id, schema, key).is_err(),
                "{suffix}"
            );
        }
        Ok(())
    }
}
