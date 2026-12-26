//! Non-mutating exact authority snapshot, separate from any deletion permit.

use super::Binding;
use super::LaunchScope;
use super::component;
use super::file_identity;
use super::history::StorageIdentity;
use super::history::identity;
use super::read_record;
use crate::firecracker::ProviderArtifacts;
use crate::purge_history::open_at;
use crate::purge_history::open_directory_at;
use crate::sha256_hex;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io;

#[allow(
    clippy::redundant_pub_crate,
    reason = "Private CLI target for the verified retirement planner"
)]
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct RetirementInput<'a> {
    pub name: &'a str,
    pub generation: &'a str,
    pub attempt: &'a str,
    pub owner: &'a str,
    pub disk: &'a str,
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "Verified held authority is consumed by the private planner"
)]
pub(crate) struct RetirementSource {
    pub(crate) root: File,
    pub(crate) slot: File,
    pub(crate) backing: File,
    pub(crate) workspace_leaf: String,
    pub(crate) jail_dirs: Vec<(String, String, File)>,
    pub(crate) attempt_ids: Vec<String>,
    pub(crate) authority_sha256: String,
    pub(crate) terminal_sha256: String,
}

impl LaunchScope<'_> {
    pub(crate) fn retirement(
        &self,
        expected: &RetirementInput<'_>,
    ) -> io::Result<RetirementSource> {
        let records = self.intents()?;
        let (last, before) = records
            .split_last()
            .ok_or_else(|| io::Error::other("HOLD: no retained launch history"))?;
        let binding = &last.binding;
        if self.name != expected.name
            || binding.generation != expected.generation
            || binding.attempt != expected.attempt
            || binding.owner != expected.owner
            || binding.disk != expected.disk
            || last.ordinal as usize != before.len()
            || last.previous != self.verify_prior_attempts(before, binding)?
        {
            return Err(io::Error::other(
                "HOLD: purge requires the exact final retained attempt",
            ));
        }
        let terminal = self.verify_terminal(last)?;
        let retained = self.retained_backing(binding, records.len())?;
        if terminal.backing != retained.identity {
            return Err(io::Error::other(
                "HOLD: terminal backing does not match retained disk",
            ));
        }
        let workspace_leaf = format!("workspace-{}-{}.ext4", expected.name, expected.generation);
        let backing = open_at(&self.root, &component(&workspace_leaf)?, libc::O_PATH, 0)?;
        if identity(&backing)? != retained.identity {
            return Err(io::Error::other(
                "HOLD: backing was replaced while acquiring retirement scope",
            ));
        }
        let mut jail_dirs = Vec::with_capacity(records.len());
        let mut attempt_ids = Vec::with_capacity(records.len());
        let mut hashes = Vec::with_capacity(records.len());
        for record in &records {
            let verified = self.verify_terminal(record)?;
            jail_dirs.push(self.retirement_jail(&record.binding, retained.identity)?);
            attempt_ids.push(record.binding.attempt.clone());
            hashes.push(verified);
        }
        let scope = serde_json::to_vec(&hashes).map_err(io::Error::other)?;
        self.verify_scope()?;
        Ok(RetirementSource {
            root: self.root.try_clone()?,
            slot: open_directory_at(&self.root, &component(expected.name)?)?,
            backing,
            workspace_leaf,
            jail_dirs,
            attempt_ids,
            authority_sha256: sha256_hex(&scope),
            terminal_sha256: terminal.terminal_sha256,
        })
    }
    fn retirement_jail(
        &self,
        binding: &Binding,
        backing: StorageIdentity,
    ) -> io::Result<(String, String, File)> {
        let directory = self.open_attempt(&binding.attempt)?;
        let manifest = read_record(&open_at(&directory, c"provider.json", libc::O_RDONLY, 0)?)?;
        let jail = self.physical_jail(binding, &manifest, backing)?;
        let parsed = ProviderArtifacts::parse(&manifest, self.state_path, self.name)
            .map_err(io::Error::other)?;
        let (exec, id) = parsed
            .jails
            .first()
            .and_then(|jail| jail.split_once('/'))
            .ok_or_else(|| io::Error::other("HOLD: missing typed jail"))?;
        let parent = open_directory_at(&self.root, &component(exec)?)?;
        let held = open_directory_at(&parent, &component(id)?)?;
        if identity(&held)? != jail {
            return Err(io::Error::other(
                "HOLD: jail identity changed while building inventory",
            ));
        }
        Ok((exec.into(), id.into(), held))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Cross-module private retirement evidence"
)]
pub(crate) struct ProofSeal {
    leaf: String,
    identity: (u64, u64),
    sha256: String,
}
#[allow(
    clippy::redundant_pub_crate,
    reason = "Independent immutable anchors consumed by retirement guard"
)]
pub(crate) struct RetirementAnchor {
    pub(crate) attempt: String,
    pub(crate) jail: (u64, u64, u64),
    pub(crate) backing: (u64, u64, u64),
    pub(crate) marker_sha256: String,
    pub(crate) manifest_sha256: String,
}
impl ProofSeal {
    pub(crate) fn matches_terminal(&self, expected: &RetirementInput<'_>, digest: &str) -> bool {
        self.leaf
            == format!(
                "{}.{}.firecracker-qualified-terminal.json",
                expected.name, expected.attempt
            )
            && self.sha256 == digest
    }
}
impl LaunchScope<'_> {
    pub(crate) fn retirement_namespaces(&self) -> io::Result<(File, File)> {
        self.verify_scope()?;
        Ok((self.root.try_clone()?, self.locks.try_clone()?))
    }
    fn retirement_records(
        &self,
        expected: &RetirementInput<'_>,
    ) -> io::Result<Vec<super::IntentRecord>> {
        let records = self.intents_for(expected.generation)?;
        let last = records
            .last()
            .ok_or_else(|| io::Error::other("HOLD: missing retirement history"))?;
        if self.name != expected.name
            || last.binding.generation != expected.generation
            || last.binding.attempt != expected.attempt
            || last.binding.owner != expected.owner
            || last.binding.disk != expected.disk
        {
            return Err(io::Error::other("HOLD: retirement tuple changed"));
        }
        for (ordinal, record) in records.iter().enumerate() {
            if record.ordinal as usize != ordinal
                || record.binding.name != expected.name
                || record.binding.generation != expected.generation
                || record.binding.disk != expected.disk
                || record.binding.owner != expected.owner
            {
                return Err(io::Error::other(
                    "HOLD: retirement historical chain changed",
                ));
            }
        }
        Ok(records)
    }
    pub(crate) fn retirement_anchors(
        &self,
        expected: &RetirementInput<'_>,
    ) -> io::Result<Vec<RetirementAnchor>> {
        self.retirement_records(expected)?
            .iter()
            .map(|record| self.retirement_anchor(record))
            .collect()
    }
    /// Recover only when every immutable scoped history object is still exact.
    pub(crate) fn retirement_proofs(
        &self,
        expected: &RetirementInput<'_>,
    ) -> io::Result<Vec<ProofSeal>> {
        let records = self.retirement_records(expected)?;
        let mut proof = Vec::new();
        for record in &records {
            for suffix in [
                "intent",
                "commit",
                "stop-intent",
                "terminal",
                "child-wait",
                "qualified-terminal",
            ] {
                let leaf = format!(
                    "{}.{}.firecracker-{suffix}.json",
                    self.name, record.binding.attempt
                );
                let held = open_at(&self.locks, &component(&leaf)?, libc::O_RDONLY, 0)?;
                let bytes = read_record(&held)?;
                proof.push(ProofSeal {
                    leaf,
                    identity: file_identity(&held)?,
                    sha256: sha256_hex(&bytes),
                });
            }
        }
        self.verify_scope()?;
        Ok(proof)
    }
}
