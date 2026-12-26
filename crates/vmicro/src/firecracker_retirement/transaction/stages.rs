//! Strict staged execution for a held verified plan. The runtime planner must
//! not construct this from a raw path or a completion code. The only new
//! caller in the unqualified build is the disposable filesystem fixture.

use super::escrow;
use super::generation::GenerationPlan;
use super::generation::{Links, Node, Operation, Origin, Root};
use super::ledger;
use super::paths;
use super::paths::invalid;
use super::walk;
use crate::sha256_hex;
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;

pub(super) struct HeldStages<'a> {
    pub(super) plan: &'a GenerationPlan,
    pub(super) parents: &'a [File],
    pub(super) sealed: &'a File,
    pub(super) escrow: &'a File,
    pub(super) ledger: &'a File,
}

#[derive(Debug, Eq, PartialEq, serde::Serialize)]
pub(super) struct ScopeSeal {
    plan_sha256: String,
    sources: Vec<paths::Identity>,
    escrow: paths::Identity,
    ledger: paths::Identity,
}

impl HeldStages<'_> {
    pub(super) fn capture_seal(&self) -> io::Result<ScopeSeal> {
        if self.parents.len() != self.plan.roots.len() {
            return Err(invalid("retirement source count differs"));
        }
        let escrow = paths::properties(self.escrow)?;
        let ledger = paths::properties(self.ledger)?;
        for (prop, file) in [(escrow, self.escrow), (ledger, self.ledger)] {
            paths::owned(prop, true)?;
            paths::no_acl(file, true)?;
            if prop.mode & 0o7777 != 0o700 {
                return Err(invalid("retirement stages must be private"));
            }
        }
        let sources = self
            .parents
            .iter()
            .map(|file| {
                let source = paths::properties(file)?;
                paths::owned(source, true)?;
                if !source.identity.same_mount(escrow.identity) {
                    return Err(invalid("retirement source on another mount"));
                }
                Ok(source.identity)
            })
            .collect::<io::Result<Vec<_>>>()?;
        if ledger.identity == escrow.identity
            || !ledger.identity.same_mount(escrow.identity)
            || sources.contains(&ledger.identity)
            || sources.contains(&escrow.identity)
        {
            return Err(invalid("invalid or overlapping retirement namespaces"));
        }
        Ok(ScopeSeal {
            plan_sha256: self.plan.digest()?,
            sources,
            escrow: escrow.identity,
            ledger: ledger.identity,
        })
    }

    pub(super) fn verify_scope(&self, expected: &ScopeSeal) -> io::Result<()> {
        if &self.capture_seal()? != expected {
            return Err(invalid("retirement namespace identity changed"));
        }
        let expected = serde_json::to_vec(expected).map_err(invalid)?;
        if paths::bounded_bytes(self.sealed, 64 * 1024)? != expected
            || self.sealed.metadata()?.nlink() != 1
        {
            return Err(invalid("retirement scope does not have an immutable seal"));
        }
        Ok(())
    }

    /// An interrupt while applying a durable intent intentionally leaves
    /// the odd prefix. The next process may continue only that operation
    /// after independent identity and exact ledger readback.
    #[cfg(test)]
    fn execute(&self, checkpoint: impl Fn(usize) -> io::Result<()>) -> io::Result<String> {
        self.execute_guarded(|| Ok(()), checkpoint)
    }
    pub(super) fn execute_guarded(
        &self,
        guard: impl Fn() -> io::Result<()>,
        checkpoint: impl Fn(usize) -> io::Result<()>,
    ) -> io::Result<String> {
        let seal = self.capture_seal()?;
        let order = self.plan.operations();
        let expected = self.plan.expectations()?;
        loop {
            guard()?;
            self.verify_scope(&seal)?;
            let records = ledger::read_prefix(self.ledger, &seal.plan_sha256, &expected)?;
            let complete = records.len() / 2;
            let pending = !records.len().is_multiple_of(2);
            self.verify_objects(complete, pending, &order)?;
            let Some(operation) = order.get(complete).copied() else {
                let tip = records
                    .last()
                    .ok_or_else(|| invalid("empty completed retirement"))?;
                return Ok(sha256_hex(tip));
            };
            if complete == 0 && !pending {
                self.verify_original_content()?;
            }
            if !pending {
                ledger::append_expected(self.ledger, &seal.plan_sha256, &expected, &records)?;
            }
            let now = ledger::read_prefix(self.ledger, &seal.plan_sha256, &expected)?;
            if now.len() != complete * 2 + 1 {
                return Err(invalid("missing exact pending retirement intent"));
            }
            self.verify_scope(&seal)?;
            let workspace_links = self.verify_objects(complete, true, &order)?;
            guard()?;
            self.apply(operation, workspace_links)?;
            checkpoint(complete)?;
            guard()?;
            self.verify_objects(complete, true, &order)?;
            ledger::append_expected(self.ledger, &seal.plan_sha256, &expected, &now)?;
        }
    }

    fn verify_original_content(&self) -> io::Result<()> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        for (index, root) in self.plan.roots.iter().enumerate() {
            let leaf = CString::new(root.leaf.as_str()).map_err(invalid)?;
            let source = walk::optional(&self.parents[index], &leaf)?
                .ok_or_else(|| invalid("retirement source changed before stage"))?;
            walk::verify_bytes(&source, &root.nodes, deadline)?;
        }
        Ok(())
    }
    fn apply(&self, operation: Operation, workspace_links: u64) -> io::Result<()> {
        match operation {
            Operation::Stage(index) => {
                let root = &self.plan.roots[index];
                let original = CString::new(root.leaf.as_str()).map_err(invalid)?;
                let destination = Self::destination(index)?;
                if walk::optional(&self.parents[index], &original)?.is_some() {
                    escrow::stage_verified(
                        &self.parents[index],
                        &original,
                        self.escrow,
                        &destination,
                        root.root_node()?.properties,
                    )?;
                } else {
                    // Already moved after the durable intent; verify both
                    // namespace parents again and complete the same intent.
                    self.parents[index].sync_all()?;
                    self.escrow.sync_all()?;
                }
                Ok(())
            }
            Operation::Delete(index, node) => {
                let root = &self.plan.roots[index];
                walk::delete_exact(
                    self.escrow,
                    &Self::destination(index)?,
                    &root.nodes,
                    &root.nodes[node],
                    workspace_links,
                )
            }
        }
    }

    fn destination(index: usize) -> io::Result<CString> {
        CString::new(format!("root-{index}")).map_err(invalid)
    }

    fn verify_objects(
        &self,
        complete: usize,
        pending: bool,
        operations: &[Operation],
    ) -> io::Result<u64> {
        let mut actual_escrow = BTreeSet::new();
        let mut workspace = None;
        let mut links = 0_u64;
        for (index, root) in self.plan.roots.iter().enumerate() {
            let destination = Self::destination(index)?;
            let staged = walk::optional(self.escrow, &destination)?;
            if staged.is_some() {
                actual_escrow.insert(destination.as_bytes().to_vec());
            }
            let original = CString::new(root.leaf.as_str()).map_err(invalid)?;
            let source = walk::optional(&self.parents[index], &original)?;
            let staged_required = index < complete;
            let may_stage = pending && operations.get(complete) == Some(&Operation::Stage(index));
            let remaining = root
                .nodes
                .iter()
                .enumerate()
                .filter_map(|(n, node)| {
                    let target = Operation::Delete(index, n);
                    (!operations[..complete].contains(&target))
                        .then_some((node, pending && operations.get(complete) == Some(&target)))
                })
                .collect::<Vec<_>>();
            let may_clear = remaining.len() == 1 && remaining[0].1;
            let selected = match (source.as_ref(), staged.as_ref()) {
                (Some(original), None) if !staged_required => Some(original),
                (None, Some(staged)) if staged_required || may_stage => Some(staged),
                (None, None) if staged_required && (remaining.is_empty() || may_clear) => None,
                _ => {
                    return Err(invalid(
                        "retirement roots disagree with immutable stage history",
                    ));
                }
            };
            let Some(selected) = selected else { continue };
            walk::verify_tree(selected, &remaining)?;
            if !self.has_workspace_alias(root, index, &remaining)? {
                continue;
            }
            links = links
                .checked_add(1)
                .ok_or_else(|| invalid("workspace alias overflow"))?;
            if root.origin == Origin::Workspace {
                workspace = Some(selected.try_clone()?);
            }
        }
        if paths::names(self.escrow, actual_escrow.len())? != actual_escrow {
            return Err(invalid("unrecognized object in retirement escrow"));
        }
        if let Some(backing) = workspace {
            if backing.metadata()?.nlink() != links {
                return Err(invalid(
                    "retirement workspace aliases do not match the plan",
                ));
            }
        } else if links != 0 {
            return Err(invalid("retirement lost workspace backing before aliases"));
        }
        Ok(links)
    }
    fn has_workspace_alias(
        &self,
        root: &Root,
        index: usize,
        remaining: &[(&Node, bool)],
    ) -> io::Result<bool> {
        let Some((node, may_absent)) = remaining
            .iter()
            .find(|(node, _)| node.links == Links::Workspace)
        else {
            return Ok(false);
        };
        if !may_absent {
            return Ok(true);
        }
        walk::target_absent(self.escrow, &Self::destination(index)?, &root.nodes, node)
            .map(|absent| !absent)
    }
}

#[cfg(test)]
mod tests;
