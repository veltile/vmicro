//! Bounded generation cleanup plan. Records are observations; an execution
//! scope still needs the exact held launch/terminal authority.
use super::ledger::{ExpectedCheckpoint, Phase};
use super::paths::{self, Identity, Properties, invalid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::io;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Origin {
    Jail,
    Slot,
    Workspace,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Links {
    Directory,
    Single,
    Workspace,
    Pinned,
}

/// Relative path from the staged root; empty path means the root itself.
/// Components must be the plan's exact observed names, not runtime input.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Node {
    pub(super) relative: Vec<String>,
    pub(super) properties: Properties,
    pub(super) rdev: u64,
    pub(super) links: Links,
    pub(super) sha256: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Root {
    pub(super) origin: Origin,
    pub(super) leaf: String,
    pub(super) nodes: Vec<Node>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GenerationPlan {
    pub(super) authority_sha256: String,
    pub(super) roots: Vec<Root>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operation {
    Stage(usize),
    Delete(usize, usize),
}

impl GenerationPlan {
    pub(super) fn verify(&self) -> io::Result<()> {
        if !super::plan::hex(&self.authority_sha256, 64) || !(3..=34).contains(&self.roots.len()) {
            return Err(invalid("invalid generation root count or authority digest"));
        }
        let last = self.roots.len() - 1;
        if self.roots[last].origin != Origin::Workspace
            || self.roots[last - 1].origin != Origin::Slot
            || self.roots[..last - 1]
                .iter()
                .any(|root| root.origin != Origin::Jail)
        {
            return Err(invalid("invalid generation root order"));
        }
        let mut roots = BTreeSet::new();
        let mut objects: BTreeMap<(u64, u64), (&Node, usize)> = BTreeMap::new();
        for (index, root) in self.roots.iter().enumerate() {
            root.verify()?;
            if !roots.insert(&root.leaf) {
                return Err(invalid("duplicate generation root"));
            }
            verify_aliases(root, index, &mut objects)?;
        }
        let workspace = self.roots[last].root_node()?;
        let key = (
            workspace.properties.identity.device,
            workspace.properties.identity.inode,
        );
        let Some((node, count)) = objects.get(&key) else {
            return Err(invalid("workspace absent from plan"));
        };
        if node.links != Links::Workspace || *count != last {
            return Err(invalid(
                "workspace alias count must match one root and every retained jail",
            ));
        }
        for (index, root) in self.roots.iter().enumerate() {
            let links = root
                .nodes
                .iter()
                .filter(|node| node.links == Links::Workspace)
                .collect::<Vec<_>>();
            let count = usize::from(index != last - 1);
            if links.len() != count
                || links
                    .iter()
                    .any(|link| link.properties.identity != workspace.properties.identity)
            {
                return Err(invalid("unexpected generation workspace link"));
            }
        }
        Ok(())
    }
    pub(super) fn digest(&self) -> io::Result<String> {
        self.verify()?;
        super::plan::hash(self)
    }
    pub(super) fn operations(&self) -> Vec<Operation> {
        let mut result = (0..self.roots.len())
            .map(Operation::Stage)
            .collect::<Vec<_>>();
        for (root, subtree) in self.roots.iter().enumerate() {
            result.extend((0..subtree.nodes.len()).map(|node| Operation::Delete(root, node)));
        }
        result
    }
    pub(super) fn expectations(&self) -> io::Result<Vec<ExpectedCheckpoint>> {
        let mut expected = Vec::new();
        for operation in self.operations() {
            let (node, intent, done) = match operation {
                Operation::Stage(root) => (
                    self.roots[root].root_node()?,
                    Phase::StageIntent,
                    Phase::StageDone,
                ),
                Operation::Delete(root, node) => (
                    &self.roots[root].nodes[node],
                    Phase::DeleteIntent,
                    Phase::DeleteDone,
                ),
            };
            expected.push(ExpectedCheckpoint::new(node.properties.identity, intent));
            expected.push(ExpectedCheckpoint::new(node.properties.identity, done));
        }
        Ok(expected)
    }

    pub(super) fn require_terminal_output_witness(
        &self,
        witness: crate::firecracker_retirement::RetirementLogWitness,
    ) -> io::Result<()> {
        if self.roots.len() != 3 || witness.log == witness.audit {
            return Err(invalid(
                "private retirement requires one exact catalog jail",
            ));
        }
        let jail = &self.roots[0];
        if jail.origin != Origin::Jail {
            return Err(invalid("private retirement lacks jail"));
        }
        for (leaf, expected, mode) in [
            ("jailer.log", witness.log, 0o600),
            ("jailer.log.audit.json", witness.audit, 0o400),
        ] {
            let node = jail
                .nodes
                .iter()
                .find(|node| node.relative == [leaf])
                .ok_or_else(|| invalid("private retirement omits original output"))?;
            let observed = node.properties.identity;
            if (
                observed.device,
                observed.inode,
                observed.mount,
                observed.birth_seconds,
                observed.birth_nanos,
            ) != (
                expected.device,
                expected.inode,
                expected.mount,
                expected.birth_seconds,
                expected.birth_nanos,
            ) || node.properties.user != 0
                || node.properties.mode & 0o7777 != mode
                || node.links != Links::Single
                || node.sha256.is_none()
            {
                return Err(invalid("private retirement output witness differs"));
            }
        }
        Ok(())
    }

    pub(super) fn workspace_identity(&self) -> io::Result<Identity> {
        Ok(self
            .roots
            .last()
            .ok_or_else(|| invalid("workspace root missing"))?
            .root_node()?
            .properties
            .identity)
    }
}

impl Root {
    pub(super) fn root_node(&self) -> io::Result<&Node> {
        self.nodes
            .last()
            .filter(|node| node.relative.is_empty())
            .ok_or_else(|| invalid("generation root missing"))
    }
    fn verify(&self) -> io::Result<()> {
        paths::leaf(&CString::new(self.leaf.as_str()).map_err(invalid)?)?;
        if !(1..=160).contains(&self.nodes.len())
            || (self.origin == Origin::Workspace && self.nodes.len() != 1)
        {
            return Err(invalid("generation subtree inventory bound"));
        }
        let root = self.root_node()?;
        if (self.origin == Origin::Workspace) != (root.links == Links::Workspace) {
            return Err(invalid("generation root type mismatch"));
        }
        if self.origin != Origin::Workspace && root.links != Links::Directory {
            return Err(invalid("non-directory generation root"));
        }
        let mut names = BTreeSet::new();
        for node in &self.nodes {
            node.verify()?;
            if !root
                .properties
                .identity
                .same_mount(node.properties.identity)
                || !names.insert(&node.relative)
                || self.nodes.iter().any(|other| {
                    other.relative.len() > node.relative.len()
                        && other.relative.starts_with(&node.relative)
                        && !names.contains(&other.relative)
                })
            {
                return Err(invalid("duplicate or non-bottom-up subtree entry"));
            }
            if !node.relative.is_empty() && !self.has_parent(node) {
                return Err(invalid("missing planned parent"));
            }
        }
        Ok(())
    }
    fn has_parent(&self, node: &Node) -> bool {
        let parent = &node.relative[..node.relative.len() - 1];
        self.nodes
            .iter()
            .any(|candidate| candidate.relative == parent && candidate.links == Links::Directory)
    }
}

impl Node {
    fn verify(&self) -> io::Result<()> {
        if self.relative.len() > 12 || self.properties.identity.inode == 0 {
            return Err(invalid("invalid cleanup relative path or inode"));
        }
        for part in &self.relative {
            paths::leaf(&CString::new(part.as_str()).map_err(invalid)?)?;
        }
        let kind = self.properties.mode & libc::S_IFMT;
        let expected = match self.links {
            Links::Directory => kind == libc::S_IFDIR && self.sha256.is_none() && self.rdev == 0,
            Links::Workspace => kind == libc::S_IFREG && self.sha256.is_none() && self.rdev == 0,
            Links::Pinned => {
                kind == libc::S_IFREG
                    && self
                        .sha256
                        .as_deref()
                        .is_some_and(|s| super::plan::hex(s, 64))
                    && self.rdev == 0
            }
            Links::Single => match kind {
                libc::S_IFREG => {
                    self.sha256
                        .as_deref()
                        .is_some_and(|s| super::plan::hex(s, 64))
                        && self.rdev == 0
                }
                libc::S_IFSOCK => self.sha256.is_none() && self.rdev == 0,
                libc::S_IFCHR => self.sha256.is_none() && self.rdev != 0,
                _ => false,
            },
        };
        if !expected {
            return Err(invalid("invalid cleanup entry type or digest"));
        }
        Ok(())
    }
}

fn verify_aliases<'a>(
    root: &'a Root,
    index: usize,
    objects: &mut BTreeMap<(u64, u64), (&'a Node, usize)>,
) -> io::Result<()> {
    let mut local = BTreeSet::new();
    for node in &root.nodes {
        let key = (
            node.properties.identity.device,
            node.properties.identity.inode,
        );
        if !local.insert(key) {
            return Err(invalid("alias within one retained subtree"));
        }
        if let Some((old, count)) = objects.get_mut(&key) {
            if !matches!(node.links, Links::Workspace | Links::Pinned)
                || old.links != node.links
                || old.properties != node.properties
                || old.sha256 != node.sha256
            {
                return Err(invalid("unknown cross-attempt alias"));
            }
            *count += 1;
        } else {
            objects.insert(key, (node, 1));
        }
        if node.links == Links::Pinned && root.origin != Origin::Jail {
            return Err(invalid(format!("pinned image link outside jail {index}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod log_witness_tests {
    use super::{GenerationPlan, Identity, Links, Node, Origin, Properties, Root};
    use crate::firecracker_retirement::{RetirementLogWitness, RetirementOutputSeal};

    fn seal(inode: u64) -> RetirementOutputSeal {
        RetirementOutputSeal {
            device: 1,
            inode,
            mount: 2,
            birth_seconds: 3,
            birth_nanos: 4,
        }
    }
    fn node(leaf: &str, stamp: RetirementOutputSeal, mode: u32) -> Node {
        Node {
            relative: vec![leaf.into()],
            properties: Properties {
                identity: Identity {
                    device: stamp.device,
                    inode: stamp.inode,
                    mount: stamp.mount,
                    birth_seconds: stamp.birth_seconds,
                    birth_nanos: stamp.birth_nanos,
                },
                user: 0,
                group: 0,
                mode: libc::S_IFREG | mode,
            },
            rdev: 0,
            links: Links::Single,
            sha256: Some("a".repeat(64)),
        }
    }
    #[test]
    fn private_retirement_requires_exact_original_terminal_output_pair() {
        let witness = RetirementLogWitness {
            log: seal(10),
            audit: seal(11),
        };
        let mut plan = GenerationPlan {
            authority_sha256: "b".repeat(64),
            roots: vec![
                Root {
                    origin: Origin::Jail,
                    leaf: "jail".into(),
                    nodes: vec![
                        node("jailer.log", witness.log, 0o600),
                        node("jailer.log.audit.json", witness.audit, 0o400),
                    ],
                },
                Root {
                    origin: Origin::Slot,
                    leaf: "slot".into(),
                    nodes: vec![],
                },
                Root {
                    origin: Origin::Workspace,
                    leaf: "workspace".into(),
                    nodes: vec![],
                },
            ],
        };
        assert!(plan.require_terminal_output_witness(witness).is_ok());
        let stale = RetirementLogWitness {
            audit: seal(12),
            ..witness
        };
        assert!(plan.require_terminal_output_witness(stale).is_err());
        plan.roots[0].nodes[1].properties.mode = libc::S_IFREG | 0o600;
        assert!(plan.require_terminal_output_witness(witness).is_err());
        plan.roots[0].nodes.pop();
        assert!(plan.require_terminal_output_witness(witness).is_err());
    }
}
