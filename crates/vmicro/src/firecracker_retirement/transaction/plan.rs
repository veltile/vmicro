//! Exact held inventory; a serialized record is evidence, not an unlink permit.
mod capture;
mod policy;
use super::paths::{Identity, Properties, invalid};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io;

pub(super) use capture::require_acl_absent as require_held_acl_absent;
pub(crate) use capture::{HeldJailInventory, capture_jail_inventory};
pub(crate) use policy::JailPath;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InventoryEntry {
    path: JailPath,
    properties: Properties,
    // Socket/device metadata only; workspace contents are mutable. Immutable
    // assets and bounded jailer records carry the original byte fingerprint.
    rdev: u64,
    links: u64,
    size: u64,
    content_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JailInventory {
    entries: Vec<InventoryEntry>,
    digest: String,
}

impl JailInventory {
    fn new(entries: Vec<InventoryEntry>) -> io::Result<Self> {
        let digest = hash(&entries)?;
        let inventory = Self { entries, digest };
        inventory.validate_shape()?;
        Ok(inventory)
    }

    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }

    /// Validate a persisted record structurally; never grants deletion.
    pub(crate) fn validate(&self) -> io::Result<()> {
        self.validate_shape()?;
        // A structural toy jail is not a recorded real Firecracker launch.
        for path in [
            JailPath::JailerLog,
            JailPath::Executable,
            JailPath::Pid,
            JailPath::ApiSocket,
            JailPath::VsockSocket,
            JailPath::Dev,
            JailPath::Kvm,
            JailPath::Urandom,
            JailPath::Net,
            JailPath::Tun,
        ] {
            self.identity_at(path)?;
        }
        Ok(())
    }

    fn validate_shape(&self) -> io::Result<()> {
        if !(4..=160).contains(&self.entries.len())
            || !self
                .entries
                .windows(2)
                .all(|pair| pair[0].path < pair[1].path)
            || self.digest != hash(&self.entries)?
        {
            return Err(invalid("invalid or noncanonical retirement inventory"));
        }
        let first = self
            .entries
            .first()
            .ok_or_else(|| invalid("empty inventory"))?;
        if first.path != JailPath::Attempt {
            return Err(invalid("retirement inventory lacks attempt root"));
        }
        for entry in &self.entries {
            if !entry
                .properties
                .identity
                .same_mount(first.properties.identity)
                || entry.properties.identity.inode == 0
                || self
                    .entries
                    .iter()
                    .filter(|other| other.properties.identity == entry.properties.identity)
                    .count()
                    != 1
                || !entry.path.valid_shape(&entry.properties, entry.rdev)
                || entry
                    .content_sha256
                    .as_deref()
                    .is_some_and(|sha| !hex(sha, 64))
                || entry.path.has_content_hash() != entry.content_sha256.is_some()
                || entry
                    .path
                    .parent()
                    .is_some_and(|parent| !self.entries.iter().any(|e| e.path == parent))
            {
                return Err(invalid("unsupported or aliased retirement inventory entry"));
            }
        }
        for path in [
            JailPath::Attempt,
            JailPath::Root,
            JailPath::Run,
            JailPath::Kernel,
            JailPath::Rootfs,
            JailPath::Workspace,
        ] {
            if !self.entries.iter().any(|entry| entry.path == path) {
                return Err(invalid("retirement inventory lacks required object"));
            }
        }
        Ok(())
    }

    /// Compare authenticated live handoff against a current held retirement
    /// observation. A missing or new socket is not silently accepted; a
    /// future typed terminal-specific absence policy must prove it first.
    pub(super) fn historical_root(
        &self,
        held: &HeldJailInventory,
        leaf: String,
    ) -> io::Result<super::generation::Root> {
        self.validate()?;
        held.record().validate()?;
        self.historical_root_from_observation(held.record(), leaf)
    }

    fn historical_root_from_observation(
        &self,
        observed: &Self,
        leaf: String,
    ) -> io::Result<super::generation::Root> {
        use super::generation::{Links, Node, Origin, Root};
        self.validate_shape()?;
        observed.validate_shape()?;
        if self.entries.len() != observed.entries.len() {
            return Err(invalid(
                "retained jail inventory has missing or new objects",
            ));
        }
        let mut nodes = Vec::with_capacity(observed.entries.len());
        for (prior, current) in self.entries.iter().zip(&observed.entries) {
            if prior.path != current.path
                || prior.properties != current.properties
                || prior.rdev != current.rdev
                || (prior.path != JailPath::JailerLog
                    && prior.content_sha256 != current.content_sha256)
            {
                return Err(invalid("retained jail object or immutable content differs"));
            }
            let links = match current.path {
                JailPath::Workspace => Links::Workspace,
                JailPath::Kernel | JailPath::Rootfs => Links::Pinned,
                path if path.directory() => Links::Directory,
                _ => Links::Single,
            };
            if links == Links::Single && (prior.links != 1 || current.links != 1) {
                return Err(invalid("retained unshared jail object alias differs"));
            }
            nodes.push(Node {
                relative: current.path.relative(),
                properties: current.properties,
                rdev: current.rdev,
                links,
                sha256: current.content_sha256.clone(),
            });
        }
        nodes.sort_by(|a, b| {
            b.relative
                .len()
                .cmp(&a.relative.len())
                .then_with(|| a.relative.cmp(&b.relative))
        });
        Ok(Root {
            origin: Origin::Jail,
            leaf,
            nodes,
        })
    }

    #[cfg(test)]
    pub(super) fn fixture_historical_root(
        &self,
        held: &HeldJailInventory,
        leaf: String,
    ) -> io::Result<super::generation::Root> {
        self.historical_root_from_observation(held.record(), leaf)
    }

    /// Verify a persisted pre-purge plan against the original authenticated
    /// live inventory. Do not infer new authority from current absence.
    pub(super) fn verify_retirement_root(&self, root: &super::generation::Root) -> io::Result<()> {
        use super::generation::{Links, Origin};
        self.validate()?;
        if root.origin != Origin::Jail || root.nodes.len() != self.entries.len() {
            return Err(invalid(
                "recovery jail plan shape differs from authenticated inventory",
            ));
        }
        for entry in &self.entries {
            let relative = entry.path.relative();
            let node = root
                .nodes
                .iter()
                .find(|n| n.relative == relative)
                .ok_or_else(|| invalid("recovery plan omits authenticated jail entry"))?;
            let links = match entry.path {
                JailPath::Workspace => Links::Workspace,
                JailPath::Kernel | JailPath::Rootfs => Links::Pinned,
                path if path.directory() => Links::Directory,
                _ => Links::Single,
            };
            if node.properties != entry.properties
                || node.rdev != entry.rdev
                || node.links != links
                || (entry.path != JailPath::JailerLog && node.sha256 != entry.content_sha256)
                || (entry.path == JailPath::JailerLog
                    && node.sha256.as_deref().is_none_or(|sha| !hex(sha, 64)))
            {
                return Err(invalid(
                    "recovery plan contradicts authenticated jail object",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn bind_launch_objects(
        &self,
        attempt: crate::purge_history::DirectoryIdentity,
        root: crate::purge_history::DirectoryIdentity,
        run: crate::purge_history::DirectoryIdentity,
        workspace: crate::purge_history::DirectoryIdentity,
    ) -> io::Result<()> {
        self.validate()?;
        for (path, expected) in [
            (JailPath::Attempt, attempt),
            (JailPath::Root, root),
            (JailPath::Run, run),
            (JailPath::Workspace, workspace),
        ] {
            let actual = self.identity_at(path)?;
            if actual.device != expected.device || actual.inode != expected.inode {
                return Err(invalid("jail inventory differs from launch witness"));
            }
        }
        Ok(())
    }

    pub(super) fn identity_at(&self, path: JailPath) -> io::Result<Identity> {
        self.entries
            .iter()
            .find(|entry| entry.path == path)
            .map(|entry| entry.properties.identity)
            .ok_or_else(|| invalid("missing retirement inventory identity"))
    }

    pub(super) fn same_workspace(&self, workspace: &File) -> io::Result<bool> {
        Ok(super::paths::properties(workspace)?.identity
            == self.identity_at(JailPath::Workspace)?)
    }
}

pub(super) fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub(super) fn hash<T: Serialize + ?Sized>(value: &T) -> io::Result<String> {
    Ok(crate::sha256_hex(
        &serde_json::to_vec(value).map_err(invalid)?,
    ))
}
