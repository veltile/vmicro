//! Privileged worker entry boundary. No public CLI or pathname bearer permit.

#![allow(
    clippy::redundant_pub_crate,
    reason = "Private binary worker boundary requires restricted visibility under unreachable_pub"
)]

mod anchor;
#[cfg(target_arch = "aarch64")]
mod operation;
#[cfg(target_arch = "aarch64")]
pub(super) const OP_INTERNAL: &str = operation::INTERNAL;

pub(super) fn operation_entry() -> Result<u8, String> {
    operation::entry()
}
mod authority;
mod resources;
mod semantic;
mod spec;
mod wire;

use crate::firecracker::{
    CgroupSeal, DirectLaunchGuard, EnrolledPins, EnrolledToolSeal, HeldProviderCgroup,
    LaunchPreflight, PendingChildSeal, PreflightPaths, preflight_enrolled_launch,
};
use crate::firecracker_launch_journal::{Binding, PublishedIntent};
use crate::{ResolvedPaths, SpawnInput};
use authority::{Entrance, HeldAuthority};
use serde::Serialize;
use spec::CanonicalWorkerSpec;
use std::path::Path;
use std::{fs::File, io};

pub(super) const INTERNAL: &str = "__host-worker-v3";

#[derive(Debug)]
struct EnrolledTools {
    firecracker: String,
    jailer: String,
    mkfs: String,
    version: String,
    seals: [EnrolledToolSeal; 3],
    uid: u32,
    gid: u32,
}

/// Non-clone, one-shot worker admission. Only the independently enrolled
/// native authorization module may construct it after independent v3 replay
/// and immutable one-shot consumption.
#[derive(Debug)]
pub(super) struct VerifiedDispatch {
    spec: CanonicalWorkerSpec,
    paths: ResolvedPaths,
    tools: EnrolledTools,
    authority: HeldAuthority,
    provider_cgroup: HeldProviderCgroup,
    ready: Option<File>,
    ready_identity: ReadyIdentity,
}

#[derive(Debug, Serialize)]
pub(super) struct ReadyIdentity {
    dispatch_id: [u8; 32],
    event_sha256: [u8; 32],
    challenge: [u8; 32],
    consumed_sha256: [u8; 32],
    exec_allowed: bool,
}

impl VerifiedDispatch {
    pub(super) fn verify(&self) -> Result<(), String> {
        self.provider_cgroup
            .verify()
            .map_err(|error| error.to_string())?;
        let record = self.authority.verify().map_err(|error| error.to_string())?;
        let canonical = record.worker_spec().map_err(|error| error.to_string())?;
        if canonical.input() != self.spec.input()
            || !record.matches_tool_enrollment(
                [
                    &self.tools.firecracker,
                    &self.tools.jailer,
                    &self.tools.mkfs,
                ],
                &self.tools.seals,
            )
            || record.ready_identity()
                != (
                    self.ready_identity.dispatch_id,
                    self.ready_identity.event_sha256,
                    self.ready_identity.challenge,
                )
        {
            return Err("HOLD: independently held worker record differs".into());
        }
        if self.paths.state_dir != self.spec.engine()
            || self.authority.engine() != self.spec.engine()
            || self.authority.scope() != self.spec.scope()
            || self.ready_identity.dispatch_id == [0; 32]
            || self.ready_identity.event_sha256 == [0; 32]
            || self.ready_identity.challenge == [0; 32]
            || self.ready_identity.consumed_sha256 != self.authority.consumed_digest()
            || self.ready_identity.exec_allowed != self.authority.exec_allowed()
        {
            return Err("HOLD: worker scope or immutable dispatch changed".into());
        }
        self.spec.check_layout()
    }

    pub(super) const fn paths(&self) -> &ResolvedPaths {
        &self.paths
    }
    pub(super) const fn binding(&self) -> &Binding {
        self.spec.binding()
    }
    pub(super) fn input(&self) -> &[u8] {
        self.spec.input()
    }
    pub(super) fn launch_spec(&self) -> Result<SpawnInput, String> {
        self.spec.launch_spec()
    }
    pub(super) const fn kernel(&self) -> &File {
        self.authority.kernel()
    }
    pub(super) const fn rootfs(&self) -> &File {
        self.authority.rootfs()
    }
    pub(super) const fn take_ready(&mut self) -> Option<File> {
        self.ready.take()
    }
    pub(super) const fn ready_identity(&self) -> &ReadyIdentity {
        &self.ready_identity
    }

    pub(super) const fn launch_guard<'a, 'b>(
        &'a self,
        intent: &'a PublishedIntent<'b>,
    ) -> WorkerLaunchGuard<'a, 'b> {
        WorkerLaunchGuard {
            dispatch: self,
            intent,
        }
    }

    fn verify_provider_admission(&self) -> io::Result<()> {
        self.verify().map_err(io::Error::other)?;
        self.authority
            .verify_provider_admission(&self.provider_cgroup)
    }

    pub(super) fn prepare(&self) -> Result<LaunchPreflight, String> {
        self.verify()?;
        self.authority
            .verify_assets()
            .map_err(|error| error.to_string())?;
        let prepared = preflight_enrolled_launch(
            PreflightPaths {
                state: self.spec.engine(),
                firecracker: Path::new("/usr/libexec/veltile/firecracker"),
                jailer: Path::new("/usr/libexec/veltile/jailer"),
                mkfs: Path::new("/usr/libexec/veltile/mkfs.ext4"),
            },
            &crate::jail_short_id(&self.binding().attempt),
            &EnrolledPins {
                firecracker: &self.tools.firecracker,
                jailer: &self.tools.jailer,
                mkfs: &self.tools.mkfs,
                version: &self.tools.version,
                seals: &self.tools.seals,
                uid: self.tools.uid,
                gid: self.tools.gid,
            },
            &crate::hash_file,
        )?;
        let (_, _, fcbytes) = self
            .authority
            .verify()
            .map_err(|error| error.to_string())?
            .asset_sizes();
        prepared.verify_provider_extent(fcbytes, &crate::hash_file)?;
        Ok(prepared)
    }
}

/// A launch guard pairs the held immutable intent with the non-clone verified
/// worker dispatch. There is no positive constructor independent of the worker.
pub(super) struct WorkerLaunchGuard<'a, 'b> {
    dispatch: &'a VerifiedDispatch,
    intent: &'a PublishedIntent<'b>,
}
impl DirectLaunchGuard for WorkerLaunchGuard<'_, '_> {
    fn verify_provider_admission(&self) -> io::Result<()> {
        self.dispatch.verify_provider_admission()
    }
    fn provider_cgroup(&self) -> io::Result<&HeldProviderCgroup> {
        self.dispatch.provider_cgroup.verify()?;
        Ok(&self.dispatch.provider_cgroup)
    }
    fn persist_pending_provider(
        &self,
        child: PendingChildSeal,
        cgroup: CgroupSeal,
        outputs: [&File; 2],
    ) -> io::Result<()> {
        self.dispatch.verify().map_err(io::Error::other)?;
        if cgroup != self.dispatch.provider_cgroup.seal() {
            return Err(io::Error::other("HOLD: pending provider cgroup differs"));
        }
        let (binding, boot, cid, intent_sha256) = self.intent.pending_dispatch_intent()?;
        if binding != self.dispatch.binding() {
            return Err(io::Error::other("HOLD: pending provider intent differs"));
        }
        self.dispatch.authority.persist_pending_provider(
            wire::PendingProviderInput {
                binding,
                boot,
                cid,
                intent_sha256: &intent_sha256,
                child,
                cgroup,
                logs: HeldAuthority::observe_provider_outputs(outputs)?,
            },
            outputs,
        )
    }
    fn verify_effect_scope(&self, state: &Path, jail: &str) -> io::Result<()> {
        self.dispatch.verify().map_err(io::Error::other)?;
        self.intent.verify_effect_scope(state, jail)
    }
    fn prepare_effect_jail(&self, state: &Path, jail: &str) -> io::Result<()> {
        self.verify_effect_scope(state, jail)?;
        self.intent.prepare_effect_jail(state, jail)
    }
    fn stage_effect_assets(&self) -> io::Result<()> {
        self.dispatch.verify().map_err(io::Error::other)?;
        self.intent.stage_effect_assets()
    }
    fn verify_effect_assets(&self) -> io::Result<()> {
        self.dispatch.verify().map_err(io::Error::other)?;
        self.intent.verify_effect_assets()
    }
    fn open_supervised_jailer_log(
        &self,
        state: &Path,
        jail: &str,
        firecracker: &Path,
    ) -> io::Result<File> {
        self.verify_effect_scope(state, jail)?;
        self.intent
            .open_supervised_jailer_log(state, jail, firecracker)
    }
    fn open_supervised_jailer_audit(
        &self,
        state: &Path,
        jail: &str,
        firecracker: &Path,
    ) -> io::Result<File> {
        self.verify_effect_scope(state, jail)?;
        self.intent
            .open_supervised_jailer_audit(state, jail, firecracker)
    }
    fn verify_supervised_jailer_outputs(
        &self,
        state: &Path,
        jail: &str,
        firecracker: &Path,
        outputs: [&File; 2],
    ) -> io::Result<()> {
        self.verify_effect_scope(state, jail)?;
        self.intent
            .verify_supervised_jailer_outputs(state, jail, firecracker, outputs)
    }
}

fn authorize(entrance: Entrance) -> Result<VerifiedDispatch, String> {
    entrance.authorize().map_err(|error| error.to_string())
}

pub(super) fn entry() -> Result<u8, String> {
    if !cfg!(target_arch = "aarch64")
        || std::env::args_os().count() != 2
        || std::env::vars_os().next().is_some()
    {
        return Err("HOLD: private worker requires fixed ARM64 argv and empty environment".into());
    }
    // SAFETY: observe only the process credentials.
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
        return Err("HOLD: private worker requires independently enrolled root broker".into());
    }
    let entrance = Entrance::open().map_err(|error| error.to_string())?;
    let dispatch = authorize(entrance)?;
    Ok(crate::spawn_firecracker_owned(dispatch))
}

#[cfg(test)]
pub(super) const fn ready_identity_fixture() -> ReadyIdentity {
    ReadyIdentity {
        dispatch_id: [1; 32],
        event_sha256: [2; 32],
        challenge: [3; 32],
        consumed_sha256: [4; 32],
        exec_allowed: false,
    }
}
