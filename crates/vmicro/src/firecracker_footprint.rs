//! Versioned Firecracker footprint. Structural checks never grant permission
//! to stop a process or remove a filesystem object; callers must separately
//! verify each receipt and live filesystem identity under the lifecycle lock.

use std::{collections::HashSet, path::Path};

use serde::{Deserialize, Serialize};

use super::{FirecrackerLayout, firecracker_layout};

const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_ATTEMPTS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Schema {
    #[serde(rename = "veltile.dev/firecracker-provider-footprint/v2")]
    V2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MachineBinding {
    pub(crate) name: String,
    pub(crate) owner_run_id: String,
    pub(crate) generation: String,
    pub(crate) disk_id: String,
}

impl MachineBinding {
    fn validate(&self) -> Result<(), String> {
        let (name, owner) = (&self.name, &self.owner_run_id);
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || [
                ".",
                "..",
                "locks",
                "receipts",
                "images",
                "reservations",
                "terminals",
            ]
            .contains(&name.as_str())
        {
            return Err("invalid Firecracker footprint machine name".into());
        }
        if owner.trim() != owner
            || owner.is_empty()
            || owner.len() > 256
            || owner.chars().any(char::is_control)
        {
            return Err("invalid Firecracker footprint owner".into());
        }
        if self.generation.is_empty()
            || self.generation.len() > 64
            || !self.generation.bytes().all(|b| b.is_ascii_hexdigit())
            || !valid_id(&self.disk_id)
        {
            return Err("invalid Firecracker footprint generation or disk identity".into());
        }
        Ok(())
    }
}

fn valid_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObjectIdentity {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) uid: u32,
}

impl ObjectIdentity {
    fn key(self) -> (u64, u64) {
        (self.device, self.inode)
    }

    fn validate(self) -> Result<(), String> {
        if self.inode == 0 {
            return Err("missing Firecracker filesystem identity".into());
        }
        Ok(())
    }
}

fn record_identity(ids: &mut HashSet<(u64, u64)>, object: ObjectIdentity) -> Result<(), String> {
    object.validate()?;
    if !ids.insert(object.key()) {
        return Err("duplicate Firecracker filesystem identity".into());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JailIdentity {
    pub(crate) attempt_directory: ObjectIdentity,
    pub(crate) root_directory: ObjectIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessIdentity {
    pub(crate) pid: u32,
    pub(crate) start_ticks: u64,
    pub(crate) pid_namespace_device: u64,
    pub(crate) pid_namespace_inode: u64,
}

impl ProcessIdentity {
    fn validate(&self) -> Result<(), String> {
        if self.pid <= 1
            || i32::try_from(self.pid).is_err()
            || self.start_ticks == 0
            || self.pid_namespace_inode == 0
        {
            return Err("invalid Firecracker process identity".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TerminalReceiptRef {
    pub(crate) sha256: String,
}

impl TerminalReceiptRef {
    fn validate(&self) -> Result<(), String> {
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid Firecracker terminal receipt digest".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum AttemptPhase {
    Reserved,
    Prepared {
        jail: JailIdentity,
    },
    LaunchUncertain {
        jail: JailIdentity,
    },
    Running {
        jail: JailIdentity,
        process: ProcessIdentity,
    },
    Terminal {
        jail: JailIdentity,
        process: ProcessIdentity,
        receipt: TerminalReceiptRef,
    },
}

impl AttemptPhase {
    fn jail(&self) -> Option<&JailIdentity> {
        match self {
            Self::Reserved => None,
            Self::Prepared { jail }
            | Self::LaunchUncertain { jail }
            | Self::Running { jail, .. }
            | Self::Terminal { jail, .. } => Some(jail),
        }
    }

    fn accepts(&self, next: &Self) -> bool {
        match (self, next) {
            (Self::Reserved, Self::Prepared { .. }) => true,
            (Self::Prepared { jail }, Self::LaunchUncertain { jail: next }) => jail == next,
            (Self::LaunchUncertain { jail }, Self::Running { jail: next, .. }) => {
                // The jailer is documented to chown its existing chroot
                // directory to the configured VM UID. The adapter verifies
                // that owner; neither directory inode may be substituted.
                jail.attempt_directory == next.attempt_directory
                    && jail.root_directory.key() == next.root_directory.key()
            }
            (
                Self::Running { jail, process },
                Self::Terminal {
                    jail: next_jail,
                    process: next_process,
                    ..
                },
            ) => jail == next_jail && process == next_process,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Attempt {
    pub(crate) id: String,
    pub(crate) executable: String,
    pub(crate) status: AttemptPhase,
}

impl Attempt {
    pub(crate) fn reserved(id: String, executable: String) -> Self {
        Self {
            id,
            executable,
            status: AttemptPhase::Reserved,
        }
    }

    pub(crate) fn layout(
        &self,
        state: &Path,
        short_jail_id: &impl Fn(&str) -> String,
    ) -> Result<FirecrackerLayout, String> {
        if !valid_id(&self.id)
            || self.executable.is_empty()
            || self.executable.len() > 128
            || !self
                .executable
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err("invalid Firecracker footprint attempt or executable".into());
        }
        firecracker_layout(state, &self.executable, &short_jail_id(&self.id))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Footprint {
    schema: Schema,
    pub(crate) machine: MachineBinding,
    pub(crate) state_directory: ObjectIdentity,
    pub(crate) workspace: Option<ObjectIdentity>,
    attempts: Vec<Attempt>,
}

pub(crate) struct FootprintContext<'a, F> {
    pub(crate) state: &'a Path,
    pub(crate) machine: &'a MachineBinding,
    pub(crate) state_directory: ObjectIdentity,
    pub(crate) short_jail_id: F,
}

impl<F: Fn(&str) -> String> FootprintContext<'_, F> {
    pub(crate) fn workspace_name(&self) -> String {
        format!(
            "workspace-{}-{}.ext4",
            self.machine.name, self.machine.generation
        )
    }
}

/// Values for one observation request. None of these values are a removal token.
#[derive(Debug)]
pub(crate) struct TerminalObservation<'a> {
    pub(crate) attempt: &'a Attempt,
    pub(crate) jail: &'a JailIdentity,
    pub(crate) process: &'a ProcessIdentity,
    pub(crate) receipt: &'a TerminalReceiptRef,
    pub(crate) layout: FirecrackerLayout,
}

impl Footprint {
    pub(crate) fn reserve_first(
        context: &FootprintContext<'_, impl Fn(&str) -> String>,
        attempt: Attempt,
    ) -> Result<Self, String> {
        if !matches!(attempt.status, AttemptPhase::Reserved) {
            return Err("first Firecracker attempt must be reserved".into());
        }
        let footprint = Self {
            schema: Schema::V2,
            machine: context.machine.clone(),
            state_directory: context.state_directory,
            workspace: None,
            attempts: vec![attempt],
        };
        footprint.validate(context)?;
        Ok(footprint)
    }

    pub(crate) fn decode(
        bytes: &[u8],
        context: &FootprintContext<'_, impl Fn(&str) -> String>,
    ) -> Result<Self, String> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err("Firecracker footprint exceeds size limit".into());
        }
        let footprint: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("invalid or unsupported Firecracker footprint: {error}"))?;
        footprint.validate(context)?;
        Ok(footprint)
    }

    pub(crate) fn encode(
        &self,
        context: &FootprintContext<'_, impl Fn(&str) -> String>,
    ) -> Result<Vec<u8>, String> {
        self.validate(context)?;
        let bytes = serde_json::to_vec(self).map_err(|error| error.to_string())?;
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err("Firecracker footprint exceeds size limit".into());
        }
        Ok(bytes)
    }

    fn validate(
        &self,
        context: &FootprintContext<'_, impl Fn(&str) -> String>,
    ) -> Result<(), String> {
        self.machine.validate()?;
        self.state_directory.validate()?;
        if &self.machine != context.machine || self.state_directory != context.state_directory {
            return Err(
                "Firecracker footprint is outside the current machine or state identity".into(),
            );
        }
        let [older @ .., current] = self.attempts.as_slice() else {
            return Err("Firecracker footprint has no attempt".into());
        };
        if self.attempts.len() > MAX_ATTEMPTS {
            return Err("Firecracker footprint exceeds attempt history limit".into());
        }
        if older
            .iter()
            .any(|entry| !matches!(entry.status, AttemptPhase::Terminal { .. }))
        {
            return Err("Firecracker footprint has an unresolved historical attempt".into());
        }
        if self.workspace.is_none()
            && !(older.is_empty() && matches!(current.status, AttemptPhase::Reserved))
        {
            return Err("Firecracker footprint has no workspace identity".into());
        }
        let mut object_ids = HashSet::from([self.state_directory.key()]);
        if let Some(workspace) = self.workspace {
            record_identity(&mut object_ids, workspace)?;
        }
        let mut attempt_ids = HashSet::new();
        let mut paths = HashSet::new();
        for attempt in &self.attempts {
            if attempt.executable == self.machine.name
                || [
                    "locks",
                    "receipts",
                    "images",
                    "reservations",
                    "terminals",
                    "managed-starts",
                    "purge-v2",
                ]
                .contains(&attempt.executable.as_str())
            {
                return Err(
                    "Firecracker executable directory overlaps a protected state scope".into(),
                );
            }
            if !attempt_ids.insert(&attempt.id)
                || !paths.insert(
                    attempt
                        .layout(context.state, &context.short_jail_id)?
                        .attempt_dir,
                )
            {
                return Err("duplicate Firecracker attempt or jail path".into());
            }
            if let Some(jail) = attempt.status.jail() {
                record_identity(&mut object_ids, jail.attempt_directory)?;
                record_identity(&mut object_ids, jail.root_directory)?;
            }
            match &attempt.status {
                AttemptPhase::Running { process, .. } => process.validate()?,
                AttemptPhase::Terminal {
                    process, receipt, ..
                } => {
                    process.validate()?;
                    receipt.validate()?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The caller has already admitted the latest exact terminal receipt and
    /// is holding the lifecycle lock. Preserve all prior attempts.
    pub(crate) fn reserve_resume(
        &self,
        context: &FootprintContext<'_, impl Fn(&str) -> String>,
        predecessor: &str,
        attempt: Attempt,
    ) -> Result<Self, String> {
        let previous = self
            .attempts
            .last()
            .ok_or("Firecracker footprint has no attempt")?;
        if previous.id != predecessor
            || !matches!(previous.status, AttemptPhase::Terminal { .. })
            || !matches!(attempt.status, AttemptPhase::Reserved)
        {
            return Err("Firecracker Resume is not bound to the latest terminal attempt".into());
        }
        let mut updated = self.clone();
        updated.attempts.push(attempt);
        updated.validate(context)?;
        Ok(updated)
    }

    /// Prepare records the opened workspace. Later transitions cannot
    /// substitute the workspace, jail, or recorded running process.
    pub(crate) fn advance(
        &self,
        context: &FootprintContext<'_, impl Fn(&str) -> String>,
        attempt_id: &str,
        next: AttemptPhase,
        workspace: ObjectIdentity,
    ) -> Result<Self, String> {
        let mut updated = self.clone();
        let current = updated
            .attempts
            .last_mut()
            .ok_or("Firecracker footprint has no attempt")?;
        if current.id != attempt_id
            || !current.status.accepts(&next)
            || self.workspace.is_some_and(|current| current != workspace)
        {
            return Err("invalid Firecracker attempt transition or workspace substitution".into());
        }
        current.status = next;
        updated.workspace = Some(workspace);
        updated.validate(context)?;
        Ok(updated)
    }

    pub(crate) fn current(&self) -> Result<&Attempt, String> {
        self.attempts
            .last()
            .ok_or_else(|| "Firecracker footprint has no attempt".into())
    }

    /// Select every exact attempt for read-only verification. No effect may
    /// start until the caller has verified all returned observation requests.
    pub(crate) fn all_terminal(
        &self,
        context: &FootprintContext<'_, impl Fn(&str) -> String>,
        current_attempt_id: &str,
    ) -> Result<Vec<TerminalObservation<'_>>, String> {
        self.validate(context)?;
        if self.current()?.id != current_attempt_id {
            return Err("Firecracker Purge does not name the current attempt".into());
        }
        self.attempts
            .iter()
            .map(|attempt| {
                let AttemptPhase::Terminal {
                    jail,
                    process,
                    receipt,
                } = &attempt.status
                else {
                    return Err("Firecracker Purge has an unconfirmed terminal attempt".into());
                };
                Ok(TerminalObservation {
                    attempt,
                    jail,
                    process,
                    receipt,
                    layout: attempt.layout(context.state, &context.short_jail_id)?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const FIRST: &str = "b17eb00b5eedc0ffee00000000000001";
    const SECOND: &str = "b17eb00b5eedc0ffee00000000000002";
    const THIRD: &str = "asynchronous-non-owner-attempt";

    fn binding() -> MachineBinding {
        MachineBinding {
            name: "build-vm".into(),
            owner_run_id: "cycle-1".into(),
            generation: "beef0201".into(),
            disk_id: "11223344556677889900112233445566".into(),
        }
    }

    fn object(inode: u64) -> ObjectIdentity {
        ObjectIdentity {
            device: 12,
            inode,
            uid: 0,
        }
    }

    fn jail(first_inode: u64) -> JailIdentity {
        JailIdentity {
            attempt_directory: object(first_inode),
            root_directory: object(first_inode + 1),
        }
    }

    fn process(pid: u32, start_ticks: u64) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            start_ticks,
            pid_namespace_device: 4,
            pid_namespace_inode: 33,
        }
    }

    fn receipt(digit: &str) -> TerminalReceiptRef {
        TerminalReceiptRef {
            sha256: digit.repeat(64),
        }
    }

    fn short_jail_id(id: &str) -> String {
        // Independently pinned SHA-256 prefixes of the whole attempt.
        match id {
            FIRST => "f9fc6e81338a0497",
            SECOND => "c5474350eb4731c0",
            _ => panic!("unexpected test attempt"),
        }
        .into()
    }

    fn context(machine: &MachineBinding) -> FootprintContext<'_, impl Fn(&str) -> String> {
        FootprintContext {
            state: Path::new("/var/lib/vmicro"),
            machine,
            state_directory: object(1),
            short_jail_id,
        }
    }

    pub(crate) fn reserved(id: &str) -> Attempt {
        Attempt::reserved(id.into(), "firecracker".into())
    }

    fn complete(
        initial: &Footprint,
        context: &FootprintContext<'_, impl Fn(&str) -> String>,
        id: &str,
        terminal: (JailIdentity, ProcessIdentity, TerminalReceiptRef),
    ) -> Footprint {
        let (jail, process, receipt) = terminal;
        let workspace = object(20);
        initial
            .advance(
                context,
                id,
                AttemptPhase::Prepared { jail: jail.clone() },
                workspace,
            )
            .unwrap()
            .advance(
                context,
                id,
                AttemptPhase::LaunchUncertain { jail: jail.clone() },
                workspace,
            )
            .unwrap()
            .advance(
                context,
                id,
                AttemptPhase::Running {
                    jail: jail.clone(),
                    process: process.clone(),
                },
                workspace,
            )
            .unwrap()
            .advance(
                context,
                id,
                AttemptPhase::Terminal {
                    jail,
                    process,
                    receipt,
                },
                workspace,
            )
            .unwrap()
    }

    fn stopped_twice(context: &FootprintContext<'_, impl Fn(&str) -> String>) -> Footprint {
        let reserved_history = Footprint::reserve_first(context, reserved(FIRST)).unwrap();
        let stopped = complete(
            &reserved_history,
            context,
            FIRST,
            (jail(22), process(431, 774), receipt("a")),
        );
        let resumed = stopped
            .reserve_resume(context, FIRST, reserved(SECOND))
            .unwrap();
        complete(
            &resumed,
            context,
            SECOND,
            (jail(31), process(432, 847), receipt("b")),
        )
    }

    #[test]
    fn two_attempts_retain_distinct_terminal_receipts_and_authorized_paths() {
        let machine = binding();
        let context = context(&machine);
        let footprint = stopped_twice(&context);
        let encoded = footprint.encode(&context).unwrap();
        let restored = Footprint::decode(&encoded, &context).unwrap();
        assert_eq!(restored, footprint);
        assert_eq!(context.workspace_name(), "workspace-build-vm-beef0201.ext4");

        let requests = restored.all_terminal(&context, SECOND).unwrap();
        assert_eq!(requests.len(), 2);
        for (request, (id, suffix, root_inode, observed_process, expected_receipt)) in
            requests.iter().zip([
                (
                    FIRST,
                    "f9fc6e81338a0497",
                    23,
                    process(431, 774),
                    receipt("a"),
                ),
                (
                    SECOND,
                    "c5474350eb4731c0",
                    32,
                    process(432, 847),
                    receipt("b"),
                ),
            ])
        {
            assert_eq!(request.attempt.id, id);
            assert_eq!(request.jail.root_directory.inode, root_inode);
            assert_eq!(*request.process, observed_process);
            assert_eq!(*request.receipt, expected_receipt);
            assert_eq!(
                request.layout.jail_root,
                context.state.join("firecracker").join(suffix).join("root")
            );
        }
        assert!(
            restored.all_terminal(&context, FIRST).is_err(),
            "old receipt cannot purge current lifecycle"
        );
        assert!(
            restored
                .reserve_resume(&context, FIRST, reserved(SECOND))
                .is_err()
        );
    }

    #[test]
    fn unknown_legacy_and_foreign_manifests_are_not_adopted() {
        let machine = binding();
        let context = context(&machine);
        assert!(Footprint::decode(br#"{"provider":"firecracker","jails":["firecracker/f9fc6e81338a0497"],"workspace":"workspace-build-vm-beef0201.ext4"}"#, &context).is_err());
        assert!(Footprint::decode(&vec![b' '; MAX_MANIFEST_BYTES + 1], &context).is_err());

        let footprint = stopped_twice(&context);
        let bytes = footprint.encode(&context).unwrap();
        let mut foreign = machine.clone();
        foreign.owner_run_id = "other".into();
        let mut foreign_context = tests::context(&foreign);
        assert!(Footprint::decode(&bytes, &foreign_context).is_err());
        foreign_context.machine = &machine;
        foreign_context.state_directory = object(99);
        assert!(Footprint::decode(&bytes, &foreign_context).is_err());

        let mut raw: Value = serde_json::from_slice(&bytes).unwrap();
        raw["schema"] = json!("veltile.dev/firecracker-provider-footprint/v3");
        assert!(Footprint::decode(&serde_json::to_vec(&raw).unwrap(), &context).is_err());
        raw["schema"] = json!(Schema::V2);
        raw["attempts"][0]["status"]["host_path"] = json!("/arbitrary");
        assert!(Footprint::decode(&serde_json::to_vec(&raw).unwrap(), &context).is_err());
    }

    #[test]
    fn reserved_or_uncertain_attempts_cannot_be_retired_or_resumed() {
        let machine = binding();
        let context = context(&machine);
        let first = Footprint::reserve_first(&context, reserved(FIRST)).unwrap();
        assert!(
            first
                .reserve_resume(&context, FIRST, reserved(SECOND))
                .is_err()
        );
        assert!(first.all_terminal(&context, FIRST).is_err());
        assert!(
            first
                .advance(
                    &context,
                    FIRST,
                    AttemptPhase::Running {
                        jail: jail(22),
                        process: process(431, 774)
                    },
                    object(20)
                )
                .is_err()
        );
        let prepared = first
            .advance(
                &context,
                FIRST,
                AttemptPhase::Prepared { jail: jail(22) },
                object(20),
            )
            .unwrap();
        assert!(
            prepared
                .advance(
                    &context,
                    FIRST,
                    AttemptPhase::LaunchUncertain { jail: jail(200) },
                    object(20)
                )
                .is_err()
        );
        assert!(
            prepared
                .advance(
                    &context,
                    FIRST,
                    AttemptPhase::LaunchUncertain { jail: jail(22) },
                    object(200)
                )
                .is_err()
        );
        let uncertain = prepared
            .advance(
                &context,
                FIRST,
                AttemptPhase::LaunchUncertain { jail: jail(22) },
                object(20),
            )
            .unwrap();
        assert!(uncertain.all_terminal(&context, FIRST).is_err());
        assert!(
            uncertain
                .reserve_resume(&context, FIRST, reserved(SECOND))
                .is_err()
        );
    }

    #[test]
    fn terminal_transition_cannot_change_process_or_accept_an_invalid_receipt_digest() {
        let machine = binding();
        let context = context(&machine);
        let first = Footprint::reserve_first(&context, reserved(FIRST))
            .unwrap()
            .advance(
                &context,
                FIRST,
                AttemptPhase::Prepared { jail: jail(22) },
                object(20),
            )
            .unwrap()
            .advance(
                &context,
                FIRST,
                AttemptPhase::LaunchUncertain { jail: jail(22) },
                object(20),
            )
            .unwrap();
        assert!(
            first
                .advance(
                    &context,
                    FIRST,
                    AttemptPhase::Running {
                        jail: jail(22),
                        process: process(u32::MAX, 774)
                    },
                    object(20)
                )
                .is_err()
        );
        let running = first
            .advance(
                &context,
                FIRST,
                AttemptPhase::Running {
                    jail: jail(22),
                    process: process(431, 774),
                },
                object(20),
            )
            .unwrap();
        for (next_process, next_receipt) in [
            (process(431, 775), receipt("a")),
            (process(431, 774), receipt("X")),
        ] {
            let status = AttemptPhase::Terminal {
                jail: jail(22),
                process: next_process,
                receipt: next_receipt,
            };
            assert!(
                running
                    .advance(&context, FIRST, status, object(20))
                    .is_err()
            );
        }
    }

    #[test]
    fn duplicate_paths_identities_and_invalid_layouts_are_refused() {
        let machine = binding();
        let context = context(&machine);
        let first = Footprint::reserve_first(&context, reserved(FIRST)).unwrap();
        assert!(Footprint::reserve_first(&context, reserved(THIRD)).is_err());
        let mut invalid_exec = reserved(FIRST);
        invalid_exec.executable = "../firecracker".into();
        assert!(Footprint::reserve_first(&context, invalid_exec).is_err());
        let stopped = complete(
            &first,
            &context,
            FIRST,
            (jail(22), process(431, 774), receipt("a")),
        );
        assert!(
            stopped
                .reserve_resume(&context, FIRST, reserved(FIRST))
                .is_err()
        );

        let collision = FootprintContext {
            state: context.state,
            machine: context.machine,
            state_directory: context.state_directory,
            short_jail_id: |_: &str| "f9fc6e81338a0497".into(),
        };
        assert!(
            stopped
                .reserve_resume(&collision, FIRST, reserved(SECOND))
                .is_err()
        );

        let resumed = stopped
            .reserve_resume(&context, FIRST, reserved(SECOND))
            .unwrap();
        assert!(
            resumed
                .advance(
                    &context,
                    SECOND,
                    AttemptPhase::Prepared { jail: jail(22) },
                    object(20)
                )
                .is_err()
        );
        let mut invalid = stopped_twice(&context);
        invalid.attempts[0].status = AttemptPhase::LaunchUncertain { jail: jail(22) };
        assert!(invalid.encode(&context).is_err());
    }
}
