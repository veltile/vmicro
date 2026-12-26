//! Closed request and receipt vocabulary.
use super::grammar::{self, MAX_OUTPUT_BYTES, SCHEMA, WireError};
use serde::{Deserialize, Serialize};

/// Exact declared target, not an authenticated scope or root path.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct TargetKey {
    /// Expected project owner derived from canonical manifest path.
    pub owner: String,
    /// Declared machine name; not a root runtime alias.
    pub machine: String,
    /// Generation identifier.
    pub generation: String,
    /// Exact run attempt identifier.
    pub attempt: String,
    /// Expected disk identifier.
    pub disk_id: String,
    /// Canonical home-relative declared manifest path.
    pub manifest_rel: String,
    /// Hash of exact declared manifest bytes.
    pub manifest_sha256: String,
}
impl TargetKey {
    /// Validate lexical shape, not ownership.
    ///
    /// # Errors
    /// Rejects malformed identifiers or paths.
    pub(in crate::host_worker) fn validate(&self) -> Result<(), WireError> {
        if !self
            .owner
            .strip_prefix('p')
            .is_some_and(|owner| grammar::fixed_hex(owner, 32))
            || !grammar::machine_name(&self.machine)
            || ![&self.generation, &self.attempt, &self.disk_id]
                .into_iter()
                .all(|id| grammar::fixed_hex(id, 16))
            || !grammar::relative(&self.manifest_rel)
            || !grammar::fixed_hex(&self.manifest_sha256, 32)
        {
            return Err(WireError::Identity);
        }
        Ok(())
    }
    /// Digest the exact canonical target tuple.
    ///
    /// # Errors
    /// Refuses an invalid target or encoding.
    pub(in crate::host_worker) fn sha256(&self) -> Result<String, WireError> {
        self.validate()?;
        Ok(grammar::digest(&grammar::canonical(self)?))
    }
}

/// Broker-minted challenge retained on a single native stream.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct SessionBinding {
    /// Installed broker identity.
    pub installation: String,
    /// Exact host kernel boot identifier.
    pub host_boot_id: String,
    /// Current broker incarnation.
    pub broker_incarnation: String,
    /// Fresh broker challenge.
    pub session_nonce: String,
    /// Fresh request nonce, echoed from Open.
    pub request_nonce: String,
    /// Exact canonical target digest.
    pub target_sha256: String,
    /// Admission deadline in host BOOTTIME milliseconds.
    pub deadline_ms: u64,
}
impl SessionBinding {
    /// Validate exact challenge shape without asserting native custody.
    ///
    /// # Errors
    /// Rejects invalid identifiers or a zero deadline.
    pub(in crate::host_worker) fn validate(&self) -> Result<(), WireError> {
        if !grammar::fixed_hex(&self.installation, 16)
            || !grammar::boot_id(&self.host_boot_id)
            || ![
                &self.broker_incarnation,
                &self.session_nonce,
                &self.request_nonce,
                &self.target_sha256,
            ]
            .into_iter()
            .all(|x| grammar::fixed_hex(x, 32))
            || self.deadline_ms == 0
        {
            return Err(WireError::Identity);
        }
        Ok(())
    }
}

/// Closed runtime log source, never a caller-supplied file path.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::host_worker) enum LogKind {
    /// Bounded provider log.
    Provider,
    /// Authenticated guest-agent journal.
    GuestAgent,
}

/// One permitted request; no arbitrary provider arguments or path commands.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::host_worker) enum Operation {
    /// Fresh Create; exactly one retained read-only manifest descriptor.
    Create,
    /// Observe exact target state without creating a new attempt.
    Status,
    /// Execute an explicitly admitted guest command.
    Exec {
        /// Expected retained Ready commit hash.
        commit_sha256: String,
        /// Guest argv, never shell-interpreted by the host.
        argv: Vec<String>,
        /// Guest command timeout in milliseconds.
        timeout_ms: u32,
    },
    /// Read one guest counters sample.
    Stats {
        /// Expected retained Ready commit hash.
        commit_sha256: String,
    },
    /// Read one bounded guest log page.
    Logs {
        /// Expected retained Ready commit hash.
        commit_sha256: String,
        /// Exact log source.
        log_kind: LogKind,
        /// Monotonic cursor for this exact attempt and source.
        cursor: Option<u64>,
        /// Maximum decoded bytes returned for this page.
        max_bytes: u32,
    },
    /// Checked normal Stop; no force flag exists.
    Stop {
        /// Expected retained Ready commit hash.
        commit_sha256: String,
    },
    /// Retire only the exact qualified terminal for this target.
    Purge {
        /// Exact v3 normal-stop terminal hash.
        terminal_v3_sha256: String,
    },
}
impl Operation {
    /// Validate request bounds and exact proof references.
    ///
    /// # Errors
    /// Refuses invalid arguments or missing identity references.
    pub(in crate::host_worker) fn validate(&self, target: &TargetKey) -> Result<(), WireError> {
        target.validate()?;
        match self {
            Self::Create if target.disk_id != target.attempt => Err(WireError::Mismatch),
            Self::Create | Self::Status => Ok(()),
            Self::Exec {
                commit_sha256,
                argv,
                timeout_ms,
            } => {
                require_commit(commit_sha256)?;
                validate_argv(argv, *timeout_ms)
            }
            Self::Stats { commit_sha256 } | Self::Stop { commit_sha256 } => {
                require_commit(commit_sha256)
            }
            Self::Logs {
                commit_sha256,
                max_bytes,
                ..
            } => {
                require_commit(commit_sha256)?;
                if !usize::try_from(*max_bytes).is_ok_and(|n| (1..=MAX_OUTPUT_BYTES).contains(&n)) {
                    return Err(WireError::Bounds);
                }
                Ok(())
            }
            Self::Purge { terminal_v3_sha256 } => require_commit(terminal_v3_sha256),
        }
    }
    /// Exact descriptor count for the command phase.
    #[must_use]
    pub(in crate::host_worker) const fn descriptor_count(&self) -> usize {
        match self {
            Self::Create => 1,
            _ => 0,
        }
    }
}
fn require_commit(value: &str) -> Result<(), WireError> {
    if !grammar::fixed_hex(value, 32) {
        return Err(WireError::Identity);
    }
    Ok(())
}
fn validate_argv(argv: &[String], timeout_ms: u32) -> Result<(), WireError> {
    if argv.is_empty()
        || argv.len() > 64
        || argv[0].is_empty()
        || !(1..=120_000).contains(&timeout_ms)
        || argv
            .iter()
            .any(|arg| arg.len() > 4096 || arg.contains('\0'))
        || argv.iter().map(String::len).sum::<usize>() > MAX_OUTPUT_BYTES
    {
        return Err(WireError::Bounds);
    }
    Ok(())
}

/// Two-phase request carried on one authenticated stream.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::host_worker) enum Request {
    /// Open challenge; no descriptor.
    Open {
        /// Exact protocol schema.
        schema: String,
        /// Exact declared target.
        target: TargetKey,
        /// Fresh request nonce.
        request_nonce: String,
    },
    /// One command; descriptor rules follow its operation.
    Command {
        /// Exact protocol schema.
        schema: String,
        /// Exact retained broker challenge.
        session: SessionBinding,
        /// Same declared target as Open.
        target: TargetKey,
        /// Typed operation.
        command: Operation,
    },
}
impl Request {
    /// Parse and validate canonical request bytes.
    ///
    /// # Errors
    /// Rejects noncanonical data, shape or field mismatches.
    #[cfg(test)]
    pub(in crate::host_worker) fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        let request: Self = grammar::parse(bytes)?;
        request.validate()?;
        Ok(request)
    }
    /// Validate and encode the exact request.
    ///
    /// # Errors
    /// Rejects invalid identities, operation or frame bounds.
    #[cfg(test)]
    pub(in crate::host_worker) fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        grammar::canonical(self)
    }
    pub(super) fn validate(&self) -> Result<(), WireError> {
        match self {
            Self::Open {
                schema,
                target,
                request_nonce,
            } => {
                if schema != SCHEMA || !grammar::fixed_hex(request_nonce, 32) {
                    return Err(WireError::Identity);
                }
                target.validate()
            }
            Self::Command {
                schema,
                session,
                target,
                command,
            } => {
                if schema != SCHEMA {
                    return Err(WireError::Identity);
                }
                session.validate()?;
                if target.sha256()? != session.target_sha256 {
                    return Err(WireError::Mismatch);
                }
                command.validate(target)
            }
        }
    }
}

/// Exact broker refusal category, without private diagnostics.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::host_worker) enum HoldReason {
    /// Request not valid.
    Invalid,
    /// Authority or custody mismatch.
    Identity,
    /// Durable authority state corrupt.
    Corrupt,
    /// Host capacity unavailable.
    Capacity,
    /// Resource sample unavailable.
    UnknownHeadroom,
    /// Existing operation holds the scope.
    Busy,
    /// No complete qualification for this operation.
    Unsupported,
    /// Enrolled policy denies it.
    PolicyDenied,
    /// No exact ready target.
    NotReady,
    /// No exact enrolled target.
    NotFound,
}

/// Observed authenticated guest capabilities.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct GuestCapabilities {
    /// Exact peer protocol is authenticated.
    pub peer_v2: bool,
    /// Guest execution channel is available.
    pub exec2: bool,
    /// Guest flush channel is available.
    pub flush: bool,
}

/// Exact committed launch evidence, not a numeric process identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct ReadyReceipt {
    /// Exact committed launch hash.
    pub commit_sha256: String,
    /// Durable broker dispatch identity.
    pub dispatch_id: String,
    /// Authenticated guest capabilities.
    pub capabilities: GuestCapabilities,
}
impl ReadyReceipt {
    pub(super) fn validate(&self) -> Result<(), WireError> {
        require_commit(&self.commit_sha256)?;
        require_commit(&self.dispatch_id)?;
        if !self.capabilities.peer_v2 || !self.capabilities.flush {
            return Err(WireError::Mismatch);
        }
        Ok(())
    }
}

/// Normal child wait kind; signals and other states are never terminal proof.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::host_worker) enum WaitKind {
    /// Actual normal child exit (`CLD_EXITED`).
    Exited,
}

/// Checked stopped proof with preserved flush and normal child wait.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct StoppedReceipt {
    /// Exact qualified v3 terminal receipt hash.
    pub terminal_v3_sha256: String,
    /// Exact admitted launch commit hash.
    pub commit_sha256: String,
    /// Exact guest flush evidence hash.
    pub flush_receipt_sha256: String,
    /// Native normal-child wait disposition.
    pub wait_kind: WaitKind,
    /// Native exit status; must be exactly zero.
    pub wait_code: u8,
}
impl StoppedReceipt {
    pub(super) fn validate(&self) -> Result<(), WireError> {
        for digest in [
            &self.terminal_v3_sha256,
            &self.commit_sha256,
            &self.flush_receipt_sha256,
        ] {
            require_commit(digest)?;
        }
        if self.wait_code != 0 {
            return Err(WireError::Mismatch);
        }
        Ok(())
    }
}

/// Exact runtime state observation, not a new effect permit.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::host_worker) enum Observation {
    /// Committed and guest ready.
    Ready {
        /// Exact ready evidence.
        ready: ReadyReceipt,
    },
    /// Checked stopped state.
    Stopped {
        /// Exact stopped evidence.
        stopped: StoppedReceipt,
    },
    /// Exact completed retirement observed without repeating Purge.
    Purged {
        /// Exact stopped terminal hash.
        terminal_v3_sha256: String,
        /// Exact completed retirement hash.
        retirement_sha256: String,
    },
    /// State cannot be proven; no adoption or retry.
    Uncertain,
}

/// Guest exit data, distinct from management failure.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::host_worker) enum GuestExit {
    /// Normal guest command exit.
    Code {
        /// Exact exit code.
        code: u8,
    },
    /// Guest signal.
    Signal {
        /// Exact signal in the range 1..64.
        signal: u8,
    },
}

/// Guest counters; absent values are never invented zeros.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct GuestSample {
    /// Cumulative CPU ticks.
    pub cpu_total_ticks: Option<u64>,
    /// Cumulative busy CPU ticks.
    pub cpu_busy_ticks: Option<u64>,
    /// Guest uptime in milliseconds.
    pub uptime_ms: Option<u64>,
    /// Guest total memory in bytes.
    pub mem_total_bytes: Option<u64>,
    /// Guest available memory in bytes.
    pub mem_available_bytes: Option<u64>,
}
impl GuestSample {
    pub(super) fn validate(&self) -> Result<(), WireError> {
        if self
            .cpu_busy_ticks
            .zip(self.cpu_total_ticks)
            .is_some_and(|(b, t)| b > t)
            || self
                .mem_available_bytes
                .zip(self.mem_total_bytes)
                .is_some_and(|(a, t)| a > t)
        {
            return Err(WireError::Mismatch);
        }
        Ok(())
    }
}

/// Typed operation outcome; only actual root evidence can support success.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::host_worker) enum Outcome {
    /// Refused before dispatch.
    Hold {
        /// Redacted refusal category.
        reason: HoldReason,
    },
    /// Outcome cannot be established; never automatically resend.
    Uncertain {
        /// Known durable dispatch identity, if available.
        dispatch_id: Option<String>,
    },
    /// Fresh Create committed and ready.
    Ready {
        /// Actual ready evidence.
        ready: ReadyReceipt,
    },
    /// Exact read-only status observation.
    Observed {
        /// Observed exact state.
        state: Observation,
    },
    /// Completed guest command with binary-safe output.
    ExecResult {
        /// Exact admitted commit.
        commit_sha256: String,
        /// Guest exit, never mapped from host failure.
        exit: GuestExit,
        /// Lowercase hexadecimal stdout bytes.
        stdout_hex: String,
        /// Lowercase hexadecimal stderr bytes.
        stderr_hex: String,
    },
    /// Guest counters page; absent sample means unavailable.
    StatsPage {
        /// Exact admitted commit.
        commit_sha256: String,
        /// Actual guest sample when available.
        sample: Option<GuestSample>,
    },
    /// Bounded log page, no raw filesystem path.
    LogsPage {
        /// Exact admitted commit.
        commit_sha256: String,
        /// Lowercase hexadecimal log bytes.
        bytes_hex: String,
        /// Exact requested log source.
        log_kind: LogKind,
        /// Monotonic next cursor if incomplete.
        next_cursor: Option<u64>,
        /// Indicates that earlier data is no longer available.
        gap: bool,
        /// Indicates the bounded response was truncated.
        truncated: bool,
        /// Indicates that the page completes the read.
        complete: bool,
    },
    /// Normal checked Stop with exact proof.
    Stopped {
        /// Actual stopped evidence.
        stopped: StoppedReceipt,
    },
    /// Exact retirement after complete durable provider evidence.
    Purged {
        /// Exact stopped terminal hash.
        terminal_v3_sha256: String,
        /// Exact completed retirement hash.
        retirement_sha256: String,
    },
}

/// Opening challenge or one terminal response on the same stream.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::host_worker) enum Reply {
    /// Challenge; no effect has been authorized by these bytes.
    Opened {
        /// Protocol schema.
        schema: String,
        /// Broker challenge.
        session: SessionBinding,
    },
    /// Refusal before opening a challenge.
    RefusedOpen {
        /// Protocol schema.
        schema: String,
        /// Echo of the original Open nonce.
        request_nonce: String,
        /// Echo of the canonical declared target digest.
        target_sha256: String,
        /// Redacted refusal category.
        reason: HoldReason,
    },
    /// One terminal typed response.
    Completed {
        /// Protocol schema.
        schema: String,
        /// Exact original challenge.
        session: SessionBinding,
        /// Exact original target digest.
        target_sha256: String,
        /// Typed actual outcome.
        outcome: Outcome,
    },
}
impl Reply {
    /// Parse canonical reply bytes, not yet a verified native receipt.
    ///
    /// # Errors
    /// Rejects malformed response shape and lexical identities.
    #[cfg(test)]
    pub(in crate::host_worker) fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        let reply: Self = grammar::parse(bytes)?;
        reply.validate()?;
        Ok(reply)
    }
    /// Validate and encode a reply for the shared wire.
    ///
    /// # Errors
    /// Rejects malformed responses and excessive frames.
    #[cfg(test)]
    pub(in crate::host_worker) fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        grammar::canonical(self)
    }
    pub(super) fn validate(&self) -> Result<(), WireError> {
        match self {
            Self::Opened { schema, session } => {
                if schema != SCHEMA {
                    return Err(WireError::Identity);
                }
                session.validate()
            }
            Self::RefusedOpen {
                schema,
                request_nonce,
                target_sha256,
                ..
            } => {
                if schema != SCHEMA
                    || !grammar::fixed_hex(request_nonce, 32)
                    || !grammar::fixed_hex(target_sha256, 32)
                {
                    return Err(WireError::Identity);
                }
                Ok(())
            }
            Self::Completed {
                schema,
                session,
                target_sha256,
                outcome,
            } => {
                if schema != SCHEMA || target_sha256 != &session.target_sha256 {
                    return Err(WireError::Mismatch);
                }
                session.validate()?;
                outcome.validate()
            }
        }
    }
}
impl Outcome {
    pub(super) fn validate(&self) -> Result<(), WireError> {
        match self {
            Self::Hold { .. }
            | Self::Observed {
                state: Observation::Uncertain,
            } => Ok(()),
            Self::Uncertain { dispatch_id } => {
                dispatch_id.as_deref().map_or(Ok(()), require_commit)
            }
            Self::Ready { ready }
            | Self::Observed {
                state: Observation::Ready { ready },
            } => ready.validate(),
            Self::Stopped { stopped }
            | Self::Observed {
                state: Observation::Stopped { stopped },
            } => stopped.validate(),
            Self::ExecResult {
                commit_sha256,
                exit,
                stdout_hex,
                stderr_hex,
            } => {
                require_commit(commit_sha256)?;
                validate_exec_result(*exit, stdout_hex, stderr_hex)
            }
            Self::StatsPage {
                commit_sha256,
                sample,
            } => {
                require_commit(commit_sha256)?;
                sample.as_ref().map_or(Ok(()), GuestSample::validate)
            }
            Self::LogsPage {
                commit_sha256,
                bytes_hex,
                next_cursor,
                complete,
                ..
            } => {
                require_commit(commit_sha256)?;
                validate_log_page(bytes_hex, *next_cursor, *complete)
            }
            Self::Purged {
                terminal_v3_sha256,
                retirement_sha256,
            }
            | Self::Observed {
                state:
                    Observation::Purged {
                        terminal_v3_sha256,
                        retirement_sha256,
                    },
            } => {
                require_commit(terminal_v3_sha256)?;
                require_commit(retirement_sha256)
            }
        }
    }
}

fn validate_exec_result(
    exit: GuestExit,
    stdout_hex: &str,
    stderr_hex: &str,
) -> Result<(), WireError> {
    if !grammar::binary_hex(stdout_hex)
        || !grammar::binary_hex(stderr_hex)
        || stdout_hex.len().saturating_add(stderr_hex.len()) > MAX_OUTPUT_BYTES * 2
        || matches!(exit, GuestExit::Signal { signal } if !(1..=64).contains(&signal))
    {
        return Err(WireError::Bounds);
    }
    Ok(())
}

fn validate_log_page(
    bytes_hex: &str,
    next_cursor: Option<u64>,
    complete: bool,
) -> Result<(), WireError> {
    if !grammar::binary_hex(bytes_hex)
        || bytes_hex.len() > MAX_OUTPUT_BYTES * 2
        || complete != next_cursor.is_none()
        || next_cursor.is_some_and(|c| c == 0)
        || (!complete && bytes_hex.is_empty())
    {
        return Err(WireError::Bounds);
    }
    Ok(())
}
