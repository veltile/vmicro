//! Bind a canonical reply to one exact request on the retained stream.
#[cfg(test)]
use super::{MAX_AUTH_MS, SessionBinding};
use super::{Operation, Outcome, Reply, Request, WireError};

/// Check the opening challenge against the request and installation.
///
/// The returned challenge is not authentication or effect authorization.
///
/// # Errors
/// Refuses mismatched identity, deadline or typed refusal.
#[cfg(test)]
pub(in crate::host_worker) fn check_opened(
    reply: Reply,
    open: &Request,
    installation: &str,
    boot: &str,
    now_ms: u64,
) -> Result<SessionBinding, WireError> {
    open.validate()?;
    reply.validate()?;
    let Request::Open {
        target,
        request_nonce,
        ..
    } = open
    else {
        return Err(WireError::Mismatch);
    };
    match reply {
        Reply::Opened { session, .. } => {
            session.validate()?;
            if session.installation != installation
                || session.host_boot_id != boot
                || &session.request_nonce != request_nonce
                || session.target_sha256 != target.sha256()?
            {
                return Err(WireError::Mismatch);
            }
            if session.deadline_ms <= now_ms
                || session.deadline_ms.saturating_sub(now_ms) > MAX_AUTH_MS
            {
                return Err(WireError::Deadline);
            }
            Ok(session)
        }
        Reply::RefusedOpen {
            request_nonce: nonce,
            target_sha256,
            ..
        } if nonce == *request_nonce && target_sha256 == target.sha256()? => {
            Err(WireError::Refused)
        }
        _ => Err(WireError::Mismatch),
    }
}

/// Check the one terminal response against the exact admitted command.
///
/// A typed success is meaningful only with actual native broker custody.
///
/// # Errors
/// Refuses mismatched challenge, operation or proof references.
pub(in crate::host_worker) fn check_completed(
    reply: Reply,
    command: &Request,
) -> Result<Outcome, WireError> {
    command.validate()?;
    reply.validate()?;
    let Request::Command {
        session: expected,
        target,
        command,
        ..
    } = command
    else {
        return Err(WireError::Mismatch);
    };
    let Reply::Completed {
        session,
        target_sha256,
        outcome,
        ..
    } = reply
    else {
        return Err(WireError::Mismatch);
    };
    if &session != expected || target_sha256 != target.sha256()? {
        return Err(WireError::Mismatch);
    }
    outcome.validate()?;
    if !matches_operation(command, &outcome) {
        return Err(WireError::Mismatch);
    }
    Ok(outcome)
}

fn matches_operation(command: &Operation, outcome: &Outcome) -> bool {
    match (command, outcome) {
        (_, Outcome::Hold { .. } | Outcome::Uncertain { .. })
        | (Operation::Create, Outcome::Ready { .. })
        | (Operation::Status, Outcome::Observed { .. }) => true,
        (
            Operation::Exec { commit_sha256, .. },
            Outcome::ExecResult {
                commit_sha256: observed,
                ..
            },
        )
        | (
            Operation::Stats { commit_sha256 },
            Outcome::StatsPage {
                commit_sha256: observed,
                ..
            },
        ) => commit_sha256 == observed,
        (
            Operation::Logs {
                commit_sha256,
                log_kind,
                cursor,
                max_bytes,
            },
            Outcome::LogsPage {
                commit_sha256: observed,
                bytes_hex,
                log_kind: observed_kind,
                next_cursor,
                complete,
                ..
            },
        ) => {
            commit_sha256 == observed
                && log_kind == observed_kind
                && usize::try_from(*max_bytes).is_ok_and(|limit| bytes_hex.len() / 2 <= limit)
                && (*complete || next_cursor.is_some_and(|next| next > cursor.unwrap_or(0)))
        }
        (Operation::Stop { commit_sha256 }, Outcome::Stopped { stopped }) => {
            commit_sha256 == &stopped.commit_sha256
        }
        (
            Operation::Purge { terminal_v3_sha256 },
            Outcome::Purged {
                terminal_v3_sha256: observed,
                ..
            },
        ) => terminal_v3_sha256 == observed,
        _ => false,
    }
}
