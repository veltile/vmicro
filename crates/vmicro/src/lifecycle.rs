//! Pure ownership proof and bound-stop decisions. Callers decode artifacts and
//! observe providers before constructing these values.

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunProof<'a> {
    pub name: &'a str,
    pub owner_run_id: Option<&'a str>,
    pub generation: Option<&'a str>,
    pub attempt_id: Option<&'a str>,
    pub disk_id: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProofVerdict {
    Valid,
    Missing,
    Invalid(&'static str),
    Unknown(&'static str),
}

/// What the runner directly observed; this does not assert causality of exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FirecrackerStopMode {
    RequestedSigtermAndTerminalObserved,
    GuestShutdownAcceptedAndTerminalObserved,
}

#[derive(serde::Deserialize)]
pub(crate) struct StopReceipt {
    pub name: String,
    pub owner_run_id: Option<String>,
    pub disk_id: Option<String>,
    pub attempt_id: Option<String>,
    pub generation: Option<String>,
    pub stopped_unix: u64,
    pub flush: String,
    pub schema: u8,
    pub firecracker_stop_mode: Option<FirecrackerStopMode>,
}

pub(crate) fn validate_run_proof(
    proof: &RunProof<'_>,
    record: Option<&crate::Instance>,
    receipt: Option<&StopReceipt>,
    disk_id: Option<&str>,
) -> ProofVerdict {
    if record.is_none() && receipt.is_none() {
        return ProofVerdict::Missing;
    }
    if let Some(record) = record {
        if proof
            .owner_run_id
            .is_some_and(|v| record.owner_run_id.as_deref() != Some(v))
            || proof
                .generation
                .is_some_and(|v| record.generation.as_deref() != Some(v))
            || proof
                .attempt_id
                .is_some_and(|v| record.attempt_id.as_deref() != Some(v))
            || proof
                .disk_id
                .is_some_and(|v| record.disk_id.as_deref() != Some(v))
        {
            return ProofVerdict::Invalid("record identity mismatch");
        }
        if proof.disk_id.is_some() && disk_id != proof.disk_id {
            return ProofVerdict::Invalid("disk identity mismatch");
        }
        return ProofVerdict::Valid;
    }
    let receipt = receipt.expect("checked above");
    if receipt.schema != 1 || receipt.stopped_unix == 0 {
        return ProofVerdict::Unknown("invalid receipt metadata");
    }
    if receipt.name != proof.name
        || proof
            .owner_run_id
            .is_some_and(|v| receipt.owner_run_id.as_deref() != Some(v))
        || proof
            .generation
            .is_some_and(|v| receipt.generation.as_deref() != Some(v))
        || proof
            .attempt_id
            .is_some_and(|v| receipt.attempt_id.as_deref() != Some(v))
        || proof
            .disk_id
            .is_some_and(|v| receipt.disk_id.as_deref() != Some(v))
    {
        return ProofVerdict::Invalid("receipt identity mismatch");
    }
    if proof.disk_id.is_some() && disk_id.is_some_and(|v| Some(v) != proof.disk_id) {
        return ProofVerdict::Invalid("disk identity mismatch");
    }
    ProofVerdict::Valid
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum LifecycleAction {
    Create,
    Resume,
    Stop,
    Purge,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LifecycleDecision {
    Proceed(LifecycleAction),
    Refuse(&'static str),
    Unknown(&'static str),
}

pub(crate) fn classify_lifecycle(
    action: LifecycleAction,
    record: bool,
    receipt: bool,
    disk: bool,
    proof: ProofVerdict,
) -> LifecycleDecision {
    match proof {
        ProofVerdict::Unknown(reason) => LifecycleDecision::Unknown(reason),
        ProofVerdict::Invalid(reason) => LifecycleDecision::Refuse(reason),
        ProofVerdict::Missing => LifecycleDecision::Refuse("ownership proof missing"),
        ProofVerdict::Valid => match action {
            LifecycleAction::Create if record || receipt || disk => {
                LifecycleDecision::Refuse("instance slot already exists")
            }
            LifecycleAction::Create => LifecycleDecision::Proceed(LifecycleAction::Create),
            LifecycleAction::Resume if disk && (record || receipt) => {
                LifecycleDecision::Proceed(LifecycleAction::Resume)
            }
            LifecycleAction::Resume => LifecycleDecision::Refuse("resume artifacts missing"),
            LifecycleAction::Stop if record || receipt => {
                LifecycleDecision::Proceed(LifecycleAction::Stop)
            }
            LifecycleAction::Stop => LifecycleDecision::Refuse("stop artifacts missing"),
            LifecycleAction::Purge if receipt && disk => {
                LifecycleDecision::Proceed(LifecycleAction::Purge)
            }
            LifecycleAction::Purge => LifecycleDecision::Refuse("purge proof incomplete"),
        },
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Binding<'a> {
    pub owner: Option<&'a str>,
    pub generation: Option<&'a str>,
    pub disk_id: Option<&'a str>,
    pub attempt_id: &'a str,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)]
pub(crate) enum Runtime {
    Absent,
    Live,
    Dead,
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Flush {
    Confirmed,
    Skipped,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Receipt<'a> {
    pub binding: Binding<'a>,
    pub provider_confirmed_stop: bool,
    pub flush: Flush,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReceiptState<'a> {
    Missing,
    Invalid,
    Present(Receipt<'a>),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) enum StopAction {
    BeginFlush,
    RequestShutdown,
    FinishMarkerCleanup,
    AlreadyStopped,
    Refuse(&'static str),
}

/// A historical stop acknowledgement verifies only caller-supplied
/// constraints. In particular an omitted disk is not an observed disk and
/// this result never authorizes cleanup or release of a reservation.
pub(crate) fn acknowledge_absent_stop(
    expected: Binding<'_>,
    receipt: ReceiptState<'_>,
    flush_required: bool,
) -> StopAction {
    match receipt {
        ReceiptState::Missing => StopAction::Refuse("terminal_proof_missing"),
        ReceiptState::Invalid => StopAction::Refuse("receipt_invalid"),
        ReceiptState::Present(receipt) => {
            let observed = receipt.binding;
            if expected.attempt_id != observed.attempt_id
                || expected.owner != observed.owner
                || expected
                    .generation
                    .is_some_and(|id| observed.generation != Some(id))
                || expected
                    .disk_id
                    .is_some_and(|id| observed.disk_id != Some(id))
            {
                StopAction::Refuse("foreign_attempt")
            } else if !receipt.provider_confirmed_stop {
                StopAction::Refuse("stop_not_confirmed")
            } else if flush_required && receipt.flush != Flush::Confirmed {
                StopAction::Refuse("flush_not_confirmed")
            } else {
                StopAction::AlreadyStopped
            }
        }
    }
}

#[cfg(any(unix, test))]
pub(crate) fn plan_stop(
    expected: Binding<'_>,
    runtime: Runtime,
    receipt: ReceiptState<'_>,
    flush_required: bool,
) -> StopAction {
    if runtime == Runtime::Unknown {
        return StopAction::Refuse("runtime_unknown");
    }
    if let ReceiptState::Invalid = receipt {
        return StopAction::Refuse("receipt_invalid");
    }
    let receipt = match receipt {
        ReceiptState::Present(r) if r.binding == expected => {
            if !r.provider_confirmed_stop {
                return StopAction::Refuse("stop_not_confirmed");
            }
            if flush_required && r.flush != Flush::Confirmed {
                return StopAction::Refuse("flush_not_confirmed");
            }
            Some(r)
        }
        ReceiptState::Present(_) => return StopAction::Refuse("foreign_attempt"),
        ReceiptState::Missing => None,
        ReceiptState::Invalid => unreachable!(),
    };
    match (runtime, receipt) {
        (Runtime::Absent, Some(_)) => StopAction::AlreadyStopped,
        (Runtime::Dead, Some(_)) => StopAction::FinishMarkerCleanup,
        (Runtime::Live, Some(_)) => StopAction::Refuse("conflicting_observations"),
        (Runtime::Live, None) if flush_required => StopAction::BeginFlush,
        (Runtime::Live, None) => StopAction::RequestShutdown,
        _ => StopAction::Refuse("terminal_proof_missing"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const EXPECTED: Binding<'static> = Binding {
        owner: Some("owner"),
        generation: Some("g1"),
        disk_id: Some("d1"),
        attempt_id: "a1",
    };
    const RECEIPT: Receipt<'static> = Receipt {
        binding: EXPECTED,
        provider_confirmed_stop: true,
        flush: Flush::Confirmed,
    };

    #[test]
    fn stop_decision_table_covers_runtime_flush_and_foreign_binding() {
        for (runtime, flush, expected) in [
            (Runtime::Absent, false, StopAction::AlreadyStopped),
            (Runtime::Absent, true, StopAction::AlreadyStopped),
            (Runtime::Dead, false, StopAction::FinishMarkerCleanup),
            (Runtime::Dead, true, StopAction::FinishMarkerCleanup),
            (
                Runtime::Live,
                false,
                StopAction::Refuse("conflicting_observations"),
            ),
            (
                Runtime::Live,
                true,
                StopAction::Refuse("conflicting_observations"),
            ),
            (
                Runtime::Unknown,
                false,
                StopAction::Refuse("runtime_unknown"),
            ),
            (
                Runtime::Unknown,
                true,
                StopAction::Refuse("runtime_unknown"),
            ),
        ] {
            assert_eq!(
                plan_stop(EXPECTED, runtime, ReceiptState::Present(RECEIPT), flush),
                expected
            );
        }
        let skipped = Receipt {
            flush: Flush::Skipped,
            ..RECEIPT
        };
        assert_eq!(
            plan_stop(
                EXPECTED,
                Runtime::Absent,
                ReceiptState::Present(skipped),
                true
            ),
            StopAction::Refuse("flush_not_confirmed")
        );
        assert_eq!(
            plan_stop(
                EXPECTED,
                Runtime::Absent,
                ReceiptState::Present(skipped),
                false
            ),
            StopAction::AlreadyStopped
        );
        let foreign = Binding {
            attempt_id: "other",
            ..EXPECTED
        };
        assert_eq!(
            plan_stop(
                EXPECTED,
                Runtime::Absent,
                ReceiptState::Present(Receipt {
                    binding: foreign,
                    ..RECEIPT
                }),
                false
            ),
            StopAction::Refuse("foreign_attempt")
        );
    }

    #[test]
    fn historical_ack_is_not_a_source_of_expected_generation_or_disk() {
        let absent_constraints = Binding {
            generation: None,
            disk_id: None,
            ..EXPECTED
        };
        assert_eq!(
            acknowledge_absent_stop(absent_constraints, ReceiptState::Present(RECEIPT), true),
            StopAction::AlreadyStopped
        );
        for constraints in [
            Binding {
                generation: Some("prior"),
                ..absent_constraints
            },
            Binding {
                disk_id: Some("other"),
                ..absent_constraints
            },
            Binding {
                attempt_id: "old",
                ..absent_constraints
            },
        ] {
            assert_eq!(
                acknowledge_absent_stop(constraints, ReceiptState::Present(RECEIPT), true),
                StopAction::Refuse("foreign_attempt")
            );
        }
    }

    #[test]
    fn missing_and_invalid_receipts_remain_distinct_fail_closed_states() {
        assert_eq!(
            plan_stop(EXPECTED, Runtime::Absent, ReceiptState::Missing, false),
            StopAction::Refuse("terminal_proof_missing")
        );
        assert_eq!(
            plan_stop(EXPECTED, Runtime::Absent, ReceiptState::Invalid, false),
            StopAction::Refuse("receipt_invalid")
        );
    }
}
