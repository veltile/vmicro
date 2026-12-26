//! Closed, canonical wire grammar.
mod grammar;
mod response;
mod types;

pub(super) use grammar::{
    MAX_AUTH_MS, MAX_FRAME, MAX_MANIFEST, MAX_OPERATION_MS, MAX_OUTPUT_BYTES, SCHEMA, WireError,
    canonical, hex,
};
pub(super) use response::check_completed;
#[cfg(test)]
pub(super) use response::check_opened;
pub(super) use types::{
    GuestCapabilities, GuestExit, GuestSample, LogKind, Observation, Operation, Outcome,
    ReadyReceipt, Reply, Request, SessionBinding, StoppedReceipt, TargetKey, WaitKind,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(super) use types::HoldReason;
