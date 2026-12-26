//! Transient operations over one independently admitted existing generation.
mod effects;
mod native;
mod op_wire;
mod provider_log;
mod public_wire;
mod result;

use self::native::NativeOperation;
use self::op_wire::{OpReply, encode};
use self::public_wire::{Outcome, hex};
use super::authority::{Entrance, boottime_ms};
use std::io;

pub(super) const INTERNAL: &str = "__host-op-v3";

fn hold() -> io::Error {
    io::Error::other("HOLD: transient operation authority unconfirmed")
}

fn uncertain(record: &op_wire::OpDispatchRecord) -> Outcome {
    Outcome::Uncertain {
        dispatch_id: Some(hex(&record.intent.op_id)),
    }
}

fn run() -> io::Result<u8> {
    let native = NativeOperation::authorize(Entrance::open()?)?;
    let record = native.record().clone();
    record
        .intent
        .require_admission_time(boottime_ms()?)
        .map_err(io::Error::other)?;
    // One irreversible root O_EXCL consumption, with the actual worker
    // observes BOOTTIME after the last authority revalidation.
    let (authorized, consumed) = native.consume()?;
    let outcome = authorized.execute().unwrap_or_else(|_| uncertain(&record));
    let reply = OpReply::from_record(&record, &consumed, outcome)
        .or_else(|_| OpReply::from_record(&record, &consumed, uncertain(&record)))
        .map_err(io::Error::other)?;
    let raw = encode(&reply).map_err(io::Error::other)?;
    // The actual effect may have changed native VM state. Recheck exact
    // immutable root scope, original Create evidence and still-held
    // current ledger prefix, not an expired admission TTL or live-child
    // prerequisite after a qualified Stop/Purge.
    let (writer, published) = authorized.publish_result(&raw)?;
    result::write_result(writer, &raw, record.intent.operation_deadline_ms)?;
    authorized.finish_result(&published, &raw)?;
    drop(authorized);
    Ok(0)
}

pub(super) fn entry() -> Result<u8, String> {
    if !cfg!(target_arch = "aarch64")
        || std::env::args_os().count() != 2
        || std::env::vars_os().next().is_some()
    {
        return Err(
            "HOLD: private operation requires fixed ARM64 argv and empty environment".into(),
        );
    }
    // SAFETY: fixed read-only credential getters.
    if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
        return Err(hold().to_string());
    }
    run().map_err(|error| error.to_string())
}
