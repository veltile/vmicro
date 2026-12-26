//! Held descriptor-relative move primitive for the future quarantine ledger.
//! No actual unlink, recursive removal, provider signal or public route.
use super::paths::{self, Properties, invalid};
use std::ffi::CStr;
use std::fs::File;
use std::io;

pub(super) fn stage_verified(
    parent: &File,
    original: &CStr,
    escrow: &File,
    destination: &CStr,
    expected: Properties,
) -> io::Result<()> {
    paths::leaf(original)?;
    paths::leaf(destination)?;
    let root = paths::properties(parent)?;
    let target = paths::properties(escrow)?;
    paths::owned(target, true)?;
    paths::no_acl(escrow, true)?;
    if target.mode & 0o7777 != 0o700
        || !root.identity.same_mount(target.identity)
        || !expected.identity.same_mount(target.identity)
    {
        return Err(invalid("retirement escrow mount or namespace invalid"));
    }
    let held = paths::open_at(parent, original, libc::O_PATH)?;
    if paths::properties(&held)? != expected {
        return Err(invalid("retirement staging identity changed"));
    }
    // Stage only after an independently durable intent authorizes this
    // primitive. Its caller must verify the complete plan before any stage.
    paths::rename_noreplace(parent, original, escrow, destination)?;
    let moved = paths::open_at(escrow, destination, libc::O_PATH)?;
    if paths::properties(&moved)? != expected || paths::properties(&held)? != expected {
        return Err(invalid(
            "retirement moved identity differs; preserve escrow",
        ));
    }
    parent.sync_all()?;
    escrow.sync_all()?;
    Ok(())
}

pub(super) fn stage_intended(
    parent: &File,
    original: &CStr,
    escrow: &File,
    destination: &CStr,
    permit: &super::ledger::DurableStageIntent,
) -> io::Result<()> {
    let expected = permit.verify(parent, original, escrow, destination)?;
    stage_verified(parent, original, escrow, destination, expected)
}

// Exercise the exact production primitive against disposable fixtures, but
// never manufacture a durable production permit from their metadata.
#[cfg(test)]
pub(super) fn stage_fixture(
    parent: &File,
    original: &CStr,
    escrow: &File,
    destination: &CStr,
    expected: Properties,
) -> io::Result<()> {
    stage_verified(parent, original, escrow, destination, expected)
}
