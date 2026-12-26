//! Read one byte page from a previously authenticated held provider output.
//! The caller must bind the exact log leaf to its original durable output
//! seal, root-owned attempt directory, commit and retained writer audit.
//! This module has no path opener and no provider or recovery authority.

use crate::ResolvedPaths;
use crate::firecracker_launch_journal::ActiveLaunch;
use crate::host_worker::{authority::live_output_seals, wire::FileSeal};
use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};

const MAX_LOG_BYTES: u64 = 32 << 20;
const MAX_PAGE_BYTES: usize = 16 << 10;

#[derive(Debug)]
pub(super) struct ProviderLogPage {
    pub(super) bytes: Vec<u8>,
    pub(super) next_cursor: Option<u64>,
    pub(super) gap: bool,
    pub(super) truncated: bool,
}

fn hold() -> io::Error {
    io::Error::other("HOLD: exact retained provider output page unconfirmed")
}

fn extent(size: u64, cursor: u64, max: usize) -> io::Result<(usize, u64)> {
    if size > MAX_LOG_BYTES || cursor > size || !(1..=MAX_PAGE_BYTES).contains(&max) {
        return Err(hold());
    }
    let count = usize::try_from((size - cursor).min(u64::try_from(max).map_err(io::Error::other)?))
        .map_err(io::Error::other)?;
    Ok((
        count,
        cursor
            .checked_add(u64::try_from(count).map_err(io::Error::other)?)
            .ok_or_else(hold)?,
    ))
}

fn identity(file: &File) -> io::Result<(u64, u64, u64)> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() > MAX_LOG_BYTES
    {
        return Err(hold());
    }
    Ok((metadata.dev(), metadata.ino(), metadata.len()))
}

/// Binds a bounded snapshot of the append-only retained prefix. The
/// supplied validator must reobserve original native output seals and
/// named leaf custody, not just the pathname or this descriptor metadata.
/// A live writer's audit is empty. Never invent a count of dropped bytes.
fn read_page(
    file: &File,
    cursor: u64,
    max: usize,
    verify_original: impl Fn() -> io::Result<()>,
) -> io::Result<ProviderLogPage> {
    verify_original()?;
    let (device, inode, size) = identity(file)?;
    let original_node = (device, inode);
    let (count, next) = extent(size, cursor, max)?;
    let mut bytes = vec![0; count];
    file.read_exact_at(&mut bytes, cursor)?;
    verify_original()?;
    let (current_device, current_inode, current_size) = identity(file)?;
    let observed = (current_device, current_inode);
    if observed != original_node || current_size < size {
        return Err(hold());
    }
    let mut readback = vec![0; count];
    file.read_exact_at(&mut readback, cursor)?;
    verify_original()?;
    let final_identity = identity(file)?;
    if final_identity.0 != device
        || final_identity.1 != inode
        || final_identity.2 < current_size
        || readback != bytes
    {
        return Err(hold());
    }
    // The writer retains the initial prefix; bytes beyond its hard cap
    // are not represented as a cursor gap or fabricated readable data.
    let incomplete = next < size;
    Ok(ProviderLogPage {
        bytes,
        next_cursor: incomplete.then_some(next),
        gap: false,
        truncated: incomplete || size == MAX_LOG_BYTES,
    })
}

pub(super) fn read_provider_page(
    launch: &ActiveLaunch<'_>,
    paths: &ResolvedPaths,
    expected: [FileSeal; 2],
    cursor: u64,
    max: usize,
) -> io::Result<ProviderLogPage> {
    let held = launch.open_provider_outputs(paths)?;
    let verify = || {
        launch.verify_provider_outputs(paths, &held)?;
        if live_output_seals(&held.log, &held.audit)? != expected {
            return Err(hold());
        }
        Ok(())
    };
    // A live audit remains empty; a full cap marks possible truncation
    // without inventing an exact count of omitted bytes.
    read_page(&held.log, cursor, max, verify)
}

#[cfg(test)]
mod tests {
    use super::{MAX_LOG_BYTES, MAX_PAGE_BYTES, extent};

    #[test]
    fn provider_log_page_never_overruns_observed_prefix_or_accepts_future_cursor() {
        assert_eq!(extent(30, 12, 10).unwrap(), (10, 22));
        assert_eq!(extent(30, 12, MAX_PAGE_BYTES).unwrap(), (18, 30));
        assert_eq!(extent(30, 30, 1).unwrap(), (0, 30));
        assert!(extent(30, 31, 1).is_err());
        assert!(extent(30, 0, 0).is_err());
        assert!(extent(30, 0, MAX_PAGE_BYTES + 1).is_err());
        assert!(extent(MAX_LOG_BYTES + 1, 0, 1).is_err());
    }
}
