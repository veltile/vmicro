//! Drain provider stderr without applying limits to guest storage writes.
use serde::Serialize;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_LOG: u64 = 32 * 1024 * 1024;
const CHUNK: usize = 8192;

#[derive(Clone, Copy, Debug, Serialize)]
struct Audit {
    schema: &'static str,
    bytes_seen: u64,
    bytes_written: u64,
    truncated: bool,
    write_failed: bool,
    drained_to_eof: bool,
}
impl Audit {
    const fn fresh() -> Self {
        Self {
            schema: "veltile.dev/firecracker-stderr-audit/v1",
            bytes_seen: 0,
            bytes_written: 0,
            truncated: false,
            write_failed: false,
            drained_to_eof: false,
        }
    }
    fn consume(&mut self, file: &mut File, bytes: &[u8], cap: u64) {
        self.bytes_seen = self.bytes_seen.saturating_add(bytes.len() as u64);
        let left = cap.saturating_sub(self.bytes_written);
        let allowed = usize::try_from(left.min(bytes.len() as u64)).unwrap_or(0);
        self.truncated |= self.bytes_seen > cap;
        if self.write_failed {
            return;
        }
        let mut rest = &bytes[..allowed];
        while !rest.is_empty() {
            match file.write(rest) {
                Ok(0) => {
                    self.write_failed = true;
                    break;
                }
                Ok(count) => {
                    self.bytes_written += count as u64;
                    rest = &rest[count..];
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    self.write_failed = true;
                    break;
                }
            }
        }
    }
}

fn read_named(parent: &File, leaf: &std::ffi::CStr) -> io::Result<File> {
    // SAFETY: held exact original private directory, fixed single leaf,
    // read-only and no symlink follow or create.
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(raw) })
}
fn same_named(parent: &File, leaf: &std::ffi::CStr, held: &File) -> io::Result<File> {
    let named = read_named(parent, leaf)?;
    let a = held.metadata()?;
    let b = named.metadata()?;
    if !a.is_file() || a.nlink() != 1 || a.dev() != b.dev() || a.ino() != b.ino() {
        return Err(io::Error::other("HOLD: stderr named custody changed"));
    }
    Ok(named)
}
fn hold_parent(output: &File, audit: &File) -> io::Result<File> {
    let path = std::fs::read_link(format!("/proc/self/fd/{}", audit.as_raw_fd()))?;
    if path.file_name().and_then(|v| v.to_str()) != Some("jailer.log.audit.json") {
        return Err(io::Error::other("HOLD: stderr audit name differs"));
    }
    let parent = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(
            path.parent()
                .ok_or_else(|| io::Error::other("HOLD: stderr audit parent missing"))?,
        )?;
    same_named(&parent, c"jailer.log", output)?;
    same_named(&parent, c"jailer.log.audit.json", audit)?;
    Ok(parent)
}

fn publish_audit(parent: &File, mut file: File, audit: Audit) -> io::Result<()> {
    let bytes = serde_json::to_vec(&audit).map_err(io::Error::other)?;
    if bytes.len() > 1024 {
        return Err(io::Error::other("HOLD: stderr audit exceeds bound"));
    }
    file.write_all(&bytes)?;
    file.sync_all()?;
    // SAFETY: actual parent-owned exclusive audit file; immutable after final write.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o400) } != 0 {
        return Err(io::Error::last_os_error());
    }
    file.sync_all()?;
    let actual = file.metadata()?;
    let mut readback = same_named(parent, c"jailer.log.audit.json", &file)?;
    let named = readback.metadata()?;
    let mut read = Vec::with_capacity(bytes.len());
    Read::by_ref(&mut readback)
        .take(1025)
        .read_to_end(&mut read)?;
    if actual.dev() != named.dev()
        || actual.ino() != named.ino()
        || actual.mode() & 0o7777 != 0o400
        || read != bytes
    {
        return Err(io::Error::other("HOLD: stderr audit readback changed"));
    }
    parent.sync_all()?;
    same_named(parent, c"jailer.log.audit.json", &file)?;
    Ok(())
}

struct Outputs {
    log: File,
    audit: File,
    parent: File,
}
fn drain(read: OwnedFd, outputs: Outputs, stop: &AtomicBool, cap: u64) -> io::Result<()> {
    let Outputs {
        log: mut output,
        audit: audit_file,
        parent,
    } = outputs;
    let mut pipe = File::from(read);
    let mut audit = Audit::fresh();
    let mut bytes = [0; CHUNK];
    let mut stopping = None;
    loop {
        if stop.load(Ordering::Acquire) {
            let end = stopping.get_or_insert_with(|| Instant::now() + Duration::from_millis(100));
            if Instant::now() >= *end {
                break;
            }
        }
        match pipe.read(&mut bytes) {
            Ok(0) => {
                audit.drained_to_eof = true;
                break;
            }
            Ok(count) => audit.consume(&mut output, &bytes[..count], cap),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: pipe.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: exact held read-side descriptor, writable pollfd.
                let result = unsafe { libc::poll(&raw mut pfd, 1, 50) };
                if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    audit.write_failed = true;
                    break;
                }
            }
            Err(_) => {
                audit.write_failed = true;
                break;
            }
        }
    }
    audit.write_failed |= output.sync_all().is_err();
    same_named(&parent, c"jailer.log", &output)?;
    publish_audit(&parent, audit_file, audit)
}

pub(super) fn nonblocking_read(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: held pipe read endpoint; the write side remains blocking.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[derive(Debug)]
pub(in crate::firecracker::supervisor) struct LogDrain {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
    completed: bool,
    failed: bool,
}
impl LogDrain {
    pub(super) fn start(read: OwnedFd, output: File, audit: File) -> io::Result<Self> {
        Self::start_with_cap(read, output, audit, MAX_LOG)
    }
    fn start_with_cap(read: OwnedFd, output: File, audit: File, cap: u64) -> io::Result<Self> {
        nonblocking_read(&read)?;
        let parent = hold_parent(&output, &audit)?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let worker = std::thread::Builder::new()
            .name("vmicro-stderr-drain".into())
            .spawn(move || {
                drain(
                    read,
                    Outputs {
                        log: output,
                        audit,
                        parent,
                    },
                    &flag,
                    cap,
                )
            })?;
        Ok(Self {
            stop,
            worker: Some(worker),
            completed: false,
            failed: false,
        })
    }

    pub(in crate::firecracker::supervisor) fn healthy_before_release(&self) -> io::Result<()> {
        if self.worker.as_ref().is_none_or(JoinHandle::is_finished) {
            return Err(io::Error::other("HOLD: stderr drain not running"));
        }
        Ok(())
    }

    /// Only after exact direct child death. A hung audit never becomes a
    /// successful reap; the caller retains exact PIDFD and retries.
    pub(in crate::firecracker::supervisor) fn finish(&mut self) -> io::Result<()> {
        if self.completed {
            return Ok(());
        }
        if self.failed {
            return Err(io::Error::other("HOLD: stderr audit publication failed"));
        }
        self.stop.store(true, Ordering::Release);
        let end = Instant::now() + Duration::from_secs(1);
        while self
            .worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
        {
            if Instant::now() >= end {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "stderr audit drain pending",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let worker = self
            .worker
            .take()
            .ok_or_else(|| io::Error::other("HOLD: stderr drain missing"))?;
        match worker.join() {
            Ok(Ok(())) => {
                self.completed = true;
                Ok(())
            }
            _ => {
                self.failed = true;
                Err(io::Error::other("HOLD: stderr audit publication failed"))
            }
        }
    }
}
impl Drop for LogDrain {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_cap_discards_overflow_without_misreporting_written_bytes() -> io::Result<()> {
        let directory = super::super::tests::Scratch::create()?;
        let log_path = directory.0.join("jailer.log");
        let audit_path = directory.0.join("jailer.log.audit.json");
        let log = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&log_path)?;
        let audit = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&audit_path)?;
        let [read, write] = super::super::pair(false)?;
        let mut drain = LogDrain::start_with_cap(read, log, audit, 32)?;
        let mut writer = File::from(write);
        writer.write_all(&[9; 1024])?;
        drop(writer);
        drain.finish()?;
        assert_eq!(std::fs::read(log_path)?, vec![9; 32]);
        let audit: serde_json::Value =
            serde_json::from_slice(&std::fs::read(audit_path)?).map_err(io::Error::other)?;
        assert_eq!(audit["bytes_seen"], 1024);
        assert_eq!(audit["bytes_written"], 32);
        assert_eq!(audit["truncated"], true);
        assert_eq!(audit["write_failed"], false);
        assert_eq!(audit["drained_to_eof"], true);
        Ok(())
    }
}
