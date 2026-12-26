//! Independent read-only host evidence for the Linux ARM64 worker.
//! The authenticated worker holds the enrolled scope and the broker holds
//! the same ledger lock across dispatch. No sample is a provider permit.
use super::semantic::Budget;
use std::collections::BTreeSet;
use std::io;

type Decision<T> = Result<T, Refusal>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    Capacity,
    Invalid,
    Identity,
    Pressure,
    Stale,
    UnknownHeadroom,
}
impl From<io::Error> for Refusal {
    fn from(_: io::Error) -> Self {
        Self::UnknownHeadroom
    }
}
impl From<Refusal> for io::Error {
    fn from(value: Refusal) -> Self {
        io::Error::other(format!(
            "HOLD: independently sampled worker resources {value:?}"
        ))
    }
}

const MIB: u64 = 1 << 20;
const MAX_TEXT: usize = 64 * 1024;
const MAX_CPUS: usize = 4096;
const MAX_CPU_ID: u32 = 1_048_575;
const MAX_AGE_NS: u64 = 2_000_000_000;
const MAX_CGROUP_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::host_worker) struct ResourceCapacity {
    pub(in crate::host_worker) cpu_milli: u64,
    pub(in crate::host_worker) memory_bytes: u64,
    pub(in crate::host_worker) disk_bytes: u64,
}

impl ResourceCapacity {
    fn from_budget(value: Budget) -> Decision<Self> {
        Ok(Self {
            cpu_milli: u64::from(value.vcpu)
                .checked_mul(1000)
                .ok_or(Refusal::Capacity)?,
            memory_bytes: value.memory_mib.checked_mul(MIB).ok_or(Refusal::Capacity)?,
            disk_bytes: value.disk_bytes,
        })
    }

    fn add(self, other: Self) -> Decision<Self> {
        Ok(Self {
            cpu_milli: self
                .cpu_milli
                .checked_add(other.cpu_milli)
                .ok_or(Refusal::Capacity)?,
            memory_bytes: self
                .memory_bytes
                .checked_add(other.memory_bytes)
                .ok_or(Refusal::Capacity)?,
            disk_bytes: self
                .disk_bytes
                .checked_add(other.disk_bytes)
                .ok_or(Refusal::Capacity)?,
        })
    }

    fn fits(self, ceiling: Self) -> bool {
        self.cpu_milli <= ceiling.cpu_milli
            && self.memory_bytes <= ceiling.memory_bytes
            && self.disk_bytes <= ceiling.disk_bytes
    }
}

/// Raw evidence sections come only from held kernel files in native code.
/// They are not deserializable or accepted through caller IPC.
struct CgroupText<'a> {
    cpuset: &'a str,
    cpu_max: &'a str,
    memory_max: &'a str,
    memory_high: &'a str,
    memory_current: &'a str,
}

struct HostText<'a> {
    meminfo: &'a str,
    online: &'a str,
    root_cpuset: &'a str,
    ancestors: &'a [CgroupText<'a>],
    // Available blocks, not free blocks; logical reservations are separate.
    disk_available_blocks: u64,
    disk_fragment_size: u64,
    disk_available_inodes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SampleClock {
    boot: [u8; 16],
    monotonic_ns: u64,
}

/// No public constructor, no Deserialize, and no cached positive permit.
/// Scope identity covers all held native roots, ancestors and the store.
pub(in crate::host_worker) struct HostSample {
    capacity: ResourceCapacity,
    started: SampleClock,
    finished: SampleClock,
    scope: [u8; 32],
}

impl std::fmt::Debug for HostSample {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("HostSample").finish_non_exhaustive()
    }
}

fn measured(text: &HostText<'_>) -> Decision<ResourceCapacity> {
    let (_, mut memory) = meminfo(text.meminfo)?;
    let mut cpus = cpu_set(text.online)?;
    let root = cpu_set(text.root_cpuset)?;
    cpus.retain(|cpu| root.contains(cpu));
    if text.ancestors.len() > MAX_CGROUP_DEPTH {
        return Err(Refusal::UnknownHeadroom);
    }
    let mut quota = u64::MAX;
    for ancestor in text.ancestors {
        let effective = cpu_set(ancestor.cpuset)?;
        cpus.retain(|cpu| effective.contains(cpu));
        if let Some(cap) = cpu_quota(ancestor.cpu_max)? {
            quota = quota.min(cap);
        }
        let usage = number(one_line(ancestor.memory_current)?)?;
        for raw in [ancestor.memory_max, ancestor.memory_high] {
            if let Some(cap) = memory_limit(raw)? {
                // Exceeding high/max or a concurrent reduction is not credit.
                memory = memory.min(cap.checked_sub(usage).ok_or(Refusal::Pressure)?);
            }
        }
    }
    let cpu_milli = u64::try_from(cpus.len())
        .map_err(|_| Refusal::UnknownHeadroom)?
        .checked_mul(1000)
        .ok_or(Refusal::UnknownHeadroom)?
        .min(quota);
    if cpu_milli == 0 || text.disk_fragment_size == 0 || text.disk_available_inodes == 0 {
        return Err(Refusal::UnknownHeadroom);
    }
    let disk_bytes = text
        .disk_available_blocks
        .checked_mul(text.disk_fragment_size)
        .ok_or(Refusal::UnknownHeadroom)?;
    Ok(ResourceCapacity {
        cpu_milli,
        memory_bytes: memory,
        disk_bytes,
    })
}

fn sample_from_text(
    text: &HostText<'_>,
    started: SampleClock,
    finished: SampleClock,
    scope: [u8; 32],
) -> Decision<HostSample> {
    if started.boot == [0; 16]
        || scope == [0; 32]
        || started.boot != finished.boot
        || finished
            .monotonic_ns
            .checked_sub(started.monotonic_ns)
            .is_none_or(|age| age > MAX_AGE_NS)
    {
        return Err(Refusal::Stale);
    }
    Ok(HostSample {
        capacity: measured(text)?,
        started,
        finished,
        scope,
    })
}

impl HostSample {
    fn current(&self, now: SampleClock, scope: [u8; 32]) -> Decision<()> {
        if self.started.boot != now.boot
            || self.finished.boot != now.boot
            || self.scope != scope
            || now.monotonic_ns < self.finished.monotonic_ns
            || now
                .monotonic_ns
                .checked_sub(self.started.monotonic_ns)
                .is_none_or(|age| age > MAX_AGE_NS)
        {
            return Err(Refusal::Stale);
        }
        Ok(())
    }

    /// The ledger passes the complete reservation total. At pre-reserve it
    /// includes the new request exactly once (caller computes checked sum);
    /// after durable reservation or before dispatch it is the charged total.
    /// Uncertain/stopped generations stay charged until qualified retirement.
    /// No credit for resident pages, earlier allocations, shared extents,
    /// swap, guest metrics, inactive pages, or deduplication. Subtracting all
    /// charges from physical availability is deliberately conservative even
    /// when the kernel already reflects actual use. Policy floor is mandatory.
    fn require_capacity(
        &self,
        now: SampleClock,
        scope: [u8; 32],
        charged: Budget,
        floor: ResourceCapacity,
    ) -> Decision<()> {
        self.current(now, scope)?;
        if floor.cpu_milli == 0 || floor.memory_bytes == 0 || floor.disk_bytes == 0 {
            return Err(Refusal::Invalid);
        }
        if !ResourceCapacity::from_budget(charged)?
            .add(floor)?
            .fits(self.capacity)
        {
            return Err(Refusal::Capacity);
        }
        Ok(())
    }
}

fn bounded(text: &str) -> Decision<()> {
    if text.is_empty() || text.len() > MAX_TEXT || !text.is_ascii() || text.contains('\0') {
        return Err(Refusal::UnknownHeadroom);
    }
    Ok(())
}

fn one_line(text: &str) -> Decision<&str> {
    bounded(text)?;
    let value = text.strip_suffix('\n').ok_or(Refusal::UnknownHeadroom)?;
    if value.is_empty() || value.contains(['\r', '\n', '\t']) || value.trim() != value {
        return Err(Refusal::UnknownHeadroom);
    }
    Ok(value)
}

fn number(value: &str) -> Decision<u64> {
    if value.is_empty()
        || value.len() > 20
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(Refusal::UnknownHeadroom);
    }
    value.parse().map_err(|_| Refusal::UnknownHeadroom)
}

fn meminfo(text: &str) -> Decision<(u64, u64)> {
    bounded(text)?;
    if !text.ends_with('\n') || text.contains('\r') {
        return Err(Refusal::UnknownHeadroom);
    }
    let (mut total, mut available) = (None, None);
    for line in text.lines() {
        let (key, body) = line.split_once(':').ok_or(Refusal::UnknownHeadroom)?;
        let slot = match key {
            "MemTotal" => &mut total,
            "MemAvailable" => &mut available,
            _ => continue,
        };
        let mut fields = body.split_ascii_whitespace();
        let kib = number(fields.next().ok_or(Refusal::UnknownHeadroom)?)?;
        if slot.is_some() || fields.next() != Some("kB") || fields.next().is_some() {
            return Err(Refusal::UnknownHeadroom);
        }
        *slot = Some(kib.checked_mul(1024).ok_or(Refusal::UnknownHeadroom)?);
    }
    let total = total.ok_or(Refusal::UnknownHeadroom)?;
    let available = available.ok_or(Refusal::UnknownHeadroom)?;
    if total == 0 || available > total {
        return Err(Refusal::UnknownHeadroom);
    }
    Ok((total, available))
}

pub(in crate::v3) fn cpu_set(text: &str) -> Decision<BTreeSet<u32>> {
    let mut result = BTreeSet::new();
    let mut last = None;
    for range in one_line(text)?.split(',') {
        let (start, end) = range.split_once('-').unwrap_or((range, range));
        let start = u32::try_from(number(start)?).map_err(|_| Refusal::UnknownHeadroom)?;
        let end = u32::try_from(number(end)?).map_err(|_| Refusal::UnknownHeadroom)?;
        if start > end || end > MAX_CPU_ID || last.is_some_and(|old| start <= old) {
            return Err(Refusal::UnknownHeadroom);
        }
        let count = usize::try_from(end - start + 1).map_err(|_| Refusal::UnknownHeadroom)?;
        if count > MAX_CPUS.saturating_sub(result.len()) {
            return Err(Refusal::UnknownHeadroom);
        }
        result.extend(start..=end);
        last = Some(end);
    }
    Ok(result)
}

fn cpu_quota(text: &str) -> Decision<Option<u64>> {
    let (quota, period) = one_line(text)?
        .split_once(' ')
        .ok_or(Refusal::UnknownHeadroom)?;
    let period = number(period)?;
    if !(1_000..=1_000_000).contains(&period) {
        return Err(Refusal::UnknownHeadroom);
    }
    if quota == "max" {
        return Ok(None);
    }
    let quota = number(quota)?;
    if quota < 1_000 {
        return Err(Refusal::UnknownHeadroom);
    }
    let milli = quota.checked_mul(1000).ok_or(Refusal::UnknownHeadroom)? / period;
    if milli == 0 {
        return Err(Refusal::UnknownHeadroom);
    }
    Ok(Some(milli))
}

fn memory_limit(text: &str) -> Decision<Option<u64>> {
    match one_line(text)? {
        "max" => Ok(None),
        value => number(value).map(Some),
    }
}

fn boot_id(text: &str) -> Decision<[u8; 16]> {
    let text = one_line(text)?;
    if text.len() != 36 || ![8, 13, 18, 23].iter().all(|i| text.as_bytes()[*i] == b'-') {
        return Err(Refusal::UnknownHeadroom);
    }
    let mut digits = text.bytes().filter(|byte| *byte != b'-');
    let nibble = |value| match value {
        Some(b'0'..=b'9') => value.map(|v| v - b'0'),
        Some(b'a'..=b'f') => value.map(|v| v - b'a' + 10),
        _ => None,
    };
    let mut boot = [0; 16];
    for byte in &mut boot {
        let hi = nibble(digits.next()).ok_or(Refusal::UnknownHeadroom)?;
        let lo = nibble(digits.next()).ok_or(Refusal::UnknownHeadroom)?;
        *byte = hi * 16 + lo;
    }
    if boot == [0; 16] || digits.next().is_some() {
        return Err(Refusal::UnknownHeadroom);
    }
    Ok(boot)
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod native;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(super) use native::WorkerResources;
#[cfg(test)]
mod tests;

// Do not provide an alternative sampler or positive permit on an
// unqualified architecture. Keep existing non-ARM Linux source buildable.
#[cfg(not(target_arch = "aarch64"))]
#[derive(Debug)]
pub(super) struct WorkerResources;
#[cfg(not(target_arch = "aarch64"))]
impl WorkerResources {
    pub(super) fn open(
        _: std::fs::File,
        _: &std::fs::File,
        _: crate::firecracker::CgroupSeal,
        _: [u8; 32],
        _: &str,
    ) -> io::Result<Self> {
        Err(io::Error::other(
            "HOLD: native resource worker requires aarch64",
        ))
    }
    pub(super) fn sample_and_check(
        &self,
        _: &std::fs::File,
        _: Budget,
        _: ResourceCapacity,
    ) -> io::Result<HostSample> {
        Err(io::Error::other(
            "HOLD: native resource worker requires aarch64",
        ))
    }
}
