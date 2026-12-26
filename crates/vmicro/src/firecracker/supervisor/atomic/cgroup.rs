//! Descriptor-held, administrator-enrolled provider cgroup. This module
//! observes only the fixed host layout and does not move or launch tasks.

#[path = "cgroup/native.rs"]
mod native;
#[cfg(test)]
#[path = "cgroup/tests.rs"]
mod tests;

use crate::Sha256State;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, RawFd};

const ALLOCATION: &str = "veltile/provider";
const MANAGEMENT: &str = "veltile/management";
const PROVIDER: &str = "veltile/provider/catalog";
const MAX_CPU_ID: u64 = 1_048_575;
const MIB: u64 = 1024 * 1024;

fn hold(reason: &str) -> io::Error {
    io::Error::other(format!("HOLD: provider cgroup {reason}"))
}

/// Kernfs does not guarantee a creation timestamp. This seal only
/// qualifies a live held named descriptor in the current boot.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CgroupSeal {
    pub device: u64,
    pub inode: u64,
    pub mount: u64,
}
impl CgroupSeal {
    const fn valid(self) -> bool {
        self.device != 0 && self.inode != 0 && self.mount != 0
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderLimits {
    pub cpu_quota_micros: u64,
    pub cpu_period_micros: u64,
    pub memory_max_bytes: u64,
    pub memory_high_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub pids_max: u64,
    pub cpuset_cpus_effective: String,
}
impl ProviderLimits {
    fn validate(&self) -> io::Result<()> {
        let cpus = cpu_count(&self.cpuset_cpus_effective)?;
        let max_quota = cpus
            .checked_mul(self.cpu_period_micros)
            .ok_or_else(|| hold("CPU quota overflow"))?;
        if !(1_000..=1_000_000).contains(&self.cpu_period_micros)
            || !(1_000..=max_quota).contains(&self.cpu_quota_micros)
            || !(1..=self.memory_max_bytes).contains(&self.memory_high_bytes)
            || self.memory_swap_max_bytes != 0
            || !(1..=4096).contains(&self.pids_max)
        {
            return Err(hold("invalid finite resource limits"));
        }
        Ok(())
    }

    pub(crate) fn validate_budget(&self, budget: ProviderBudget) -> io::Result<()> {
        self.validate()?;
        let vcpu = u64::from(budget.guest_vcpu);
        let quota = vcpu
            .checked_mul(self.cpu_period_micros)
            .ok_or_else(|| hold("CPU budget overflow"))?;
        let guest_bytes = budget
            .guest_memory_mib
            .checked_mul(MIB)
            .ok_or_else(|| hold("guest memory budget overflow"))?;
        if vcpu == 0
            || guest_bytes == 0
            || quota != self.cpu_quota_micros
            || cpu_count(&self.cpuset_cpus_effective)? < vcpu
            || budget.charged_vcpu != budget.guest_vcpu
            || self.memory_high_bytes < guest_bytes
            || budget.charged_memory_mib != self.memory_max_bytes.div_ceil(MIB)
        {
            return Err(hold(
                "enrolled control limits differ from the charged budget",
            ));
        }
        Ok(())
    }
}

/// Root-only typed comparison of the independently verified guest
/// specification and durable ledger reservation, never a wire DTO.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProviderBudget {
    pub guest_vcpu: u32,
    pub guest_memory_mib: u64,
    pub charged_vcpu: u32,
    pub charged_memory_mib: u64,
}

/// The root worker adapter constructs this only from the verified enrolled
/// catalog and dispatch record, never from a user request.
#[derive(Debug)]
pub(crate) struct CgroupEnrollment {
    pub generation: String,
    pub allocation_cgroup_rel: String,
    pub allocation_cgroup_seal: CgroupSeal,
    pub management_cgroup_rel: String,
    pub management_cgroup_seal: CgroupSeal,
    pub provider_cgroup_rel: String,
    pub provider_cgroup_seal: CgroupSeal,
    pub resource_scope_sha256: [u8; 32],
    pub boot_id: String,
    pub limits: ProviderLimits,
    pub budget: ProviderBudget,
}

fn valid_generation(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && value.bytes().any(|b| b != b'0')
}

fn valid_boot(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
        && value.bytes().any(|byte| byte != b'0' && byte != b'-')
}

impl CgroupEnrollment {
    fn validate(&self, generation: &str) -> io::Result<()> {
        let seals = [
            self.allocation_cgroup_seal,
            self.management_cgroup_seal,
            self.provider_cgroup_seal,
        ];
        if !valid_generation(generation)
            || self.allocation_cgroup_rel != ALLOCATION
            || self.management_cgroup_rel != MANAGEMENT
            || self.generation != generation
            || self.provider_cgroup_rel != PROVIDER
            || self.resource_scope_sha256 == [0; 32]
            || !valid_boot(&self.boot_id)
            || seals.iter().enumerate().any(|(index, seal)| {
                !seal.valid()
                    || seal.device != seals[0].device
                    || seal.mount != seals[0].mount
                    || seals[..index].contains(seal)
            })
        {
            return Err(hold("enrolled layout or seals differ"));
        }
        self.limits.validate_budget(self.budget)
    }
}

fn number(raw: &str) -> io::Result<u64> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err(hold("noncanonical resource number"));
    }
    raw.parse().map_err(io::Error::other)
}

fn line(raw: &str) -> io::Result<&str> {
    let value = raw
        .strip_suffix('\n')
        .ok_or_else(|| hold("incomplete control"))?;
    if value.is_empty() || value.contains(['\n', '\r']) {
        return Err(hold("unexpected control content"));
    }
    Ok(value)
}

fn cpu_count(raw: &str) -> io::Result<u64> {
    if raw.is_empty() || raw.len() > 4096 {
        return Err(hold("CPU set bound"));
    }
    let mut previous = None;
    let mut count = 0_u64;
    for part in raw.split(',') {
        let (first, last) = if let Some((lo, hi)) = part.split_once('-') {
            let lo = number(lo)?;
            let hi = number(hi)?;
            if lo >= hi {
                return Err(hold("noncanonical CPU range"));
            }
            (lo, hi)
        } else {
            let cpu = number(part)?;
            (cpu, cpu)
        };
        if last > MAX_CPU_ID || previous.is_some_and(|old| first <= old + 1) {
            return Err(hold("CPU set overlaps, is unordered or unmerged"));
        }
        count = count
            .checked_add(last - first + 1)
            .ok_or_else(|| hold("CPU count overflow"))?;
        previous = Some(last);
    }
    Ok(count)
}

fn parse_cpu(raw: &str) -> io::Result<(u64, u64)> {
    let (quota, period) = line(raw)?
        .split_once(' ')
        .ok_or_else(|| hold("CPU maximum shape"))?;
    Ok((number(quota)?, number(period)?))
}

fn keyed(raw: &str) -> io::Result<BTreeMap<&str, u64>> {
    let raw = raw
        .strip_suffix('\n')
        .ok_or_else(|| hold("incomplete keyed control"))?;
    let mut map = BTreeMap::new();
    for row in raw.split('\n') {
        let (key, value) = row
            .split_once(' ')
            .ok_or_else(|| hold("keyed control shape"))?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || map.insert(key, number(value)?).is_some()
        {
            return Err(hold("duplicate or invalid keyed control"));
        }
    }
    Ok(map)
}

fn require_leaf(stat: &str) -> io::Result<()> {
    let values = keyed(stat)?;
    if values.get("nr_descendants") != Some(&0) || values.get("nr_dying_descendants") != Some(&0) {
        return Err(hold("provider is not a clean leaf"));
    }
    Ok(())
}

fn require_empty(procs: &str, threads: &str, events: &str, pids: &str) -> io::Result<()> {
    let events = keyed(events)?;
    if !procs.is_empty()
        || !threads.is_empty()
        || events.get("populated") != Some(&0)
        || events.get("frozen") != Some(&0)
        || number(line(pids)?)? != 0
    {
        return Err(hold("provider leaf already populated or frozen"));
    }
    Ok(())
}

/// Identical host resource digest to the root broker: the sampled
/// allocation chain has two ancestors, veltile and provider. The
/// management and fixed provider catalog leaf have separate enrolled seals.
fn scope_digest(identities: [CgroupSeal; 9]) -> [u8; 32] {
    let mut hash = Sha256State::new();
    hash.update(b"veltile-host-resources-v3\0");
    hash.update(&2_u64.to_le_bytes());
    for seal in identities {
        hash.update(&seal.device.to_le_bytes());
        hash.update(&seal.inode.to_le_bytes());
        hash.update(&seal.mount.to_le_bytes());
    }
    for name in [b"veltile".as_slice(), b"provider".as_slice()] {
        hash.update(&(name.len() as u64).to_le_bytes());
        hash.update(name);
    }
    hash.finish_bytes()
}

#[derive(Debug)]
pub(crate) struct HeldProviderCgroup {
    generation: String,
    expected: CgroupEnrollment,
    held: native::Opened,
}
impl HeldProviderCgroup {
    /// Exact independently retained cgroup allocation parent, not the provider leaf.
    pub(crate) const fn allocation_file(&self) -> &File {
        &self.held.allocation
    }

    pub(crate) fn open(
        generation: &str,
        store: &File,
        expected: CgroupEnrollment,
    ) -> io::Result<Self> {
        expected.validate(generation)?;
        let held = native::Opened::open(store)?;
        let value = Self {
            generation: generation.into(),
            expected,
            held,
        };
        value.verify_prelaunch()?;
        Ok(value)
    }

    pub(crate) fn open_existing(
        generation: &str,
        store: &File,
        expected: CgroupEnrollment,
    ) -> io::Result<Self> {
        expected.validate(generation)?;
        let held = native::Opened::open(store)?;
        let value = Self {
            generation: generation.into(),
            expected,
            held,
        };
        value.verify()?;
        Ok(value)
    }

    /// Reopen fixed names while retaining the original chain. This does
    /// not mint authority when descriptor custody was lost.
    pub(crate) fn verify(&self) -> io::Result<()> {
        self.expected.validate(&self.generation)?;
        let current = native::Opened::open(&self.held.store)?;
        self.held.require_same(&current)?;
        self.held.require_enrollment(&self.expected)?;
        if self.held.limits()? != self.expected.limits {
            return Err(hold("enrolled limits changed"));
        }
        self.held.require_leaf()?;
        self.held
            .require_same(&native::Opened::open(&self.held.store)?)
    }

    pub(crate) fn verify_prelaunch(&self) -> io::Result<()> {
        self.verify()?;
        self.held.require_empty()?;
        self.verify()
    }

    /// The caller retains both exact process lifetime descriptors and checks them
    /// before and after this named membership observation. No process is moved.
    pub(crate) fn verify_management(&self, broker: u32, worker: u32) -> io::Result<()> {
        self.verify()?;
        if broker == worker {
            return Err(hold("management identities overlap"));
        }
        for pid in [broker, worker] {
            self.held
                .verify_process_path(pid, &self.expected.management_cgroup_rel)?;
        }
        self.verify()
    }

    pub(crate) const fn seal(&self) -> CgroupSeal {
        self.expected.provider_cgroup_seal
    }

    /// Caller must check the same actually held direct-child PIDFD before
    /// and after this read-only membership observation. No PID is moved.
    pub(crate) fn verify_membership(&self, pid: u32) -> io::Result<()> {
        self.verify()?;
        self.held
            .verify_membership(pid, &self.expected.provider_cgroup_rel)?;
        self.verify()
    }
}

impl AsRawFd for HeldProviderCgroup {
    fn as_raw_fd(&self) -> RawFd {
        self.held.provider.as_raw_fd()
    }
}
