//! Synthetic text only. No host filesystem, UID, cgroup or provider calls.
use super::{
    Budget, CgroupText, HostSample, HostText, MAX_AGE_NS, MIB, Refusal, ResourceCapacity,
    SampleClock, boot_id, cpu_quota, cpu_set, measured, meminfo, memory_limit, sample_from_text,
};

const MEMORY: &str = "MemTotal:      8388608 kB\nMemFree:         10000 kB\nMemAvailable:  4194304 kB\nInactive:      6000000 kB\nSwapFree:      9000000 kB\n";
const GIB: u64 = 1 << 30;
const SCOPE: [u8; 32] = [9; 32];
const BOOT: [u8; 16] = [1; 16];

fn input<'a>(ancestors: &'a [CgroupText<'a>]) -> HostText<'a> {
    HostText {
        meminfo: MEMORY,
        online: "0-7\n",
        root_cpuset: "0-7\n",
        ancestors,
        disk_available_blocks: 1024 * 1024,
        disk_fragment_size: 4096,
        disk_available_inodes: 128,
    }
}

fn group<'a>(
    cpuset: &'a str,
    cpu_max: &'static str,
    memory_max: &'static str,
    memory_high: &'static str,
    memory_current: &'static str,
) -> CgroupText<'a> {
    CgroupText {
        cpuset,
        cpu_max,
        memory_max,
        memory_high,
        memory_current,
    }
}

fn clock(monotonic_ns: u64) -> SampleClock {
    SampleClock {
        boot: BOOT,
        monotonic_ns,
    }
}
fn floor() -> ResourceCapacity {
    ResourceCapacity {
        cpu_milli: 1000,
        memory_bytes: 256 * MIB,
        disk_bytes: 128 * MIB,
    }
}
fn budget(vcpu: u32, memory_mib: u64, disk_bytes: u64) -> Budget {
    Budget {
        vcpu,
        memory_mib,
        disk_bytes,
    }
}
fn example() -> HostSample {
    sample_from_text(&input(&[]), clock(100), clock(200), SCOPE).unwrap()
}

#[test]
fn physical_sample_never_credits_inactive_swap_or_guest_usage() {
    assert_eq!(meminfo(MEMORY).unwrap(), (8 * GIB, 4 * GIB));
    let sample = example();
    assert_eq!(
        sample.capacity,
        ResourceCapacity {
            cpu_milli: 8000,
            memory_bytes: 4 * GIB,
            disk_bytes: 4 * GIB
        }
    );
    assert!(
        sample
            .require_capacity(
                clock(300),
                SCOPE,
                budget(7, 3840, 4 * GIB - 128 * MIB),
                floor()
            )
            .is_ok()
    );
}

#[test]
fn malformed_missing_duplicate_negative_or_overflow_meminfo_is_hold() {
    for text in [
        "MemTotal: 100 kB\n",
        "MemTotal: 100 kB\nMemAvailable: 5 MB\n",
        "MemTotal: 100 kB\nMemAvailable: -1 kB\n",
        "MemTotal: 1 kB\nMemAvailable: 2 kB\n",
        "MemTotal: 0 kB\nMemAvailable: 0 kB\n",
        "MemTotal: 100 kB\nMemAvailable: 1 kB\nMemAvailable: 2 kB\n",
        "MemTotal: 18446744073709551615 kB\nMemAvailable: 1 kB\n",
        "MemTotal: 100 kB\nMemAvailable: 1 kB",
        "MemTotal: 100 kB\nMemAvailable: 1 kB garbage\n",
    ] {
        assert_eq!(meminfo(text), Err(Refusal::UnknownHeadroom), "{text:?}");
    }
    let mut text = input(&[]);
    text.meminfo = "MemAvailable: 8 kB\n";
    assert_eq!(
        sample_from_text(&text, clock(100), clock(200), SCOPE).unwrap_err(),
        Refusal::UnknownHeadroom
    );
}

#[test]
fn malformed_cpu_sets_and_quota_are_refused_without_expansion_overflow() {
    for text in [
        "\n",
        "0,0\n",
        "0-3,2-4\n",
        "4-2\n",
        "-1\n",
        "01\n",
        "0-999999999\n",
        "0-4096\n",
        "0, 1\n",
        "0",
    ] {
        assert_eq!(cpu_set(text), Err(Refusal::UnknownHeadroom), "{text:?}");
    }
    for text in [
        "max\n",
        "max 0\n",
        "1 0\n",
        "1 999999\n",
        "-1 1000\n",
        "1000 1000 1\n",
        "18446744073709551615 1000\n",
        "1000  1000\n",
    ] {
        assert_eq!(cpu_quota(text), Err(Refusal::UnknownHeadroom), "{text:?}");
    }
    assert_eq!(cpu_quota("max 100000\n"), Ok(None));
    assert_eq!(cpu_quota("150000 100000\n"), Ok(Some(1500)));
}

#[test]
fn cgroup_limits_all_ancestors_and_intersects_noncontiguous_effective_cpus() {
    let groups = [
        group(
            "0-3,6\n",
            "250000 100000\n",
            "3221225472\n",
            "2147483648\n",
            "1073741824\n",
        ),
        group("1,3,6\n", "max 100000\n", "max\n", "max\n", "536870912\n"),
    ];
    let mut text = input(&groups);
    text.root_cpuset = "0-3,6-7\n";
    assert_eq!(
        measured(&text).unwrap(),
        ResourceCapacity {
            cpu_milli: 2500,
            memory_bytes: GIB,
            disk_bytes: 4 * GIB
        }
    );
    let sample = sample_from_text(&text, clock(100), clock(200), SCOPE).unwrap();
    assert!(
        sample
            .require_capacity(clock(300), SCOPE, budget(1, 768, GIB), floor())
            .is_ok()
    );
    assert_eq!(
        sample.require_capacity(clock(300), SCOPE, budget(2, 768, GIB), floor()),
        Err(Refusal::Capacity)
    );
    assert_eq!(
        sample.require_capacity(clock(300), SCOPE, budget(1, 769, GIB), floor()),
        Err(Refusal::Capacity)
    );
}

#[test]
fn cgroup_missing_limits_disjoint_cpu_or_exceeded_memory_cap_are_hold() {
    let invalid = [group("0-1\n", "max 100000\n", "max\n", "\n", "0\n")];
    assert_eq!(measured(&input(&invalid)), Err(Refusal::UnknownHeadroom));
    let exceeded = [group("0-1\n", "max 100000\n", "4096\n", "max\n", "4097\n")];
    assert_eq!(measured(&input(&exceeded)), Err(Refusal::Pressure));
    let disjoint = [group("15\n", "max 100000\n", "max\n", "max\n", "0\n")];
    assert_eq!(measured(&input(&disjoint)), Err(Refusal::UnknownHeadroom));
    assert_eq!(memory_limit("-1\n"), Err(Refusal::UnknownHeadroom));
    assert_eq!(
        memory_limit("18446744073709551616\n"),
        Err(Refusal::UnknownHeadroom)
    );
}

#[test]
fn held_store_disk_uses_available_blocks_and_refuses_unknown_or_overflow() {
    let mut text = input(&[]);
    text.disk_available_blocks = u64::MAX;
    text.disk_fragment_size = 4096;
    assert_eq!(measured(&text), Err(Refusal::UnknownHeadroom));
    text.disk_available_blocks = 1;
    text.disk_fragment_size = 0;
    assert_eq!(measured(&text), Err(Refusal::UnknownHeadroom));
    text.disk_fragment_size = 4096;
    text.disk_available_inodes = 0;
    assert_eq!(measured(&text), Err(Refusal::UnknownHeadroom));
    text.disk_available_inodes = 1;
    let sample = sample_from_text(&text, clock(100), clock(200), SCOPE).unwrap();
    assert_eq!(
        sample.require_capacity(clock(300), SCOPE, budget(1, 1, 1), floor()),
        Err(Refusal::Capacity)
    );
}

#[test]
fn simultaneous_reserved_totals_and_policy_floor_never_overcommit() {
    let sample = example();
    let first = budget(3, 1800, 2 * GIB);
    let second = budget(4, 1800, 2 * GIB);
    assert!(
        sample
            .require_capacity(clock(300), SCOPE, first, floor())
            .is_ok()
    );
    assert!(
        sample
            .require_capacity(clock(300), SCOPE, second, floor())
            .is_ok()
    );
    let together = budget(
        first.vcpu + second.vcpu,
        first.memory_mib + second.memory_mib,
        first.disk_bytes + second.disk_bytes,
    );
    assert_eq!(
        sample.require_capacity(clock(300), SCOPE, together, floor()),
        Err(Refusal::Capacity)
    );
    for charged in [
        budget(8, 1, 1),
        budget(1, 3841, 1),
        budget(1, 1, 4 * GIB),
        budget(1, u64::MAX, 1),
        budget(1, 1, u64::MAX),
    ] {
        assert_eq!(
            sample.require_capacity(clock(300), SCOPE, charged, floor()),
            Err(Refusal::Capacity)
        );
    }
    let mut zero_floor = floor();
    zero_floor.memory_bytes = 0;
    assert_eq!(
        sample.require_capacity(clock(300), SCOPE, first, zero_floor),
        Err(Refusal::Invalid)
    );
}

#[test]
fn stale_future_wrong_boot_or_rebound_scope_cannot_authorize_capacity() {
    let sample = example();
    let charged = budget(1, 100, MIB);
    assert!(
        sample
            .require_capacity(clock(100 + MAX_AGE_NS), SCOPE, charged, floor())
            .is_ok()
    );
    assert_eq!(
        sample.require_capacity(clock(101 + MAX_AGE_NS), SCOPE, charged, floor()),
        Err(Refusal::Stale)
    );
    assert_eq!(
        sample.require_capacity(clock(199), SCOPE, charged, floor()),
        Err(Refusal::Stale)
    );
    assert_eq!(
        sample.require_capacity(clock(300), [8; 32], charged, floor()),
        Err(Refusal::Stale)
    );
    assert_eq!(
        sample.require_capacity(
            SampleClock {
                boot: [2; 16],
                monotonic_ns: 300
            },
            SCOPE,
            charged,
            floor()
        ),
        Err(Refusal::Stale)
    );
    assert_eq!(
        sample_from_text(&input(&[]), clock(200), clock(100), SCOPE).unwrap_err(),
        Refusal::Stale
    );
    assert_eq!(
        sample_from_text(&input(&[]), clock(0), clock(MAX_AGE_NS + 1), SCOPE).unwrap_err(),
        Refusal::Stale
    );
    assert_eq!(
        sample_from_text(&input(&[]), clock(100), clock(200), [0; 32]).unwrap_err(),
        Refusal::Stale
    );
}

#[test]
fn remeasurement_after_reservation_reduction_holds_instead_of_crediting() {
    let first = example();
    let charged = budget(2, 1024, GIB);
    assert!(
        first
            .require_capacity(clock(300), SCOPE, charged, floor())
            .is_ok()
    );
    let groups = [group("0-7\n", "200000 100000\n", "max\n", "max\n", "0\n")];
    let fresh = sample_from_text(&input(&groups), clock(301), clock(400), SCOPE).unwrap();
    assert!(first.current(clock(401), SCOPE).is_ok());
    assert_eq!(
        fresh.require_capacity(clock(401), SCOPE, charged, floor()),
        Err(Refusal::Capacity)
    );
    // Ledger owns the charge. This module has no refund or transition API.
}

#[test]
fn boot_identity_strict_nonzero_canonical_uuid() {
    assert_eq!(boot_id("01010101-0101-0101-0101-010101010101\n"), Ok(BOOT));
    for text in [
        "00000000-0000-0000-0000-000000000000\n",
        "00000000-0000-0000-0000-00000000000A\n",
        "00000000-0000-0000-0000-00000000000-\n",
        "01010101010101010101010101010101\n",
        "01010101-0101-0101-0101-010101010101",
    ] {
        assert_eq!(boot_id(text), Err(Refusal::UnknownHeadroom));
    }
}
