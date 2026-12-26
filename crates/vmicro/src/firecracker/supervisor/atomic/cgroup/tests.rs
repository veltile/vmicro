use super::*;

fn seal(inode: u64) -> CgroupSeal {
    CgroupSeal {
        device: 1,
        inode,
        mount: 2,
    }
}
fn limits() -> ProviderLimits {
    ProviderLimits {
        cpu_quota_micros: 200_000,
        cpu_period_micros: 100_000,
        memory_max_bytes: 1_073_741_824,
        memory_high_bytes: 805_306_368,
        memory_swap_max_bytes: 0,
        pids_max: 64,
        cpuset_cpus_effective: "0-1,3".into(),
    }
}
fn budget() -> ProviderBudget {
    ProviderBudget {
        guest_vcpu: 2,
        guest_memory_mib: 512,
        charged_vcpu: 2,
        charged_memory_mib: 1024,
    }
}
const GEN: &str = "123456789abcdef0123456789abcdef0";
fn enrollment() -> CgroupEnrollment {
    CgroupEnrollment {
        generation: GEN.into(),
        allocation_cgroup_rel: ALLOCATION.into(),
        allocation_cgroup_seal: seal(20),
        management_cgroup_rel: MANAGEMENT.into(),
        management_cgroup_seal: seal(21),
        provider_cgroup_rel: PROVIDER.into(),
        provider_cgroup_seal: seal(22),
        resource_scope_sha256: [1; 32],
        boot_id: "12345678-1234-1234-1234-123456789abc".into(),
        limits: limits(),
        budget: budget(),
    }
}

#[test]
fn provider_cgroup_exact_catalog_assignment_paths_and_distinct_mount_seals() {
    assert!(enrollment().validate(GEN).is_ok());
    assert!(
        enrollment()
            .validate("223456789abcdef0123456789abcdef0")
            .is_err()
    );
    let mut wrong_leaf = enrollment();
    wrong_leaf.provider_cgroup_rel = format!("{ALLOCATION}/{GEN}");
    assert!(wrong_leaf.validate(GEN).is_err());
    for generation in [
        "",
        "00000000000000000000000000000000",
        "A23456789abcdef0123456789abcdef0",
        "../evil",
        "abc",
    ] {
        assert!(enrollment().validate(generation).is_err());
    }
    let mut e = enrollment();
    e.provider_cgroup_rel = format!("{MANAGEMENT}/{GEN}");
    assert!(e.validate(GEN).is_err());
    let mut e = enrollment();
    e.provider_cgroup_seal = e.allocation_cgroup_seal;
    assert!(e.validate(GEN).is_err());
    let mut e = enrollment();
    e.management_cgroup_seal.mount = 77;
    assert!(e.validate(GEN).is_err());
    let mut e = enrollment();
    e.resource_scope_sha256 = [0; 32];
    assert!(e.validate(GEN).is_err());
    let mut e = enrollment();
    e.boot_id = "00000000-0000-0000-0000-000000000000".into();
    assert!(e.validate(GEN).is_err());
}

#[test]
fn provider_cgroup_finite_enrolled_limits_and_canonical_cpu_sets() {
    assert!(limits().validate().is_ok());
    assert!(limits().validate_budget(budget()).is_ok());
    for (guest_vcpu, guest_memory_mib, charged_vcpu, charged_memory_mib) in [
        (1, 512, 2, 1024),
        (2, 769, 2, 1024),
        (2, 512, 1, 1024),
        (2, 512, 2, 512),
        (2, u64::MAX, 2, 1024),
    ] {
        assert!(
            limits()
                .validate_budget(ProviderBudget {
                    guest_vcpu,
                    guest_memory_mib,
                    charged_vcpu,
                    charged_memory_mib
                })
                .is_err()
        );
    }
    let mut rounded = limits();
    rounded.memory_max_bytes += 1;
    assert!(rounded.validate_budget(budget()).is_err());
    let mut charged = budget();
    charged.charged_memory_mib += 1;
    assert!(rounded.validate_budget(charged).is_ok());

    assert_eq!(cpu_count("0-1,3").unwrap(), 3);
    for raw in [
        "", "max", "0,1", "2-2", "2-1", "1-3,3", "4,2", "01", "0-2,3-4", "1048576", "0,", "0\n",
        "0 1",
    ] {
        assert!(cpu_count(raw).is_err(), "{raw}");
    }
    assert_eq!(parse_cpu("200000 100000\n").unwrap(), (200_000, 100_000));
    for raw in [
        "max 100000\n",
        "200000  100000\n",
        "200000 100000",
        "0x1 100000\n",
        "0200000 100000\n",
    ] {
        assert!(parse_cpu(raw).is_err(), "{raw}");
    }
    let edits: [fn(&mut ProviderLimits); 6] = [
        |l: &mut ProviderLimits| l.cpu_quota_micros = 400_000,
        |l: &mut ProviderLimits| l.cpu_period_micros = 0,
        |l: &mut ProviderLimits| l.memory_high_bytes = l.memory_max_bytes + 1,
        |l: &mut ProviderLimits| l.memory_swap_max_bytes = 1,
        |l: &mut ProviderLimits| l.pids_max = 0,
        |l: &mut ProviderLimits| l.pids_max = 4097,
    ];
    for edit in edits {
        let mut l = limits();
        edit(&mut l);
        assert!(l.validate().is_err());
    }
}

#[test]
fn provider_cgroup_leaf_and_empty_controls_refuse_partial_or_foreign_values() {
    assert!(require_leaf("nr_descendants 0\nnr_dying_descendants 0\n").is_ok());
    for raw in [
        "nr_descendants 1\nnr_dying_descendants 0\n",
        "nr_descendants 0\n",
        "nr_descendants 0\nnr_descendants 0\nnr_dying_descendants 0\n",
        "nr_descendants 0\nnr_dying_descendants 1\n",
    ] {
        assert!(require_leaf(raw).is_err(), "{raw}");
    }
    let empty = "populated 0\nfrozen 0\n";
    assert!(require_empty("", "", empty, "0\n").is_ok());
    for (p, t, e, c) in [
        ("7\n", "", empty, "0\n"),
        ("", "7\n", empty, "0\n"),
        ("", "", "populated 1\nfrozen 0\n", "0\n"),
        ("", "", "populated 0\nfrozen 1\n", "0\n"),
        ("", "", empty, "1\n"),
        ("", "", "populated 0\n", "0\n"),
    ] {
        assert!(require_empty(p, t, e, c).is_err());
    }
}

#[test]
fn provider_cgroup_resource_digest_exact_parent_scope_excludes_provider_leaf() {
    let seals = std::array::from_fn(|i| seal(u64::try_from(i + 1).unwrap()));
    let expected = scope_digest(seals);
    assert_eq!(
        expected,
        [
            221, 206, 208, 72, 236, 247, 188, 206, 12, 243, 139, 93, 194, 215, 116, 64, 153, 195,
            117, 137, 125, 129, 121, 107, 130, 127, 180, 110, 1, 70, 216, 59
        ]
    );
    let mut changed = seals;
    changed[8].inode += 1;
    assert_ne!(scope_digest(changed), expected);
    let mut changed = seals;
    changed[6].mount += 1;
    assert_ne!(scope_digest(changed), expected);
}

#[test]
fn provider_cgroup_native_api_is_typed_without_constructing_root_handles() {
    let _: fn(&str, &File, CgroupEnrollment) -> io::Result<HeldProviderCgroup> =
        HeldProviderCgroup::open;
    let _: fn(&HeldProviderCgroup) -> io::Result<()> = HeldProviderCgroup::verify_prelaunch;
    let _: fn(&HeldProviderCgroup) -> io::Result<()> = HeldProviderCgroup::verify;
    let _: fn(&HeldProviderCgroup) -> CgroupSeal = HeldProviderCgroup::seal;
    let _: fn(&HeldProviderCgroup, u32) -> io::Result<()> = HeldProviderCgroup::verify_membership;
    let _: fn(&HeldProviderCgroup) -> RawFd = HeldProviderCgroup::as_raw_fd;
}
