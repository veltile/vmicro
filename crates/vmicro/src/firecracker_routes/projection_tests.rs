use super::*;
use serde_json::Value;

const SOURCE: &[u8] = include_bytes!("fixtures/api.json");
const DESTINATION: &[u8] = include_bytes!("fixtures/db.json");
const OWNER: &str = "p390e2db2c75f67c1ab97c47e3259804347ed154e1276065d99d3855b3afeab6f";
const EPOCH: &str = "a0908b1cbec5ddde9e2c20329edd5f00f9aeed225b0fa15305d4c725d6b63873";
const SOURCE_GEN: &str = "11111111111111111111111111111111";
const SOURCE_ATTEMPT: &str = "33333333333333333333333333333333";
const DEST_GEN: &str = "44444444444444444444444444444444";
const DEST_ATTEMPT: &str = "55555555555555555555555555555555";

fn source() -> RouteTarget<'static> {
    RouteTarget {
        name: "api",
        owner: OWNER,
        generation: SOURCE_GEN,
        attempt: SOURCE_ATTEMPT,
    }
}

fn dest() -> RouteTarget<'static> {
    RouteTarget {
        name: "db",
        owner: OWNER,
        generation: DEST_GEN,
        attempt: DEST_ATTEMPT,
    }
}

fn authority(raw: &[u8]) -> RouteResult<ProjectionAuthority> {
    Ok(ProjectionAuthority {
        installation: [1; 16],
        incarnation: [2; 16],
        epoch: hex32(EPOCH)?,
        sha256: hex32(&crate::sha256_hex(raw))?,
    })
}

#[test]
fn app_fixture_becomes_two_exact_local_boot_profiles() -> RouteResult<()> {
    // Fixtures also checked byte-for-byte against the actual vmcrate producer.
    let first = project_boot_profile(SOURCE, source(), [3; 16], &authority(SOURCE)?)?;
    let second = project_boot_profile(DESTINATION, dest(), [4; 16], &authority(DESTINATION)?)?;
    assert_eq!(first.local.attempt, [0x33; 16]);
    assert_eq!(second.local.attempt, [0x55; 16]);
    assert_eq!(first.local.generation, [0x11; 16]);
    assert_eq!(second.local.generation, [0x44; 16]);
    assert_ne!(first.local.machine_digest, second.local.machine_digest);
    assert_eq!(first.rules, second.rules);
    assert_eq!(
        first.rules,
        vec![RouteRule {
            source: first.local.machine_digest,
            destination: second.local.machine_digest,
            port: 8080
        }]
    );
    assert_eq!(RouteBootProfile::decode(&first.encode()?)?, first);
    assert_eq!(RouteBootProfile::decode(&second.encode()?)?, second);
    Ok(())
}

#[test]
fn wrong_owner_attempt_generation_peer_or_nonce_refused() -> RouteResult<()> {
    let pin = authority(SOURCE)?;
    for target in [
        RouteTarget {
            owner: "p0000000000000000000000000000000000000000000000000000000000000001",
            ..source()
        },
        RouteTarget {
            attempt: DEST_ATTEMPT,
            ..source()
        },
        RouteTarget {
            generation: DEST_GEN,
            ..source()
        },
        dest(),
    ] {
        assert!(project_boot_profile(SOURCE, target, [3; 16], &pin).is_err());
    }
    assert!(project_boot_profile(SOURCE, source(), [0; 16], &pin).is_err());
    Ok(())
}

#[test]
fn stale_epoch_installation_incarnation_and_digest_refused() -> RouteResult<()> {
    for wrong in [
        ProjectionAuthority {
            epoch: [9; 32],
            ..authority(SOURCE)?
        },
        ProjectionAuthority {
            installation: [9; 16],
            ..authority(SOURCE)?
        },
        ProjectionAuthority {
            incarnation: [9; 16],
            ..authority(SOURCE)?
        },
        authority(DESTINATION)?,
    ] {
        assert!(project_boot_profile(SOURCE, source(), [3; 16], &wrong).is_err());
    }
    Ok(())
}

#[test]
fn wrong_service_or_reverse_rule_cannot_reuse_independent_pin() -> RouteResult<()> {
    let pin = authority(SOURCE)?;
    let mut doc: Document = serde_json::from_slice(SOURCE)?;
    doc.rules[0].port = 9090;
    let altered = serde_json::to_vec(&doc)?;
    assert!(project_boot_profile(&altered, source(), [3; 16], &pin).is_err());
    let rule = &mut doc.rules[0];
    std::mem::swap(&mut rule.source, &mut rule.destination);
    let reversed = serde_json::to_vec(&doc)?;
    assert!(project_boot_profile(&reversed, source(), [3; 16], &pin).is_err());
    Ok(())
}

#[test]
fn noncanonical_unknown_fields_foreign_rule_and_bounds_refuse_even_with_new_pin() -> RouteResult<()>
{
    let mut variants = Vec::new();
    let mut whitespace = SOURCE.to_vec();
    whitespace.push(b'\n');
    variants.push(whitespace);
    let mut v: Value = serde_json::from_slice(SOURCE)?;
    v["address"] = Value::String("host".into());
    variants.push(serde_json::to_vec(&v)?);
    let mut doc: Document = serde_json::from_slice(SOURCE)?;
    doc.rules[0].source = "foreign".into();
    variants.push(serde_json::to_vec(&doc)?);
    doc.rules[0].source = "api".into();
    doc.rules[0].port = 0;
    variants.push(serde_json::to_vec(&doc)?);
    doc.rules[0].port = 8080;
    doc.rules.push(doc.rules[0].clone());
    variants.push(serde_json::to_vec(&doc)?);
    doc.rules.clear();
    variants.push(serde_json::to_vec(&doc)?);
    for variant in variants {
        assert!(project_boot_profile(&variant, source(), [3; 16], &authority(&variant)?).is_err());
    }
    Ok(())
}

#[test]
fn actual_committed_profile_must_match_independent_projection_and_direction() -> RouteResult<()> {
    use micro_rpc::route::{EndpointRole, RouteBinding};
    let source_pin = authority(SOURCE)?;
    let dest_pin = authority(DESTINATION)?;
    let a = project_boot_profile(SOURCE, source(), [3; 16], &source_pin)?;
    let b = project_boot_profile(DESTINATION, dest(), [4; 16], &dest_pin)?;
    let actual_a = a.encode()?;
    let actual_b = b.encode()?;
    let binding = RouteBinding {
        installation: a.installation,
        incarnation: a.incarnation,
        epoch: a.epoch,
        scope_digest: a.scope_digest,
        stream: [21; 16],
        source: a.local,
        destination: b.local,
        role: EndpointRole::Source,
        port: 8080,
        challenge: [22; 32],
    };
    let make_a = |boot| CommittedProjection {
        raw: SOURCE,
        boot_bytes: boot,
        target: source(),
        boot_nonce: [3; 16],
        authority: &source_pin,
    };
    let make_b = || CommittedProjection {
        raw: DESTINATION,
        boot_bytes: &actual_b,
        target: dest(),
        boot_nonce: [4; 16],
        authority: &dest_pin,
    };
    verify_committed_pair((make_a(&actual_a), make_b()), &binding)?;
    assert!(verify_committed_pair((make_a(&actual_b), make_b()), &binding).is_err());
    let mut wrong = binding;
    wrong.port = 8081;
    assert!(verify_committed_pair((make_a(&actual_a), make_b()), &wrong).is_err());
    Ok(())
}
