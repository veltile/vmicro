#![allow(clippy::unwrap_used)]
use super::*;
use serde_json::{Value, json};

const CLAIM: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REQUEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ATTEMPT: &str = "11111111111111111111111111111111";
const DISK: &str = "22222222222222222222222222222222";
const SLOT: DirectoryIdentity = DirectoryIdentity {
    device: 4,
    inode: 8,
};

fn binding() -> PurgeBinding {
    PurgeBinding {
        name: "example".into(),
        owner_run_id: "owner-1".into(),
        generation: "abc123".into(),
        attempt_id: ATTEMPT.into(),
        disk_id: DISK.into(),
    }
}

fn witness(phase: &str) -> Value {
    json!({"schema":1,"phase":phase,"name":"example","owner_run_id":"owner-1","generation":"abc123",
        "attempt_id":ATTEMPT,"disk_id":DISK,"spawn_claim_id":CLAIM,"helper_pid":4301,
        "helper_proc_start":20,"guest_shutdown_request_id":REQUEST,
        "control_scope":{"instance":{"device":4,"inode":8},"control":{"device":4,"inode":9}}})
}

fn terminal() -> Value {
    json!({"schema":1,"name":"example","generation":"abc123","attempt_id":ATTEMPT,"monotonic_ns":90,
        "stop_reason":"requested","spawn_claim_id":CLAIM,"stop_control_claim_id":CLAIM,
        "flush_outcome":"unknown","provider_state":"stopped"})
}

fn encode(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn payloads(t: &Value, i: &Value, f: &Value) -> [Vec<u8>; 4] {
    let (t, i, f) = (encode(t), encode(i), encode(f));
    [
        encode(
            &json!({"schema":1,"name":"example","owner_run_id":"owner-1","generation":"abc123",
        "attempt_id":ATTEMPT,"disk_id":DISK,"stopped_unix":20,"flush":"confirmed",
        "vz_retirement_proof":{"schema":1,"spawn_claim_id":CLAIM,"helper_pid":4301,"helper_proc_start":20,
            "terminal_sha256":crate::sha256_hex(&t),"stop_intent_sha256":crate::sha256_hex(&i),
            "flush_witness_sha256":crate::sha256_hex(&f)}}),
        ),
        t,
        i,
        f,
    ]
}

fn check(p: &[Vec<u8>; 4]) -> io::Result<EvidenceHashes> {
    validate(&binding(), SLOT, p.each_ref().map(Vec::as_slice))
}

#[test]
fn exact_tuple_control_scope_and_raw_bytes_are_bound() {
    let p = payloads(&terminal(), &witness("intent"), &witness("confirmed"));
    let h = check(&p).unwrap();
    assert_eq!(h.receipt, crate::sha256_hex(&p[0]));
    let mut raw = p.clone();
    raw[2].push(b'\n');
    assert!(check(&raw).is_err());
    assert!(
        validate(
            &binding(),
            DirectoryIdentity {
                device: 4,
                inode: 80
            },
            p.each_ref().map(Vec::as_slice)
        )
        .is_err()
    );
}

#[test]
fn skipped_legacy_or_missing_proof_is_not_retirement_authority() {
    let p = payloads(&terminal(), &witness("intent"), &witness("confirmed"));
    for field in [
        "stop_intent_sha256",
        "flush_witness_sha256",
        "terminal_sha256",
    ] {
        let mut copy = p.clone();
        let mut value: Value = serde_json::from_slice(&copy[0]).unwrap();
        value["vz_retirement_proof"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        copy[0] = encode(&value);
        assert!(check(&copy).is_err());
    }
    let mut copy = p;
    let mut value: Value = serde_json::from_slice(&copy[0]).unwrap();
    value["flush"] = json!("skipped");
    copy[0] = encode(&value);
    assert!(check(&copy).is_err());
}

#[test]
fn recomputed_hash_does_not_authorize_mismatched_terminal_or_witness() {
    let mut t = terminal();
    t["provider_state"] = json!("error");
    assert!(check(&payloads(&t, &witness("intent"), &witness("confirmed"))).is_err());
    for (field, value) in [
        (
            "guest_shutdown_request_id",
            json!("cccccccccccccccccccccccccccccccc"),
        ),
        ("helper_pid", json!(4444)),
        ("owner_run_id", json!("other")),
        ("phase", json!("intent")),
    ] {
        let mut f = witness("confirmed");
        f[field] = value;
        assert!(check(&payloads(&terminal(), &witness("intent"), &f)).is_err());
    }
    let mut f = witness("confirmed");
    f["control_scope"]["control"]["inode"] = json!(80);
    assert!(check(&payloads(&terminal(), &witness("intent"), &f)).is_err());
}
