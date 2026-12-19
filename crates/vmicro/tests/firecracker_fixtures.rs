//! Deterministic Firecracker layout and workspace fixtures.
//!
//! This target imports the native provider source, including its Unix UDS
//! transport. Portable lifecycle and Hyper-V fixtures remain in the binary
//! unit tests; the Windows CLI frontend has its own state-free smoke target.
#![cfg(unix)]

#[path = "../src/firecracker.rs"]
mod firecracker;
#[allow(dead_code)]
struct Instance {
    owner_run_id: Option<String>,
    generation: Option<String>,
    attempt_id: Option<String>,
    disk_id: Option<String>,
}

#[path = "../src/lifecycle.rs"]
#[allow(dead_code)]
mod lifecycle;

#[test]
fn pinned_layout_and_config_fixture_are_deterministic() {
    let attempt = "0123456789abcdef0123456789abcdef";
    let layout = firecracker::firecracker_layout(
        std::path::Path::new("/var/lib/vmicro"),
        "firecracker",
        attempt,
        1024,
    )
    .unwrap();
    assert_eq!(
        layout.api_socket,
        std::path::Path::new(
            "/var/lib/vmicro/firecracker/0123456789abcdef0123456789abcdef/root/run/firecracker.socket",
        )
    );
    let config = firecracker::config_json(
        std::path::Path::new("/image/vmlinux"),
        std::path::Path::new("/jail/root/base.ext4"),
        std::path::Path::new("/jail/root/workspace.ext4"),
        2,
        512,
        7,
        &layout.guest_channel_base,
    );
    assert_eq!(
        config,
        serde_json::json!({
            "boot-source": {"kernel_image_path":"/image/vmlinux","boot_args":"console=ttyS0 reboot=k panic=1 pci=off i8042.noaux quiet init=/vmagent --vsock"},
            "machine-config": {"vcpu_count":2,"mem_size_mib":512},
            "drives": [
                {"drive_id":"rootfs","path_on_host":"/jail/root/base.ext4","is_root_device":true,"is_read_only":true},
                {"drive_id":"workspace","path_on_host":"/jail/root/workspace.ext4","is_root_device":false,"is_read_only":false}
            ],
            "vsock": {"guest_cid":7,"uds_path":"/var/lib/vmicro/firecracker/0123456789abcdef0123456789abcdef/root/run/bewray-vsock"}
        })
    );
    assert!(config.get("network-interfaces").is_none());
    assert!(config.to_string().find("firecracker.socket").is_none());
}

#[test]
fn workspace_fixture_refuses_foreign_digest_before_open() {
    let directory = std::env::temp_dir().join(format!("vmicro-fc-fixture-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir(&directory).unwrap();
    let disk = directory.join("workspace.ext4");
    let metadata = directory.join("disk.json");
    let identity = firecracker::WorkspaceIdentity {
        disk_id: "0123456789abcdef0123456789abcdef".into(),
        digest: "sha256:fixture".into(),
    };
    let mut format_calls = 0;
    firecracker::create_workspace_disk(&disk, &metadata, &identity, 4096, |_| {
        format_calls += 1;
        Ok(())
    })
    .unwrap();
    let before = std::fs::read(&disk).unwrap();
    let mut foreign = identity.clone();
    foreign.digest = "sha256:foreign".into();
    assert!(firecracker::open_workspace_disk(&disk, &metadata, &foreign).is_err());
    drop(firecracker::open_workspace_disk(&disk, &metadata, &identity).unwrap());
    assert_eq!(format_calls, 1);
    assert_eq!(std::fs::read(&disk).unwrap(), before);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn workspace_create_refuses_existing_disk_without_overwrite() {
    let directory = std::env::temp_dir().join(format!("vmicro-fc-existing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir(&directory).unwrap();
    let disk = directory.join("workspace.ext4");
    let metadata = directory.join("disk.json");
    std::fs::write(&disk, b"preserve-me").unwrap();
    let identity = firecracker::WorkspaceIdentity {
        disk_id: "d".into(),
        digest: "sha256:x".into(),
    };
    let mut format_calls = 0;
    assert!(
        firecracker::create_workspace_disk(&disk, &metadata, &identity, 4096, |_| {
            format_calls += 1;
            Ok(())
        })
        .is_err()
    );
    assert_eq!(format_calls, 0);
    assert_eq!(std::fs::read(&disk).unwrap(), b"preserve-me");
    assert!(!metadata.exists());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn workspace_resume_missing_or_foreign_metadata_has_no_disk_effect() {
    let directory = std::env::temp_dir().join(format!("vmicro-fc-resume-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir(&directory).unwrap();
    let disk = directory.join("workspace.ext4");
    let metadata = directory.join("disk.json");
    std::fs::write(&disk, b"preserve-me").unwrap();
    let expected = firecracker::WorkspaceIdentity {
        disk_id: "expected".into(),
        digest: "sha256:expected".into(),
    };
    assert!(firecracker::open_workspace_disk(&disk, &metadata, &expected).is_err());
    let foreign = firecracker::WorkspaceIdentity {
        disk_id: "foreign".into(),
        digest: "sha256:foreign".into(),
    };
    std::fs::write(&metadata, serde_json::to_vec(&foreign).unwrap()).unwrap();
    assert!(firecracker::open_workspace_disk(&disk, &metadata, &expected).is_err());
    assert_eq!(std::fs::read(&disk).unwrap(), b"preserve-me");
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn version_and_kvm_preflight_parse_only_supplied_evidence() {
    assert_eq!(
        firecracker::parse_version_output("Firecracker v1.18.0"),
        Some("1.18.0".into())
    );
    assert_eq!(
        firecracker::parse_version_output(r#"{"firecracker_version":"1.18.0"}"#),
        Some("1.18.0".into())
    );
    assert!(firecracker::parse_version_output("unknown").is_none());
    assert_eq!(
        firecracker::parse_version_output("1.18.0"),
        Some("1.18.0".into())
    );
    assert_eq!(
        firecracker::parse_version_output(r#"{"version":"1.18.0"}"#),
        Some("1.18.0".into())
    );
    assert!(firecracker::compare_provider_versions("1.18.0", "1.18.0", Some("1.18.0")).is_ok());
    assert!(firecracker::compare_provider_versions("1.18.0", "1.17.0", None).is_err());
    assert!(firecracker::compare_provider_versions("1.18.0", "1.18.0", Some("1.17.0")).is_err());
    assert!(firecracker::kvm_accessible_from_probe(true, true));
    assert!(!firecracker::kvm_accessible_from_probe(true, false));
}

#[cfg(unix)]
#[test]
fn api_get_has_no_body_and_preserves_success_and_fault_responses() {
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::time::Duration;
    let path = std::env::temp_dir().join(format!("vmicro-fc-http-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let peer = std::thread::spawn(move || {
        for (path, status, body) in [
            ("/", "204 No Content", ""),
            (
                "/version",
                "400 Bad Request",
                r#"{"fault_message":"invalid config"}"#,
            ),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            assert_eq!(
                std::str::from_utf8(&request).unwrap(),
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
            );
            stream
                .set_read_timeout(Some(Duration::from_millis(75)))
                .unwrap();
            // No request bytes may follow the terminator before the reply.
            assert!(
                matches!(stream.read(&mut byte), Err(error) if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock))
            );
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    let ok = firecracker::api_get(&path, "/").unwrap();
    assert_eq!(ok.status, 204);
    let err = firecracker::api_get(&path, "/version").unwrap_err();
    assert!(err.contains("invalid config"));
    peer.join().unwrap();
    let _ = std::fs::remove_file(path);
}

#[cfg(unix)]
#[test]
fn api_put_and_patch_preserve_json_entity_headers() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Duration;

    fn read_request(
        reader: &mut BufReader<UnixStream>,
        method: &str,
        path: &str,
        body: serde_json::Value,
    ) {
        let expected = serde_json::to_vec(&body).unwrap();
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut headers).unwrap(), 0);
        }
        assert_eq!(
            headers,
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                expected.len()
            )
        );
        let mut got = vec![0; expected.len()];
        reader.read_exact(&mut got).unwrap();
        assert_eq!(got, expected);
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    }

    let path = std::env::temp_dir().join(format!("fc-json-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let peer = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        for (path, body) in [
            (
                "/boot-source",
                firecracker::boot_json(std::path::Path::new("/image/kernel")),
            ),
            (
                "/drives/rootfs",
                firecracker::drive_json(std::path::Path::new("/image/rootfs"), true),
            ),
            (
                "/drives/workspace",
                firecracker::drive_json(std::path::Path::new("/instance/workspace"), false),
            ),
            (
                "/vsock",
                firecracker::vsock_json(7, std::path::Path::new("/instance/vsock")),
            ),
            (
                "/machine-config",
                serde_json::json!({"mem_size_mib": 512, "vcpu_count": 1}),
            ),
            (
                "/actions",
                serde_json::json!({"action_type":"InstanceStart"}),
            ),
        ] {
            read_request(&mut reader, "PUT", path, body);
        }
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        read_request(
            &mut BufReader::new(stream),
            "PATCH",
            "/vm",
            serde_json::json!({"state":"Paused"}),
        );
    });
    let spec = firecracker::SpawnSpec {
        name: "fixture".into(),
        generation: "generation".into(),
        kernel: "/image/kernel".into(),
        rootfs: "/image/rootfs".into(),
        overlay: None,
        cpu: 1,
        memory_mb: 512,
        intent: "create".into(),
        disk_id: "disk".into(),
        digest: "digest".into(),
        attempt_id: "attempt".into(),
        port: 1024,
        cid: 7,
    };
    firecracker::configure_and_start(
        &path,
        &spec,
        std::path::Path::new("/instance/workspace"),
        7,
        std::path::Path::new("/instance/vsock"),
    )
    .unwrap();
    assert_eq!(firecracker::stop_api(&path).unwrap().status, 204);
    peer.join().unwrap();
    std::fs::remove_file(path).unwrap();
}

#[cfg(unix)]
#[test]
fn api_peer_that_never_answers_fails_within_read_timeout() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    let root = std::env::temp_dir().join(format!("vmicro-fc-timeout-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).unwrap();
    let path = root.join("api.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0; 1];
        let _ = stream.read(&mut request);
        std::thread::sleep(std::time::Duration::from_secs(4));
    });
    let started = std::time::Instant::now();
    let error = firecracker::api_get(&path, "/version").unwrap_err();
    assert!(error.contains("firecracker-api-read-failed"), "{error}");
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
    // api_get is read-only: the only entry under this isolated root is the
    // listener socket, and no state files were created by the failed call.
    let entries = std::fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0], path);
    peer.join().unwrap();
    let _ = std::fs::remove_file(&path);

    let listener = UnixListener::bind(&path).unwrap();
    let responder = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            .unwrap();
    });
    assert_eq!(firecracker::api_get(&path, "/version").unwrap().status, 200);
    responder.join().unwrap();
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn guest_relay_accepts_a_second_connection_after_first_closes() {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    fn exchange(stream: &mut UnixStream, payload: &[u8]) -> Vec<u8> {
        stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(payload).unwrap();
        let mut length = [0; 4];
        stream.read_exact(&mut length).unwrap();
        let mut response = vec![0; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut response).unwrap();
        response
    }

    let root = std::env::temp_dir().join(format!("vmicro-fc-relay-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).unwrap();
    let incoming_path = root.join("guest.sock");
    let upstream_path = root.join("rpc.sock");
    let incoming = UnixListener::bind(&incoming_path).unwrap();
    let upstream = UnixListener::bind(&upstream_path).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let relay_stop = Arc::clone(&stop);
    let relay_upstream = upstream_path.clone();
    let relay = std::thread::spawn(move || {
        firecracker::relay_guest_connections(incoming, relay_upstream, relay_stop).unwrap()
    });
    let peer = std::thread::spawn(move || {
        for expected in [vec![b'P'], vec![b'e', 0, 0, 0, 0]] {
            let (mut stream, _) = upstream.accept().unwrap();
            let mut length = [0; 4];
            stream.read_exact(&mut length).unwrap();
            let mut payload = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut payload).unwrap();
            assert_eq!(payload, expected);
            let reply = if payload == *b"P" {
                vec![b'P']
            } else {
                vec![b'e', 0]
            };
            stream
                .write_all(&(reply.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
        }
    });

    let mut first = UnixStream::connect(&incoming_path).unwrap();
    assert_eq!(exchange(&mut first, b"P"), b"P");
    drop(first);
    let mut second = UnixStream::connect(&incoming_path).unwrap();
    assert_eq!(exchange(&mut second, &[b'e', 0, 0, 0, 0]), vec![b'e', 0]);
    drop(second);
    peer.join().unwrap();
    stop.store(true, Ordering::Release);
    let wake = UnixStream::connect(&incoming_path).unwrap();
    drop(wake);
    relay.join().unwrap();
    let _ = std::fs::remove_dir_all(root);
}

/// D1: terminal-evidence composition. A confirmed Firecracker teardown
/// needs the recorded process provably gone AND the per-attempt API socket
/// provably silent; an undecided probe is a refusal, never a stop.
#[test]
fn terminal_evidence_table_refuses_undecided_and_living_providers() {
    assert_eq!(
        firecracker::terminal_stop_evidence(true, firecracker::ApiProbe::Silent),
        Ok(())
    );
    assert_eq!(
        firecracker::terminal_stop_evidence(false, firecracker::ApiProbe::Silent),
        Err("vmm_process_still_alive")
    );
    assert_eq!(
        firecracker::terminal_stop_evidence(true, firecracker::ApiProbe::Answering),
        Err("api_socket_still_answers")
    );
    assert_eq!(
        firecracker::terminal_stop_evidence(true, firecracker::ApiProbe::Unknown("io")),
        Err("api_socket_evidence_unknown")
    );
}

/// D1: /proc parsing fixtures. The comm field may contain parentheses and
/// spaces; the columns after it must not shift.
#[test]
fn proc_stat_and_socket_table_parsing_survive_hostile_comms() {
    let stat = "4242 (fir)ecracker --sock) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 77777 1 1";
    assert_eq!(
        firecracker::start_ticks_from_stat(stat),
        Some(77777),
        "the last ')' closes the comm field"
    );
    assert_eq!(firecracker::process_state_from_stat(stat), Some('S'));
    let table = "0000000000000000: 00000002 00000000 00010000 0001 01 424242 /jail/a/root/run/firecracker.socket\n";
    assert_eq!(
        firecracker::api_socket_inode(table, "/jail/a/root/run/firecracker.socket"),
        Ok(424242)
    );
    let links = [
        (9u32, "socket:[424242]".to_string()),
        (8u32, "anon_inode:[eventfd]".to_string()),
    ];
    assert_eq!(
        firecracker::owner_pid_of_socket(&links, 424242),
        Some(9),
        "only the process owning the API socket descriptor is the VMM"
    );
}

/// D1: the per-attempt API socket probe against a live listener, a listener
/// that vanished, and a path that was never a socket.
#[cfg(unix)]
#[test]
fn api_socket_probe_reflects_listener_presence() {
    use std::os::unix::net::UnixListener;
    let root = std::env::temp_dir().join(format!("vmicro-fc-probe-fixture-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let socket = root.join("firecracker.socket");
    let listener = UnixListener::bind(&socket).unwrap();
    assert_eq!(
        firecracker::probe_api_socket(&socket),
        firecracker::ApiProbe::Answering,
        "a live API listener means the VMM is still serving"
    );
    drop(listener);
    std::fs::remove_file(&socket).unwrap();
    assert_eq!(
        firecracker::probe_api_socket(&socket),
        firecracker::ApiProbe::Silent
    );
    let plain = root.join("plain");
    std::fs::write(&plain, b"file").unwrap();
    assert!(matches!(
        firecracker::probe_api_socket(&plain),
        firecracker::ApiProbe::Unknown(_)
    ));
    let _ = std::fs::remove_dir_all(root);
}

/// D6: the supervisor allocates the smallest free guest CID under the
/// recorded set — never name-derived — and the scan refuses unreadable
/// records instead of risking a hidden collision.
#[test]
fn cid_allocation_uses_the_recorded_set_not_the_name() {
    assert_eq!(
        firecracker::allocate_cid([firecracker::FIRST_GUEST_CID, 4]),
        5,
        "the freed slot is reused; the name plays no part"
    );
    assert_eq!(
        firecracker::allocate_cid([]),
        firecracker::FIRST_GUEST_CID,
        "allocation starts at the first guest CID"
    );
    let state = std::env::temp_dir().join(format!("vmicro-fc-cid-scan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state);
    for cid in 3..=7u32 {
        let dir = state.join(format!("occupied-{cid}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("instance.json"),
            format!(r#"{{"pid":1,"vsock_cid":{cid}}}"#),
        )
        .unwrap();
    }
    std::fs::create_dir_all(state.join("legacy")).unwrap();
    std::fs::write(state.join("legacy").join("instance.json"), br#"{"pid":2}"#).unwrap();
    let used = firecracker::scan_used_vsock_cids(&state).unwrap();
    assert!(used.contains(&firecracker::cid_for("legacy")));
    assert_eq!(
        firecracker::allocate_cid(used),
        firecracker::cid_for("legacy") + 1,
        "the legacy reservation is skipped even though it is name-derived"
    );
    let _ = std::fs::remove_dir_all(state);
}

#[cfg(unix)]
#[test]
fn api_peer_observes_all_configuration_calls_before_instance_start() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    let path = std::env::temp_dir().join(format!("vmicro-fc-sequence-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let peer = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let expected = [
            "PUT /boot-source",
            "PUT /drives/rootfs",
            "PUT /drives/workspace",
            "PUT /vsock",
            "PUT /machine-config",
            "PUT /actions",
        ];
        for request in expected {
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            assert!(first.starts_with(request), "unexpected API order: {first}");
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse::<usize>().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        }
    });
    let spec = firecracker::SpawnSpec {
        name: "fixture".into(),
        generation: "g".into(),
        kernel: "/kernel".into(),
        rootfs: "/rootfs".into(),
        overlay: None,
        cpu: 2,
        memory_mb: 512,
        intent: "create".into(),
        disk_id: "disk".into(),
        digest: "sha256:pin".into(),
        attempt_id: "0123456789abcdef0123456789abcdef".into(),
        port: 1024,
        cid: 7,
    };
    firecracker::configure_and_start(
        &path,
        &spec,
        std::path::Path::new("/workspace"),
        7,
        std::path::Path::new("/run/vsock"),
    )
    .unwrap();
    peer.join().unwrap();
    let _ = std::fs::remove_file(path);
}
