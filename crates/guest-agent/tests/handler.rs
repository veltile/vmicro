//! Handler-level tests: request handling is exercised directly against the
//! library API (`Agent::handle`) and through the serve loop over an
//! in-memory duplex — no sockets, no spawned agent process (the native
//! binary end-to-end path lives in `tests/stdio_native.rs` and
//! tests/interop.rs).

#![cfg(unix)]

use guest_agent::{
    Agent, OP_FEATURES, OUTPUT_CAP_BYTES, Rejection, frame, reply_error, serve_stream,
};
use micro_rpc::framing::{
    MAX_FRAME_BYTES, MAX_TRANSFER_BLOB_BYTES, OP_CANCEL, OP_COPY_IN, OP_ERROR, OP_EXEC, OP_EXEC2,
    OP_EXPORT_DIFF, OP_PING, OP_STREAM, TransferEntry, build_copy_in, build_exec_request,
    build_exec2_request, build_export_diff, parse_error_reply,
};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// In-memory duplex halves: the serve loop reads scripted frames from a
/// cursor and accumulates replies, exactly like the fake streams in
/// micro-rpc's own unit tests (the fake wire bytes must not share the
/// agent's I/O paths).
struct MemReader {
    readable: Cursor<Vec<u8>>,
}

impl Read for MemReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.readable.read(buf)
    }
}

struct MemWriter {
    written: Vec<u8>,
}

impl Write for MemWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.written.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl MemWriter {
    const fn new() -> Self {
        Self {
            written: Vec::new(),
        }
    }

    /// Pop the first framed reply from what the agent wrote.
    fn framed_reply(&self) -> Vec<u8> {
        let bytes = &self.written;
        assert!(bytes.len() >= 4, "no framed reply was written");
        let length = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        assert!(
            bytes.len() >= 4 + length,
            "reply frame truncated: {} bytes announced, {} written",
            length,
            bytes.len()
        );
        bytes[4..4 + length].to_vec()
    }

    /// Everything written after the first framed reply.
    fn rest(&self) -> &[u8] {
        let length = u32::from_be_bytes([
            self.written[0],
            self.written[1],
            self.written[2],
            self.written[3],
        ]) as usize;
        &self.written[4 + length..]
    }
}

const fn duplex(readable: Vec<u8>) -> (MemReader, MemWriter) {
    (
        MemReader {
            readable: Cursor::new(readable),
        },
        MemWriter::new(),
    )
}

// Test fixture setup: a failure here must fail the test loudly, so the
// fixture keeps its `unwrap`.
#[allow(clippy::unwrap_used)]
fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vmagent-h-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn bin(name: &str) -> Vec<Vec<u8>> {
    // /bin exists on macOS and Linux (usrmerge) alike; probe /usr/bin as fallback.
    let p = format!("/bin/{name}");
    let path = if Path::new(&p).exists() {
        p
    } else {
        format!("/usr/bin/{name}")
    };
    vec![path.into_bytes()]
}

// --- PING / protocol surface -----------------------------------------------

#[test]
fn ping_replies_match_the_relay_semantics() {
    let agent = Agent::new(unique_dir("ping"));
    assert_eq!(agent.handle(&[OP_PING]).unwrap(), vec![OP_PING]);
    assert_eq!(
        agent.handle(&[OP_PING, 2]).unwrap(),
        vec![OP_PING, OP_FEATURES]
    );
    #[cfg(target_os = "linux")]
    assert_eq!(OP_FEATURES, 0x3d);
    #[cfg(not(target_os = "linux"))]
    assert_eq!(OP_FEATURES, 0x0d);
    // A PING body (even a non-2 feature byte) is refused.
    let rejection = agent.handle(&[OP_PING, 3]).unwrap_err();
    assert_eq!(rejection.message(), "PING carries a body");
    assert!(!rejection.fatal());
    let rejection = agent.handle(&[OP_PING, 2, 9]).unwrap_err();
    assert_eq!(rejection.message(), "PING carries a body");
}

#[cfg(target_os = "linux")]
#[test]
fn flush_root_returns_acknowledgement_after_syncfs() {
    let agent = Agent::new(unique_dir("flush-root"));
    assert_eq!(
        agent.handle(&[micro_rpc::OP_FLUSH_ROOT]).unwrap(),
        vec![micro_rpc::OP_FLUSH_ROOT]
    );
    assert_eq!(
        agent
            .handle(&[micro_rpc::OP_FLUSH_ROOT, 0])
            .unwrap_err()
            .message(),
        "FLUSH_ROOT carries a body"
    );
}

#[test]
fn empty_payload_and_stream_fail_refused() {
    let agent = Agent::new(unique_dir("empty"));
    assert_eq!(
        agent.handle(&[]).unwrap_err().message(),
        "empty request payload"
    );
    let rejection = agent
        .handle(&{
            let mut p = vec![OP_STREAM, 0, 0, 0, 1];
            p.extend_from_slice(&[0, 0, 0, 2]);
            p
        })
        .unwrap_err();
    assert_eq!(rejection.message(), "stream op not supported by agent v2.0");
    assert!(!rejection.fatal(), "STREAM must keep serving");
}

#[test]
fn unknown_opcode_is_fatal_with_an_error_message() {
    let agent = Agent::new(unique_dir("unknown"));
    let rejection = agent.handle(&[0x99]).unwrap_err();
    assert_eq!(rejection.message(), "unknown opcode 0x99");
    assert!(rejection.fatal(), "unknown opcodes must stop serving");
}

#[test]
fn cancel_of_an_absent_group_acks_zero() {
    let agent = Agent::new(unique_dir("cancel"));
    let id = 0x002A_0007u32;
    let mut request = vec![OP_CANCEL];
    request.extend_from_slice(&id.to_be_bytes());
    let ack = agent.handle(&request).unwrap();
    let mut expected = vec![OP_CANCEL];
    expected.extend_from_slice(&id.to_be_bytes());
    expected.push(0);
    assert_eq!(ack, expected, "absent group -> status 0");
    // Malformed shapes are refused by the L1 parser.
    assert_eq!(
        agent.handle(&[OP_CANCEL, 0, 0, 1]).unwrap_err().message(),
        "malformed serial RPC cancel request"
    );
}

// --- COPY_IN / EXPORT_DIFF --------------------------------------------------

#[test]
fn copy_in_writes_entries_then_export_round_trips() {
    let root = unique_dir("roundtrip");
    let agent = Agent::new(&root);
    let entries = vec![
        TransferEntry {
            path: b"hello.txt".to_vec(),
            mode: 0o644,
            data: b"hello".to_vec(),
        },
        TransferEntry {
            path: b"dir/nested/bin.dat".to_vec(),
            mode: 0o755,
            data: vec![0, 255, 7, 9],
        },
    ];
    let ack = agent.handle(&build_copy_in(&entries).unwrap()).unwrap();
    assert_eq!(ack, vec![OP_COPY_IN]);
    assert_eq!(std::fs::read(root.join("hello.txt")).unwrap(), b"hello");
    let nested = root.join("dir/nested/bin.dat");
    assert_eq!(std::fs::read(&nested).unwrap(), vec![0, 255, 7, 9]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "mode must be applied after the write");
    }

    let snapshot = agent.handle(&[OP_EXPORT_DIFF]).unwrap();
    assert_eq!(snapshot[0], OP_EXPORT_DIFF);
    let exported = micro_rpc::framing::parse_export_diff(&snapshot).unwrap();
    assert_eq!(exported.len(), 2);
    assert_eq!(exported[0].path, b"dir/nested/bin.dat");
    assert_eq!(exported[0].mode, 0o755);
    assert_eq!(exported[1].path, b"hello.txt");
    assert_eq!(exported[1].data, b"hello");
    // The wire reply is exactly what the L1 encoder produces.
    assert_eq!(snapshot, build_export_diff(&exported).unwrap());

    // A missing workspace root exports an empty snapshot.
    let missing = Agent::new(unique_dir("absent-root"));
    assert_eq!(
        missing.handle(&[OP_EXPORT_DIFF]).unwrap(),
        vec![OP_EXPORT_DIFF, 0, 0, 0, 0]
    );
}

// One linear refusal table mirroring the relay case by case; every line is
// one documented policy case, so the test stays whole and the `panic!` in
// the refusal helper is the deliberate test-failure signal.
#[allow(clippy::cognitive_complexity, clippy::panic)]
#[test]
fn copy_in_path_refusals_mirror_the_relay_plus_hidden_policy() {
    let root = unique_dir("refusals");
    let agent = Agent::new(&root);
    let refused = |path: &[u8]| -> String {
        let entries = vec![TransferEntry {
            path: path.to_vec(),
            mode: 0o644,
            data: b"x".to_vec(),
        }];
        match agent.handle(&build_copy_in(&entries).unwrap()) {
            Err(Rejection::Refused(message)) => message,
            other => panic!("expected refusal for {path:?}, got {other:?}"),
        }
    };
    assert_eq!(refused(b"/absolute/path"), "unsafe transfer path");
    assert_eq!(refused(b"../escape"), "unsafe transfer path");
    assert_eq!(refused(b""), "unsafe transfer path");
    assert_eq!(refused(b"a//b"), "unsafe transfer path");
    assert_eq!(refused(b"./x"), "unsafe transfer path");
    assert_eq!(refused(b"a/./b"), "unsafe transfer path");
    assert_eq!(refused(b"x/.git/hooks/y"), ".git/hooks is not allowed");
    // The relay refuses .git and hooks anywhere in the path, not only
    // adjacent — mirror that shape.
    assert_eq!(refused(b"hooks/.git/readme"), ".git/hooks is not allowed");
    // Agent delta: no allow-hidden flag byte exists on the wire.
    let hidden = refused(b".secret");
    assert!(hidden.contains("allow-hidden"), "{hidden}");
    assert!(refused(b"dir/.hidden/file").contains("allow-hidden"));
    // Symlink leaf and symlink components are both refused.
    std::fs::write(root.join("real.txt"), b"real").unwrap();
    std::os::unix::fs::symlink("real.txt", root.join("link.txt")).unwrap();
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::os::unix::fs::symlink("sub", root.join("dirlink")).unwrap();
    assert_eq!(refused(b"link.txt"), "symlink path component");
    assert_eq!(refused(b"dirlink/file.txt"), "symlink path component");
    // Non-UTF-8 paths are refused before any policy check.
    assert_eq!(refused(&[0xFF, 0xFE]), "transfer path is not UTF-8");
    // Nothing was written.
    assert!(std::fs::read_dir(&root).unwrap().count() > 0); // our fixtures
    assert!(!root.join("escape").exists());
    assert!(!root.join(".secret").exists());
}

#[test]
fn copy_in_malformed_payloads_fail_refused() {
    let agent = Agent::new(unique_dir("malformed"));
    let mut payload = build_copy_in(&[TransferEntry {
        path: b"ok.txt".to_vec(),
        mode: 0o644,
        data: b"x".to_vec(),
    }])
    .unwrap();
    payload.push(0);
    let rejection = agent.handle(&payload).unwrap_err();
    assert!(
        rejection.message().contains("trailing bytes"),
        "{rejection:?}"
    );
    let truncated = build_copy_in(&[TransferEntry {
        path: b"ok.txt".to_vec(),
        mode: 0o644,
        data: b"x".to_vec(),
    }])
    .unwrap();
    let rejection = agent.handle(&truncated[..truncated.len() - 1]).unwrap_err();
    assert!(!rejection.fatal());
    // Unsupported entry kind byte.
    let entry = build_copy_in(&[TransferEntry {
        path: b"k".to_vec(),
        mode: 0,
        data: b"z".to_vec(),
    }])
    .unwrap();
    let mut bad = entry;
    bad[1 + 4 + 4 + 1] = 7; // kind byte
    assert!(agent.handle(&bad).is_err());
}

#[test]
fn export_diff_refuses_oversized_snapshots() {
    // Per-blob cap: one file above 6 MiB.
    let root = unique_dir("blob-cap");
    let agent = Agent::new(&root);
    std::fs::write(root.join("big.bin"), vec![0u8; MAX_TRANSFER_BLOB_BYTES + 1]).unwrap();
    let rejection = agent.handle(&[OP_EXPORT_DIFF]).unwrap_err();
    assert_eq!(rejection.message(), "diff too large; narrow the workspace");

    // Frame cap: the snapshot reply must stay at or under MAX_FRAME_BYTES - 13.
    let root = unique_dir("frame-cap");
    let agent = Agent::new(&root);
    for i in 0u8..9 {
        std::fs::write(root.join(format!("f{i}.bin")), vec![i; 1024 * 1024]).unwrap();
    }
    let rejection = agent.handle(&[OP_EXPORT_DIFF]).unwrap_err();
    assert_eq!(rejection.message(), "diff too large; narrow the workspace");
    assert_eq!(OUTPUT_CAP_BYTES, MAX_FRAME_BYTES - 13);

    // Under the cap, nine 1 MiB files export fine (they fit exactly because
    // 8 MiB of blobs + overhead would exceed the cap, so use fewer).
    let root = unique_dir("frame-ok");
    let agent = Agent::new(&root);
    for i in 0u8..7 {
        std::fs::write(root.join(format!("f{i}.bin")), vec![i; 1024 * 1024]).unwrap();
    }
    let snapshot = agent.handle(&[OP_EXPORT_DIFF]).unwrap();
    assert!(snapshot.len() <= OUTPUT_CAP_BYTES, "{}", snapshot.len());
    assert_eq!(
        micro_rpc::framing::parse_export_diff(&snapshot)
            .unwrap()
            .len(),
        7
    );
}

#[test]
fn export_diff_skips_symlinked_dirs_and_refuses_symlink_files() {
    let root = unique_dir("walk-links");
    let agent = Agent::new(&root);
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/file.txt"), b"data").unwrap();
    std::os::unix::fs::symlink("sub", root.join("dirlink")).unwrap();
    let snapshot = agent.handle(&[OP_EXPORT_DIFF]).unwrap();
    let exported = micro_rpc::framing::parse_export_diff(&snapshot).unwrap();
    assert_eq!(exported.len(), 1, "symlinked dir must not be followed");
    assert_eq!(exported[0].path, b"sub/file.txt");

    let root = unique_dir("walk-link-file");
    let agent = Agent::new(&root);
    std::fs::write(root.join("real.txt"), b"x").unwrap();
    std::os::unix::fs::symlink("real.txt", root.join("link.txt")).unwrap();
    let rejection = agent.handle(&[OP_EXPORT_DIFF]).unwrap_err();
    assert_eq!(rejection.message(), "symlink in workspace");
}

// --- EXEC / EXEC2 -----------------------------------------------------------

#[test]
fn exec_runs_argv_and_reports_exit_codes() {
    let agent = Agent::new(unique_dir("exec"));
    // exit code passthrough (v1 reply shape, opcode 0x45)
    let argv = bin("sh")
        .into_iter()
        .chain([b"-c".to_vec(), b"exit 3".to_vec()])
        .collect::<Vec<_>>();
    let mut request = vec![OP_EXEC];
    request.extend_from_slice(&u32::try_from(argv.len()).unwrap().to_be_bytes());
    for arg in &argv {
        request.extend_from_slice(&u32::try_from(arg.len()).unwrap().to_be_bytes());
        request.extend_from_slice(arg);
    }
    request.extend_from_slice(&0u32.to_be_bytes());
    let reply = agent.handle(&request).unwrap();
    assert_eq!(reply[0], OP_EXEC);
    let code = u32::from_be_bytes([reply[1], reply[2], reply[3], reply[4]]);
    assert_eq!(code, 3);

    // Signal convention: 128 + N
    let argv = bin("sh")
        .into_iter()
        .chain([b"-c".to_vec(), b"kill -9 $$".to_vec()])
        .collect::<Vec<_>>();
    let mut request = vec![OP_EXEC];
    request.extend_from_slice(&u32::try_from(argv.len()).unwrap().to_be_bytes());
    for arg in &argv {
        request.extend_from_slice(&u32::try_from(arg.len()).unwrap().to_be_bytes());
        request.extend_from_slice(arg);
    }
    request.extend_from_slice(&0u32.to_be_bytes());
    let reply = agent.handle(&request).unwrap();
    let code = u32::from_be_bytes([reply[1], reply[2], reply[3], reply[4]]);
    assert_eq!(code, 137, "SIGKILL must be reported as 128 + 9");

    // Binary stdin round trip through cat.
    let input: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
    let request = build_exec_request(
        &[std::ffi::OsString::from(
            String::from_utf8(bin("cat").remove(0)).unwrap(),
        )],
        &input,
    )
    .unwrap();
    let reply = agent.handle(&request).unwrap();
    assert_eq!(reply[0], OP_EXEC);
    let code = u32::from_be_bytes([reply[1], reply[2], reply[3], reply[4]]);
    assert_eq!(code, 0);
    let out_len = u32::from_be_bytes([reply[5], reply[6], reply[7], reply[8]]) as usize;
    assert_eq!(out_len, input.len());
    assert_eq!(&reply[9..9 + out_len], &input[..]);
}

#[test]
fn exec2_enforces_deadlines_and_echoes_the_exec2_opcode() {
    let agent = Agent::new(unique_dir("exec2"));
    let input = b"roundtrip";
    let future = SystemTime::now() + Duration::from_secs(10);
    let request = build_exec2_request(
        &[std::ffi::OsString::from(
            String::from_utf8(bin("cat").remove(0)).unwrap(),
        )],
        input,
        u64::try_from(future.duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap(),
    )
    .unwrap();
    let reply = agent.handle(&request).unwrap();
    assert_eq!(reply[0], OP_EXEC2, "EXEC2 replies carry its own opcode");
    let code = u32::from_be_bytes([reply[1], reply[2], reply[3], reply[4]]);
    assert_eq!(code, 0);
    let out_len = u32::from_be_bytes([reply[5], reply[6], reply[7], reply[8]]) as usize;
    assert_eq!(&reply[9..9 + out_len], input);

    // An already-expired deadline kills the group and refuses. argv is
    // [sleep, 2]; the deadline is the Unix epoch, long past.
    let argv = bin("sleep")
        .into_iter()
        .chain([b"2".to_vec()])
        .collect::<Vec<_>>();
    let mut request = vec![OP_EXEC2];
    request.extend_from_slice(&u32::try_from(argv.len()).unwrap().to_be_bytes());
    for arg in &argv {
        request.extend_from_slice(&u32::try_from(arg.len()).unwrap().to_be_bytes());
        request.extend_from_slice(arg);
    }
    request.extend_from_slice(&0u32.to_be_bytes());
    request.extend_from_slice(&0u64.to_be_bytes());
    let rejection = agent.handle(&request).unwrap_err();
    assert_eq!(
        rejection.message(),
        "EXEC2 deadline exceeded; child process group killed"
    );
}

#[test]
fn exec_payload_shape_refusals() {
    let agent = Agent::new(unique_dir("shape"));
    // argc == 0
    let request = vec![OP_EXEC, 0, 0, 0, 0, 0, 0, 0, 0];
    let rejection = agent.handle(&request).unwrap_err();
    assert!(rejection.message().contains("empty argv"), "{rejection:?}");
    // stdin length mismatch
    let mut request = vec![OP_EXEC, 0, 0, 0, 1];
    request.extend_from_slice(&3u32.to_be_bytes());
    request.extend_from_slice(b"cat");
    request.extend_from_slice(&4u32.to_be_bytes());
    request.extend_from_slice(b"ab"); // 2 != 4
    let rejection = agent.handle(&request).unwrap_err();
    assert!(
        rejection.message().contains("stdin length mismatch"),
        "{rejection:?}"
    );
    // truncated argv entry
    let mut request = vec![OP_EXEC, 0, 0, 0, 1];
    request.extend_from_slice(&10u32.to_be_bytes());
    request.extend_from_slice(b"sh");
    let rejection = agent.handle(&request).unwrap_err();
    assert!(rejection.message().contains("truncated"), "{rejection:?}");
    // cannot exec a missing binary
    let request = build_exec_request(&["/nonexistent/vmagent-test-bin".into()], &[]).unwrap();
    let rejection = agent.handle(&request).unwrap_err();
    assert!(
        rejection.message().starts_with("cannot exec argv[0]:"),
        "{rejection:?}"
    );
}

#[test]
fn exec_output_above_the_capture_cap_refuses() {
    let agent = Agent::new(unique_dir("overflow"));
    // 9 MiB of stdout from dd: above MAX_FRAME_BYTES - 13. The pipes are
    // drained to EOF (discarded above the cap) and the request refuses.
    let argv = bin("dd")
        .into_iter()
        .chain([
            b"if=/dev/zero".to_vec(),
            b"bs=1048576".to_vec(),
            b"count=9".to_vec(),
        ])
        .collect::<Vec<_>>();
    let mut request = vec![OP_EXEC];
    request.extend_from_slice(&u32::try_from(argv.len()).unwrap().to_be_bytes());
    for arg in &argv {
        request.extend_from_slice(&u32::try_from(arg.len()).unwrap().to_be_bytes());
        request.extend_from_slice(arg);
    }
    request.extend_from_slice(&0u32.to_be_bytes());
    let rejection = agent.handle(&request).unwrap_err();
    assert!(
        rejection.message().contains("child output exceeded the"),
        "{rejection:?}"
    );
}

// --- serve loop over the in-memory duplex ------------------------------------

#[test]
fn serve_loop_answers_sequential_frames_and_exits_cleanly_at_eof() {
    let agent = Agent::new(unique_dir("serve"));
    let mut wire = Vec::new();
    wire.extend_from_slice(&frame(&[OP_PING]));
    wire.extend_from_slice(&frame(&[OP_PING, 2]));
    let (mut reader, mut writer) = duplex(wire);
    let code = serve_stream(&agent, &mut reader, &mut writer);
    assert_eq!(code, 0, "clean frame-boundary EOF must exit 0");
    assert_eq!(writer.framed_reply(), vec![OP_PING]);
    assert_eq!(read_frame(writer.rest()), vec![OP_PING, OP_FEATURES]);
    assert_eq!(
        writer.rest()[4 + u32::from_be_bytes([
            writer.rest()[0],
            writer.rest()[1],
            writer.rest()[2],
            writer.rest()[3]
        ]) as usize..],
        []
    );
}

/// Pop one framed payload from a written byte stream.
fn read_frame(bytes: &[u8]) -> Vec<u8> {
    let length = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    assert!(bytes.len() >= 4 + length, "reply frame truncated");
    bytes[4..4 + length].to_vec()
}

#[test]
fn serve_loop_maps_refusals_and_fatal_frames() {
    let agent = Agent::new(unique_dir("serve-map"));
    let mut wire = Vec::new();
    wire.extend_from_slice(&frame(&[])); // empty payload -> refused
    wire.extend_from_slice(&frame(&[OP_STREAM, 0, 0, 0, 1, 0, 0, 0, 2]));
    wire.extend_from_slice(&frame(&[0x7F])); // unknown -> fatal
    let (mut reader, mut writer) = duplex(wire);
    let code = serve_stream(&agent, &mut reader, &mut writer);
    assert_eq!(code, 1, "a fatal request must stop serving non-zero");
    let first = writer.framed_reply();
    assert_eq!(first[0], OP_ERROR);
    assert_eq!(parse_error_reply(&first).unwrap(), "empty request payload");
    // Second reply: stream refusal.
    let second = read_frame(writer.rest());
    assert_eq!(second[0], OP_ERROR);
    assert!(
        parse_error_reply(&second)
            .unwrap()
            .contains("stream op not supported"),
    );
    // Third reply: the fatal unknown-opcode ERROR frame, then the loop stops.
    let length = u32::from_be_bytes([
        writer.written[0],
        writer.written[1],
        writer.written[2],
        writer.written[3],
    ]) as usize;
    let rest = &writer.written[4 + length + 4 + second.len()..];
    let third = read_frame(rest);
    assert_eq!(parse_error_reply(&third).unwrap(), "unknown opcode 0x7F");
    let consumed = 4 + length + 4 + second.len() + 4 + third.len();
    assert_eq!(
        writer.written.len(),
        consumed,
        "no frames after the fatal one"
    );
}

#[test]
fn serve_loop_handles_truncation_and_oversize_announcements() {
    let agent = Agent::new(unique_dir("serve-trunc"));
    // Truncated payload: clean prefix, body cut by EOF.
    let mut wire = Vec::new();
    wire.extend_from_slice(&16u32.to_be_bytes());
    wire.extend_from_slice(b"only-nine-bytes!");
    wire.truncate(wire.len() - 1); // drop the last payload byte
    let (mut reader, mut writer) = duplex(wire);
    let code = serve_stream(&agent, &mut reader, &mut writer);
    assert_eq!(code, 1);
    assert_eq!(
        parse_error_reply(&writer.framed_reply()).unwrap(),
        "frame truncated by EOF"
    );

    // Announced frame above the cap: one ERROR, then stop.
    let mut wire = Vec::new();
    wire.extend_from_slice(&(u32::try_from(MAX_FRAME_BYTES).unwrap() + 1).to_be_bytes());
    let (mut reader, mut writer) = duplex(wire);
    let code = serve_stream(&agent, &mut reader, &mut writer);
    assert_eq!(code, 1);
    let error = parse_error_reply(&writer.framed_reply()).unwrap();
    assert!(
        error.contains("exceeds the 8388608-byte protocol cap"),
        "{error}"
    );

    // Partial prefix EOF: no frame is written, exit non-zero.
    let (mut reader, mut writer) = duplex(vec![0, 0, 1]);
    let code = serve_stream(&agent, &mut reader, &mut writer);
    assert_eq!(code, 1);
    assert!(writer.written.is_empty(), "no reply is possible mid-prefix");

    // reply_error matches the reference encoding and cap behavior.
    let encoded = reply_error("boom");
    let mut expected = vec![OP_ERROR];
    expected.extend_from_slice(&4u32.to_be_bytes());
    expected.extend_from_slice(b"boom");
    assert_eq!(encoded, expected);
    let huge = "x".repeat(MAX_FRAME_BYTES);
    let encoded = reply_error(&huge);
    assert!(encoded.len() <= MAX_FRAME_BYTES);
    assert_eq!(encoded.len(), 5 + (MAX_FRAME_BYTES - 5));
}
