#![cfg(unix)]
//! Spawn dispatch checks for runtime selection, spec translation, and errors.

use serde_json::{Value, json};
use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "vmicro-spawn-{}-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
}

fn evidence(
    root: &std::path::Path,
    script: Option<&std::path::Path>,
    exit_code: Option<i32>,
) -> String {
    let read = |path: &std::path::Path| {
        std::fs::read_to_string(path)
            .unwrap_or_else(|e| format!("<unavailable: {}: {e}>", path.display()))
    };
    let script_text = script
        .map(|path| format!("{}:\n{}", path.display(), read(path)))
        .unwrap_or_else(|| "<none>".to_owned());
    let mut files = Vec::new();
    for name in ["received.json", "received.env"] {
        let path = root.join(name);
        if path.exists() {
            files.push(format!("{}:\n{}", path.display(), read(&path)));
        }
    }
    let log = root.join("state/vmicro.log");
    format!(
        "\nspawn test evidence:\nroot: {}\nscript: {}\nchild exit code: {:?}\nvmicro.log ({}):\n{}\nreceived files:\n{}",
        root.display(),
        script_text,
        exit_code,
        log.display(),
        read(&log),
        if files.is_empty() {
            "<none>".to_owned()
        } else {
            files.join("\n")
        }
    )
}

macro_rules! assert_with_evidence {
    ($root:expr, $script:expr, $code:expr, $($assertion:tt)+) => {{
        let details = evidence($root, $script, $code);
        assert!($($assertion)+, "{}", details);
    }};
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn base(image: &str) -> Value {
    json!({"intent":"create","name":"test-vm","image":image,"cpu":2,"memory_mb":1024,"vsock_socket":"/tmp/test.sock"})
}

fn isolated(command: &mut Command, root: &std::path::Path) {
    command.env("HOME", root.join("home"));
    command.env("XDG_CONFIG_HOME", root.join("xdg"));
    command.env("VMICRO_CONFIG", root.join("missing-config.toml"));
}

fn write_config(path: &std::path::Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
}

fn image_digest(bundle: &std::path::Path, state: &std::path::Path) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_vmicro"))
        .args(["image", "add", "--path"])
        .arg(bundle)
        .env("VMICRO_STATE_DIR", state)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn helper_script(root: &std::path::Path, output: &std::path::Path) -> PathBuf {
    let script = root.join("runtime.sh");
    std::fs::write(
        &script,
        format!("#!/bin/sh\ncat > '{}'\nexit 37\n", output.display()),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

fn run_vz_spawn(
    root: &std::path::Path,
    script: &std::path::Path,
    spec: &Value,
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
    command
        .arg("spawn")
        .env("VMICRO_VZ_HELPER", script)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::piped());
    isolated(&mut command, root);
    command.env("VMICRO_STATE_DIR", root.join("state"));
    let mut child = command.spawn().unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), spec).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn spawn_pinned_bundle_rejects_tampered_bytes_before_runtime() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let t = Temp::new();
    std::fs::write(t.0.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(t.0.join("rootfs.ext4"), b"rootfs").unwrap();
    let digest = image_digest(&t.0, &t.0.join("image-state"));
    std::fs::write(t.0.join("rootfs.ext4"), b"tampered").unwrap();
    let received = t.0.join("received.json");
    let script = helper_script(&t.0, &received);
    let mut spec = base(t.0.to_str().unwrap());
    spec["image_digest"] = json!(digest);
    let output = run_vz_spawn(&t.0, &script, &spec);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("image bytes no longer match the pinned digest")
    );
    assert!(!received.exists());
    assert!(!t.0.join("state/test-vm/instance.json").exists());
}

#[test]
fn spawn_pinned_bundle_accepts_matching_digest_and_forwards_identity() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let t = Temp::new();
    std::fs::write(t.0.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(t.0.join("rootfs.ext4"), b"rootfs").unwrap();
    let digest = image_digest(&t.0, &t.0.join("image-state"));
    let received = t.0.join("received.json");
    let script = helper_script(&t.0, &received);
    let mut spec = base(t.0.to_str().unwrap());
    spec["image_digest"] = json!(&digest);
    spec["generation"] = json!("abc123");
    spec["owner_run_id"] = json!("run-42");
    let output = run_vz_spawn(&t.0, &script, &spec);
    assert_eq!(output.status.code(), Some(37));
    let received: Value = serde_json::from_slice(&std::fs::read(received).unwrap()).unwrap();
    assert_eq!(received["generation"], "abc123");
    assert_eq!(received["owner_run_id"], "run-42");
    let pinned =
        t.0.join("state/images/objects")
            .join(digest.trim_start_matches("sha256:"));
    assert_eq!(received["kernel"], pinned.join("vmlinux").to_str().unwrap());
    assert_eq!(
        received["rootfs"],
        pinned.join("rootfs.ext4").to_str().unwrap()
    );
    std::fs::write(t.0.join("rootfs.ext4"), b"source later changed").unwrap();
    assert_eq!(
        std::fs::read(pinned.join("rootfs.ext4")).unwrap(),
        b"rootfs"
    );
}

#[test]
fn spawn_digest_pin_rejects_explicit_paths_and_invalid_bindings_before_runtime() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let t = Temp::new();
    std::fs::write(t.0.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(t.0.join("rootfs.ext4"), b"rootfs").unwrap();
    let received = t.0.join("received.json");
    let script = helper_script(&t.0, &received);
    for spec in [
        json!({"name":"test-vm","kernel":t.0.join("vmlinux"),"rootfs":t.0.join("rootfs.ext4"),"image_digest":format!("sha256:{}", "a".repeat(64)),"cpu":2,"memory_mb":1024,"vsock_socket":"/tmp/test.sock"}),
        json!({"name":"test-vm","image":t.0,"image_digest":"SHA256:bad","cpu":2,"memory_mb":1024,"vsock_socket":"/tmp/test.sock"}),
        json!({"name":"test-vm","image":t.0,"generation":"not-hex!","cpu":2,"memory_mb":1024,"vsock_socket":"/tmp/test.sock"}),
    ] {
        let output = run_vz_spawn(&t.0, &script, &spec);
        assert_eq!(output.status.code(), Some(2));
        assert!(!received.exists());
        assert!(!t.0.join("state/test-vm/instance.json").exists());
    }
}

#[test]
fn spawn_vz_rejects_port_forwards_before_runtime() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let t = Temp::new();
    std::fs::write(t.0.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(t.0.join("rootfs.ext4"), b"rootfs").unwrap();
    let received = t.0.join("received.json");
    let script = helper_script(&t.0, &received);
    let mut spec = base(t.0.to_str().unwrap());
    spec["forwards"] = json!([{"port":1234,"guest_socket":"/run/app.sock"}]);
    let output = run_vz_spawn(&t.0, &script, &spec);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("port forwards are not supported on this provider")
    );
    assert!(!received.exists());
}

#[test]
fn fake_runtime_receives_translated_spec_and_exit_status() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let t = Temp::new();
    std::fs::write(t.0.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(t.0.join("rootfs.ext4"), b"rootfs").unwrap();
    let output = t.0.join("received.json");
    let argv_output = t.0.join("received.argv");
    let script = t.0.join("runtime.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ncat > '{}'\nexit 37\n",
            argv_output.display(),
            output.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
    command
        .arg("spawn")
        .env("VMICRO_VZ_HELPER", &script)
        .stdin(Stdio::piped());
    isolated(&mut command, &t.0);
    command.env("VMICRO_STATE_DIR", t.0.join("state"));
    let mut child = command.spawn().unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), &base(t.0.to_str().unwrap())).unwrap();
    let exit_code = child.wait().unwrap().code();
    assert_with_evidence!(&t.0, Some(&script), exit_code, exit_code == Some(37));
    let received_argv = std::fs::read_to_string(argv_output).unwrap();
    assert_with_evidence!(&t.0, Some(&script), exit_code, received_argv == "spawn\n");
    let received: Value = serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
    assert_with_evidence!(
        &t.0,
        Some(&script),
        exit_code,
        received["kernel"] == t.0.join("vmlinux").to_str().unwrap()
    );
    assert_with_evidence!(
        &t.0,
        Some(&script),
        exit_code,
        received["rootfs"] == t.0.join("rootfs.ext4").to_str().unwrap()
    );
    assert_with_evidence!(
        &t.0,
        Some(&script),
        exit_code,
        received["vsock_port_id"] == 1024
    );
    let log = std::fs::read_to_string(t.0.join("state/vmicro.log")).unwrap();
    assert_with_evidence!(
        &t.0,
        Some(&script),
        exit_code,
        log.contains("vmicro: config=") && log.contains("(absent)")
    );
    assert_with_evidence!(
        &t.0,
        Some(&script),
        exit_code,
        log.contains("vmicro: state=") && log.contains("(source=env)")
    );
    assert_with_evidence!(
        &t.0,
        Some(&script),
        exit_code,
        log.contains("vmicro: runtime=") && log.contains("(source=env)")
    );
}

#[test]
fn missing_runtime_has_actionable_error() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let t = Temp::new();
    std::fs::write(t.0.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(t.0.join("rootfs.ext4"), b"rootfs").unwrap();
    let config = t.0.join("missing-config.toml");
    let stderr_path = t.0.join("stderr.log");
    let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
    command
        .arg("spawn")
        .env_remove("VMICRO_VZ_HELPER")
        .stdin(Stdio::piped())
        .stderr(Stdio::from(File::create(&stderr_path).unwrap()));
    isolated(&mut command, &t.0);
    command.env("VMICRO_STATE_DIR", t.0.join("state"));
    let mut child = command.spawn().unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), &base(t.0.to_str().unwrap())).unwrap();
    let status = child.wait().unwrap();
    assert_with_evidence!(&t.0, None, status.code(), status.code() != Some(0));
    let stderr = std::fs::read_to_string(stderr_path).unwrap();
    assert_with_evidence!(
        &t.0,
        None,
        status.code(),
        stderr.contains(&format!(
            "no platform runtime: set VMICRO_VZ_HELPER or platform_runtime in {}",
            config.display()
        ))
    );
}

#[test]
fn config_runtime_and_state_are_used_and_state_is_exported() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let t = Temp::new();
    std::fs::write(t.0.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(t.0.join("rootfs.ext4"), b"rootfs").unwrap();
    let stdin_path = t.0.join("received.json");
    let env_path = t.0.join("received.env");
    let script = t.0.join("runtime.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s' \"$VMICRO_STATE_DIR\" > '{}'\ncat > '{}'\nexit 0\n",
            env_path.display(),
            stdin_path.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let config = t.0.join("config.toml");
    write_config(
        &config,
        &format!(
            "platform_runtime = {:?}\nstate_dir = {:?}\n",
            script.to_string_lossy(),
            t.0.join("state").to_string_lossy()
        ),
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
    command
        .arg("spawn")
        .env("VMICRO_CONFIG", &config)
        .env_remove("VMICRO_VZ_HELPER")
        .stdin(Stdio::piped());
    isolated(&mut command, &t.0);
    command.env("VMICRO_CONFIG", &config);
    let state_dir = t.0.join("state");
    command.env("VMICRO_STATE_DIR", &state_dir);
    let mut child = command.spawn().unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), &base(t.0.to_str().unwrap())).unwrap();
    let exit_code = child.wait().unwrap().code();
    assert_with_evidence!(&t.0, Some(&script), exit_code, exit_code == Some(0));
    let received_env = std::fs::read_to_string(&env_path).unwrap();
    assert_with_evidence!(
        &t.0,
        Some(&script),
        exit_code,
        received_env == t.0.join("state").to_string_lossy()
    );
    assert_with_evidence!(&t.0, Some(&script), exit_code, stdin_path.exists());
    let log = std::fs::read_to_string(state_dir.join("vmicro.log")).unwrap();
    assert_with_evidence!(
        &t.0,
        Some(&script),
        exit_code,
        log.contains(&format!("vmicro: config={} (loaded)", config.display()))
    );
    assert_with_evidence!(
        &t.0,
        Some(&script),
        exit_code,
        log.contains(&format!(
            "vmicro: state={} (source=env)",
            state_dir.display()
        ))
    );
    assert_with_evidence!(
        &t.0,
        Some(&script),
        exit_code,
        log.contains("vmicro: runtime=") && log.contains("(source=config)")
    );
}

#[test]
fn environment_runtime_overrides_config_runtime() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let t = Temp::new();
    std::fs::write(t.0.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(t.0.join("rootfs.ext4"), b"rootfs").unwrap();
    let config_script = t.0.join("config-runtime.sh");
    let env_script = t.0.join("env-runtime.sh");
    std::fs::write(&config_script, "#!/bin/sh\nexit 41\n").unwrap();
    std::fs::write(&env_script, "#!/bin/sh\ncat >/dev/null\nexit 42\n").unwrap();
    for script in [&config_script, &env_script] {
        std::fs::set_permissions(script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let config = t.0.join("config.toml");
    write_config(
        &config,
        &format!("platform_runtime = {:?}\n", config_script.to_string_lossy()),
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
    command
        .arg("spawn")
        .env("VMICRO_CONFIG", &config)
        .env("VMICRO_VZ_HELPER", &env_script)
        .stdin(Stdio::piped());
    isolated(&mut command, &t.0);
    command
        .env("VMICRO_CONFIG", &config)
        .env("VMICRO_VZ_HELPER", &env_script);
    command.env("VMICRO_STATE_DIR", t.0.join("state"));
    let mut child = command.spawn().unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), &base(t.0.to_str().unwrap())).unwrap();
    let exit_code = child.wait().unwrap().code();
    assert_with_evidence!(&t.0, Some(&env_script), exit_code, exit_code == Some(42));
}

#[test]
fn malformed_config_fails_closed_and_unknown_key_warns() {
    let t = Temp::new();
    let config = t.0.join("config.toml");
    let stderr_path = t.0.join("stderr.log");
    write_config(&config, "platform_runtime = [\n");
    let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
    command
        .args(["status", "--name", "missing"])
        .env("VMICRO_CONFIG", &config)
        .stderr(Stdio::from(File::create(&stderr_path).unwrap()));
    isolated(&mut command, &t.0);
    command.env("VMICRO_CONFIG", &config);
    let status = command.status().unwrap();
    assert_with_evidence!(&t.0, None, status.code(), status.code() != Some(0));
    let stderr = std::fs::read_to_string(&stderr_path).unwrap();
    assert_with_evidence!(
        &t.0,
        None,
        status.code(),
        stderr.contains(&format!("invalid config {}", config.display()))
    );

    write_config(&config, "mystery = 1\n");
    let stderr_file = File::create(&stderr_path).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
    command
        .args(["status", "--name", "missing"])
        .env("VMICRO_CONFIG", &config)
        .stderr(Stdio::from(stderr_file));
    isolated(&mut command, &t.0);
    command.env("VMICRO_CONFIG", &config);
    let _status = command.status().unwrap();
    let stderr = std::fs::read_to_string(stderr_path).unwrap();
    assert_with_evidence!(
        &t.0,
        None,
        _status.code(),
        stderr.contains("unknown config keys")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn standalone_create_cannot_dispatch_over_managed_start_fence() {
    use std::io::Write;

    let fixture = Temp::new();
    let root = &fixture.0;
    let state = root.join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let pending = state.join("managed-starts/test-vm/pending.json");
    std::fs::create_dir_all(pending.parent().unwrap()).unwrap();
    let marker = br#"{"schema":1,"stage":"dispatch_fenced","name":"test-vm"}"#;
    std::fs::write(&pending, marker).unwrap();

    let bundle = root.join("bundle");
    std::fs::create_dir(&bundle).unwrap();
    std::fs::write(bundle.join("vmlinux"), b"test kernel").unwrap();
    std::fs::write(bundle.join("rootfs.ext4"), b"test filesystem").unwrap();

    let sentinel = root.join("provider-invoked");
    let fake_provider = root.join("firecracker");
    std::fs::write(
        &fake_provider,
        format!("#!/bin/sh\n: > '{}'\nexit 97\n", sentinel.display()),
    )
    .unwrap();
    std::fs::set_permissions(&fake_provider, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = root.join("config.toml");
    std::fs::write(
        &config,
        format!(
            "fc_bin = {:?}\nfc_jailer = {:?}\n",
            fake_provider, fake_provider
        ),
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
    isolated(&mut command, root);
    let mut child = command
        .arg("spawn")
        .env("VMICRO_CONFIG", &config)
        .env("VMICRO_FC_BIN", &fake_provider)
        .env("VMICRO_FC_JAILER", &fake_provider)
        .env("VMICRO_STATE_DIR", &state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(base(bundle.to_str().unwrap()).to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("managed start unresolved under lifecycle lock; provider dispatch refused")
    );
    assert!(state.join("locks/test-vm.lifecycle").is_file());
    assert!(!sentinel.exists());
    assert_eq!(std::fs::read(&pending).unwrap(), marker);
    assert!(!state.join("test-vm").exists());
}
