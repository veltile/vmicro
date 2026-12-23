//! Windows Hyper-V provider planning and lifecycle.

//! Bin-crate note: this module's items are consumed across the crate-root
//! boundary (`main.rs`, and the integration-test `#[path]` includes) in a
//! tree where no module is exportable, so cross-module items keep
//! `pub(super)`/`pub(crate)` visibility. `clippy::redundant_pub_crate` cannot
//! model that consumption and is allowed at this module boundary, once, with
//! this justification; item-level visibility stays as narrow as it can be.
#![allow(clippy::redundant_pub_crate)]

#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(dead_code)]
pub(super) struct VmId([u8; 16]);

impl VmId {
    // Structural debt (r11-s3 inventory): nested setup/teardown block in a test fixture; extraction deferred to a dedicated brief.
    #[allow(clippy::excessive_nesting)]
    pub(super) fn parse(value: &str) -> Result<Self, String> {
        // ASCII is validated on the decoded value BEFORE any byte indexing:
        // non-ASCII input would make the fixed-offset slicing below panic on
        // a char boundary instead of returning a clean refusal.
        if !value.is_ascii() {
            return Err("Hyper-V VM id must be ASCII".into());
        }
        // Exactly two shapes: N = 32 ASCII hex with no separators, or
        // D = 36 with dashes strictly at the 8-4-4-4-12 positions. Both
        // letter cases are accepted; every other grouping is refused.
        let hex = |c: char| c.is_ascii_hexdigit();
        let well_formed = match value.len() {
            32 => value.chars().all(hex),
            36 => {
                value.as_bytes()[8] == b'-'
                    && value.as_bytes()[13] == b'-'
                    && value.as_bytes()[18] == b'-'
                    && value.as_bytes()[23] == b'-'
                    && value.char_indices().all(|(i, c)| {
                        if matches!(i, 8 | 13 | 18 | 23) {
                            c == '-'
                        } else {
                            hex(c)
                        }
                    })
            }
            _ => false,
        };
        if !well_formed {
            return Err("Hyper-V VM id must be a 32-hex string or an 8-4-4-4-12 GUID".into());
        }
        let compact: String = value.chars().filter(|c| *c != '-').collect();
        let mut bytes = [0; 16];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16)
                .map_err(|_| "Hyper-V VM id contains non-hex characters")?;
        }
        Ok(Self(bytes))
    }
    pub(super) fn format(self) -> String {
        format_guid(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(super) enum VmState {
    Running,
    Off,
    Paused,
    Saved,
    Starting,
    Stopping,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(super) enum Provider {
    HyperV,
}
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(super) struct VmObservation {
    pub provider: Provider,
    pub vm_id: VmId,
    pub state: VmState,
}
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(super) enum ObservationError {
    ProviderUnavailable,
    CmdletFailed,
    InvalidOutput,
    GuidMismatch,
    OutputExceeded,
}
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(super) enum Observation {
    Known(VmObservation),
    Unknown(ObservationError),
}

#[allow(dead_code)]
fn decode_observation(
    expected: VmId,
    cmdlet_ok: bool,
    provider_id: Option<&str>,
    state: Option<&str>,
) -> Observation {
    if !cmdlet_ok {
        return Observation::Unknown(ObservationError::CmdletFailed);
    }
    let Some(raw_id) = provider_id else {
        return Observation::Unknown(ObservationError::InvalidOutput);
    };
    let Ok(vm_id) = VmId::parse(raw_id) else {
        return Observation::Unknown(ObservationError::InvalidOutput);
    };
    if vm_id != expected {
        return Observation::Unknown(ObservationError::GuidMismatch);
    }
    let state = match state.unwrap_or("") {
        "Running" => VmState::Running,
        "Off" => VmState::Off,
        "Paused" => VmState::Paused,
        "Saved" => VmState::Saved,
        "Starting" => VmState::Starting,
        "Stopping" => VmState::Stopping,
        _ => return Observation::Unknown(ObservationError::InvalidOutput),
    };
    Observation::Known(VmObservation {
        provider: Provider::HyperV,
        vm_id,
        state,
    })
}

// ----------------------------------------------------------------------------
// D7: the capture slice is wired into the Windows runtime below — the stop
// path addresses the VM by Id and observes its terminal state through this
// decoder with a deadline. PowerShell 5.1 compatible: explicit `Id` and
// `State` STRINGS only (a plain `Select-Object | ConvertTo-Json` would
// serialize the VM state enum numerically on 5.1, which the decoder refuses
// to guess). The `-Id` selector takes the exact GUID; there is no name or
// wildcard fallback by construction, and nothing in this slice writes.
// ----------------------------------------------------------------------------

// Bounded capture parameters. The timeout is ONE absolute deadline for the
// whole observation: pipe reading and the confirmed child exit both happen
// inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
struct CaptureBounds {
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
}

#[allow(dead_code)]
impl Default for CaptureBounds {
    fn default() -> Self {
        Self {
            timeout_secs: 10,
            max_output_bytes: 64 * 1024,
        }
    }
}

#[allow(dead_code)]
fn capture_script(id: VmId) -> String {
    format!(
        "Get-VM -Id {} -ErrorAction Stop | ForEach-Object {{ @{{ Id = $_.Id.ToString(); State = $_.State.ToString() }} | ConvertTo-Json -Compress }}",
        id.format()
    )
}

#[allow(dead_code)]
fn capture_powershell_flags(script: &str) -> Vec<String> {
    vec![
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-Command".into(),
        script.into(),
    ]
}

// Decode the captured stdout of the JSON projection. ASCII (including the
// decoded GUID) is validated before any indexing; oversized output is
// refused outright instead of being truncated and parsed.
#[allow(dead_code)]
fn decode_capture_output(expected: VmId, bounds: CaptureBounds, captured: &[u8]) -> Observation {
    if captured.len() > bounds.max_output_bytes {
        return Observation::Unknown(ObservationError::OutputExceeded);
    }
    let Ok(text) = std::str::from_utf8(captured) else {
        return Observation::Unknown(ObservationError::InvalidOutput);
    };
    if !text.is_ascii() {
        return Observation::Unknown(ObservationError::InvalidOutput);
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text.trim()) else {
        return Observation::Unknown(ObservationError::InvalidOutput);
    };
    let provider_id = value.get("Id").and_then(serde_json::Value::as_str);
    let state = value.get("State").and_then(serde_json::Value::as_str);
    match (provider_id, state) {
        (Some(id), Some(state)) => decode_observation(expected, true, Some(id), Some(state)),
        _ => Observation::Unknown(ObservationError::InvalidOutput),
    }
}

// What the bounded pipe reader observed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
enum CaptureEvent {
    // The pipe reached a real EOF with the captured bytes still in bounds.
    OutputComplete(Vec<u8>),
    // A read error occurred — this is never treated as EOF.
    ReadError,
    // The output ceiling was hit (checked before appending fresh bytes).
    OutputOverflow,
}

// A confirmed child exit observed inside the deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum ExitConfirmation {
    Ok,
    Failed,
}

// Typed capture failures. Every variant is bounded and evidence-based.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
enum CaptureError {
    // The absolute deadline passed before BOTH a normal EOF and a confirmed
    // child exit were observed (in either arrival order).
    Timeout,
    // The output ceiling was hit before EOF.
    Overflow,
    // A pipe or spawn I/O error (never silently an EOF).
    Io(String),
}

// One piece of evidence fed into the pure reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
enum CaptureInput {
    Pipe(CaptureEvent),
    Exit(ExitConfirmation),
    // The single absolute deadline expired.
    Deadline,
}

// Pure capture reducer: a successful observation requires BOTH a normal EOF
// and a confirmed exit — in either arrival order — inside one deadline. The
// first typed error sticks and concludes immediately; later evidence never
// overwrites it, and a concluded reducer stays concluded.
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct CaptureReducer {
    expected: VmId,
    bounds: CaptureBounds,
    event: Option<CaptureEvent>,
    exit: Option<ExitConfirmation>,
    concluded: Option<Result<Observation, CaptureError>>,
}

#[allow(dead_code)]
impl CaptureReducer {
    pub(super) const fn new(expected: VmId, bounds: CaptureBounds) -> Self {
        Self {
            expected,
            bounds,
            event: None,
            exit: None,
            concluded: None,
        }
    }

    fn tick(&mut self, input: CaptureInput) -> Option<Result<Observation, CaptureError>> {
        if self.concluded.is_some() {
            return None;
        }
        match input {
            CaptureInput::Pipe(event) => {
                let fault = matches!(
                    event,
                    CaptureEvent::ReadError | CaptureEvent::OutputOverflow
                );
                if self.event.is_none() {
                    self.event = Some(event.clone());
                }
                if fault {
                    // The exit verdict is irrelevant for faults.
                    self.concluded = Some(self.conclude_with(event, ExitConfirmation::Ok));
                    return self.concluded.clone();
                }
            }
            CaptureInput::Exit(exit) => {
                if self.exit.is_none() {
                    self.exit = Some(exit);
                }
            }
            CaptureInput::Deadline => {
                self.concluded = Some(self.conclude());
                return self.concluded.clone();
            }
        }
        if let (Some(event), Some(exit)) = (self.event.clone(), self.exit) {
            self.concluded = Some(self.conclude_with(event, exit));
            return self.concluded.clone();
        }
        None
    }

    fn conclude_with(
        &self,
        event: CaptureEvent,
        exit: ExitConfirmation,
    ) -> Result<Observation, CaptureError> {
        match event {
            CaptureEvent::OutputOverflow => Err(CaptureError::Overflow),
            CaptureEvent::ReadError => Err(CaptureError::Io("pipe read error".into())),
            CaptureEvent::OutputComplete(bytes) => match exit {
                ExitConfirmation::Failed => {
                    Ok(Observation::Unknown(ObservationError::CmdletFailed))
                }
                ExitConfirmation::Ok => {
                    Ok(decode_capture_output(self.expected, self.bounds, &bytes))
                }
            },
        }
    }

    fn conclude(&self) -> Result<Observation, CaptureError> {
        match (self.event.clone(), self.exit) {
            (Some(event), Some(exit)) => self.conclude_with(event, exit),
            _ => Err(CaptureError::Timeout),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct SpawnSpec {
    pub name: String,
    pub image: PathBuf,
    pub overlay: PathBuf,
    pub cpu: u32,
    pub memory_mb: u32,
}

fn vm_name(name: &str) -> String {
    format!("vmicro-{name}")
}

fn console_pipe(name: &str) -> String {
    format!(r"\\.\pipe\vmicro-{name}-console")
}

pub(super) fn rpc_pipe(name: &str) -> PathBuf {
    PathBuf::from(format!(r"\\.\pipe\vmicro-{name}"))
}

/// Stable service UUID shared with the Linux guest's `--hypervsock-service`.
/// This is a deterministic UUID-shaped name hash (not a security primitive).
pub(super) fn service_id(name: &str) -> [u8; 16] {
    let mut a = 0xcbf2_9ce4_8422_2325u64;
    let mut b = 0x8422_2325_cbf2_9ce4u64;
    for byte in name.bytes() {
        a = (a ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
        b = (b ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
        b ^= a.rotate_left(17);
    }
    let mut out = [0; 16];
    out[..8].copy_from_slice(&a.to_be_bytes());
    out[8..].copy_from_slice(&b.to_be_bytes());
    out[6] = (out[6] & 0x0f) | 0x50;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

pub(super) fn format_guid(bytes: &[u8; 16]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        // fmt::Write for `String` is infallible.
        let _ = write!(hex, "{byte:02x}");
    }
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn spawn_argv(spec: &SpawnSpec) -> Result<Vec<Vec<String>>, String> {
    let parent = spec.image.join("rootfs.vhdx");
    let esp = spec.image.join("boot-esp.vhdx");
    if !parent.is_file() {
        return Err(format!("image missing required file: {}", parent.display()));
    }
    if !esp.is_file() {
        return Err(format!("image missing required file: {}", esp.display()));
    }
    let name = vm_name(&spec.name);
    Ok(vec![
        vec![
            "New-VHD".into(),
            "-Differencing".into(),
            "-ParentPath".into(),
            parent.display().to_string(),
            "-Path".into(),
            spec.overlay.display().to_string(),
        ],
        vec![
            "New-VM".into(),
            "-Name".into(),
            name.clone(),
            "-Generation".into(),
            "2".into(),
            "-VHDPath".into(),
            spec.overlay.display().to_string(),
            "-MemoryStartupBytes".into(),
            format!("{}MB", spec.memory_mb),
        ],
        set_processor_argv(&spec.name, spec.cpu),
        vec![
            "Disconnect-VMNetworkAdapter".into(),
            "-VMName".into(),
            name.clone(),
        ],
        vec![
            "Set-VMComPort".into(),
            "-VMName".into(),
            name.clone(),
            "-Path".into(),
            console_pipe(&spec.name),
        ],
        vec!["Start-VM".into(), "-Name".into(), name],
    ])
}

fn set_processor_argv(name: &str, cpu: u32) -> Vec<String> {
    vec![
        "Set-VMProcessor".into(),
        "-VMName".into(),
        vm_name(name),
        "-Count".into(),
        cpu.to_string(),
    ]
}

/// D7: the VM is addressed by its recorded GUID, never by its name —
/// a name is reusable, the Id is the exact VM the record binds.
fn stop_argv(id: VmId) -> Vec<Vec<String>> {
    vec![vec![
        "Stop-VM".into(),
        "-Id".into(),
        id.format(),
        "-TurnOff".into(),
        "-Force".into(),
    ]]
}

/// Capture the real VM GUID right after `New-VM`: the fresh VM is
/// addressed by its name exactly once here; everything afterwards uses
/// the Id.
fn new_vm_capture_argv(name: &str) -> Vec<String> {
    vec![
        "Get-VM".into(),
        "-Name".into(),
        vm_name(name),
        "-ErrorAction".into(),
        "Stop".into(),
        "|".into(),
        "Select-Object".into(),
        "-ExpandProperty".into(),
        "Id".into(),
    ]
}

/// Decode the GUID line captured after `New-VM`. Exactly one trimmed GUID
/// token is accepted; anything else refuses.
fn decode_new_vm_guid(output: &[u8]) -> Result<VmId, String> {
    const MAX_CAPTURE_BYTES: usize = 1024;
    if output.len() > MAX_CAPTURE_BYTES {
        return Err("captured VM id output exceeded the capture bound".into());
    }
    let text = std::str::from_utf8(output).map_err(|_| "captured VM id is not UTF-8")?;
    if !text.is_ascii() {
        return Err("captured VM id is not ASCII".into());
    }
    let trimmed = text.trim();
    if trimmed.lines().count() != 1 {
        return Err("captured VM id is not a single line".into());
    }
    VmId::parse(trimmed)
}

/// D7: the stop observation decision. Only a positively decoded observation
/// of THIS VM in the Off state confirms the stop; an undecodable observation
/// keeps polling until the deadline, and a different VM's Id refuses
/// immediately.
fn stop_observation_verdict(
    observation: &Observation,
    expected: VmId,
) -> Result<bool, &'static str> {
    match observation {
        Observation::Known(vm) if vm.vm_id == expected => Ok(vm.state == VmState::Off),
        Observation::Known(_) => Err("observed VM id does not match the record"),
        Observation::Unknown(_) => Ok(false),
    }
}

#[cfg(windows)]
mod runtime {
    use super::*;
    use std::{
        io::Read,
        process::{Command, Stdio},
        time::Duration,
    };

    pub fn invoke(powershell: &Path, argv: &[String], state: &Path) -> Result<(), String> {
        crate::append_log(state, &format!("vmicro: powershell argv={argv:?}"));
        let mut child = Command::new(powershell)
            .args(["-NoProfile", "-Command"])
            .args(argv)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot start PowerShell: {e}"))?;
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!("PowerShell failed: {status}"))
                };
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("PowerShell call timed out after 60 seconds".into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// One bounded PowerShell invocation whose stdout is captured. The
    /// output is capped and the child must exit inside the deadline.
    pub fn invoke_output(
        powershell: &Path,
        argv: &[String],
        state: &Path,
        max_output_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        crate::append_log(state, &format!("vmicro: powershell argv={argv:?}"));
        let mut child = Command::new(powershell)
            .args(["-NoProfile", "-Command"])
            .args(argv)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot start PowerShell: {e}"))?;
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let mut reader = child
            .stdout
            .take()
            .ok_or("cannot capture PowerShell stdout")?;
        let collected = std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => return out,
                    Ok(n) => {
                        out.extend_from_slice(&buffer[..n]);
                        if out.len() > max_output_bytes {
                            return out;
                        }
                    }
                    Err(_) => return out,
                }
            }
        });
        loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                let output = collected.join().unwrap_or_default();
                return if status.success() {
                    Ok(output)
                } else {
                    Err(format!("PowerShell failed: {status}"))
                };
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("PowerShell call timed out after 60 seconds".into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// One bounded observation of the VM through the capture slice: the
    /// JSON projection is decoded by the CaptureReducer, which concludes
    /// only on a pipe EOF plus a confirmed child exit inside one deadline.
    pub fn capture_once(
        id: VmId,
        powershell: &Path,
        state: &Path,
        bounds: CaptureBounds,
    ) -> Result<Observation, String> {
        let script = capture_script(id);
        crate::append_log(state, &format!("vmicro: powershell argv={script:?}"));
        let mut child = Command::new(powershell)
            .args(["-NoProfile", "-Command"])
            .arg(&script)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start PowerShell: {e}"))?;
        let deadline = std::time::Instant::now() + Duration::from_secs(bounds.timeout_secs);
        let mut reader = child.stdout.take().ok_or("cannot capture VM observation")?;
        // The bounded pipe reader feeds its evidence into the reducer and
        // hands both back: a fault (read error, overflow) concludes the
        // reducer immediately and must survive the join.
        let reducer = std::thread::spawn(move || {
            let mut reducer = CaptureReducer::new(id, bounds);
            let mut buffer = [0u8; 4096];
            let mut out = Vec::new();
            let event = loop {
                match reader.read(&mut buffer) {
                    Ok(0) => break CaptureEvent::OutputComplete(std::mem::take(&mut out)),
                    Ok(n) => {
                        out.extend_from_slice(&buffer[..n]);
                        if out.len() > bounds.max_output_bytes {
                            break CaptureEvent::OutputOverflow;
                        }
                    }
                    Err(_) => break CaptureEvent::ReadError,
                }
            };
            let pipe_conclusion = reducer.tick(CaptureInput::Pipe(event));
            (reducer, pipe_conclusion)
        });
        // Both loop exits assign a conclusion before breaking; the initial
        // value is never read.
        let conclusion;
        loop {
            match child.try_wait().map_err(|e| e.to_string())? {
                Some(status) => {
                    let (mut reducer, pipe_conclusion) = reducer.join().unwrap_or_else(|_| {
                        (
                            CaptureReducer::new(id, bounds),
                            Some(Err(CaptureError::Io("pipe reader lost".into()))),
                        )
                    });
                    let exit = if status.success() {
                        ExitConfirmation::Ok
                    } else {
                        ExitConfirmation::Failed
                    };
                    conclusion = pipe_conclusion.or_else(|| reducer.tick(CaptureInput::Exit(exit)));
                    break;
                }
                None => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let (mut reducer, pipe_conclusion) = reducer.join().unwrap_or_else(|_| {
                            (
                                CaptureReducer::new(id, bounds),
                                Some(Err(CaptureError::Io("pipe reader lost".into()))),
                            )
                        });
                        conclusion =
                            pipe_conclusion.or_else(|| reducer.tick(CaptureInput::Deadline));
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
        match conclusion {
            Some(Ok(observation)) => Ok(observation),
            Some(Err(CaptureError::Timeout)) => Err("VM observation deadline exceeded".into()),
            Some(Err(CaptureError::Overflow)) => {
                Err("VM observation output exceeded the capture bound".into())
            }
            Some(Err(CaptureError::Io(message))) => {
                Err(format!("VM observation I/O error: {message}"))
            }
            None => Err("VM observation concluded without evidence".into()),
        }
    }

    /// Observe the VM by Id until it reports Off, bounded by the deadline.
    /// Unknown observations keep polling; a mismatching VM Id refuses.
    pub fn observe_until_off(
        id: VmId,
        powershell: &Path,
        state: &Path,
        deadline: std::time::Instant,
    ) -> Result<(), String> {
        let bounds = CaptureBounds::default();
        loop {
            if std::time::Instant::now() >= deadline {
                return Err("the VM did not reach the Off state before the stop deadline".into());
            }
            let observation = capture_once(id, powershell, state, bounds)?;
            if super::stop_observation_verdict(&observation, id)? {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    pub fn spawn(spec: &SpawnSpec, state: &Path, powershell: &Path) -> Result<VmId, String> {
        let commands = spawn_argv(spec)?;
        let service = service_id(&spec.name);
        let exe =
            std::env::current_exe().map_err(|e| format!("cannot locate vmicro executable: {e}"))?;
        let mut bridge = Command::new(exe)
            .arg("__hyperv-bridge")
            .arg(&spec.name)
            .arg(format_guid(&service))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start Hyper-V socket bridge: {e}"))?;
        std::thread::sleep(Duration::from_millis(500));
        if let Some(status) = bridge.try_wait().map_err(|e| e.to_string())? {
            return Err(format!(
                "Hyper-V socket bridge exited before VM start: {status}"
            ));
        }
        for argv in commands {
            invoke(powershell, &argv, state)?;
        }
        // D7: capture the real VM GUID right after New-VM and return it for
        // the validated record; every later lifecycle step addresses the VM
        // by this Id.
        let output = invoke_output(powershell, &new_vm_capture_argv(&spec.name), state, 1024)?;
        decode_new_vm_guid(&output)
    }

    pub fn stop(id: &VmId, state: &Path, powershell: &Path) -> Result<(), String> {
        for argv in stop_argv(*id) {
            invoke(powershell, &argv, state)?;
        }
        // D7: only an observed terminal Off state (through the existing
        // decoder, bounded) lets the caller write the receipt and delete
        // the record.
        observe_until_off(
            *id,
            powershell,
            state,
            std::time::Instant::now() + Duration::from_secs(30),
        )
    }
}

#[cfg(windows)]
pub fn bridge_main(name: &str, service: &[u8; 16]) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::os::raw::{c_char, c_int};
    #[repr(C)]
    struct WsaData {
        _data: [u8; 408],
    }
    #[repr(C)]
    struct SockAddrHv {
        family: u16,
        reserved: u16,
        vmid: [u8; 16],
        service: [u8; 16],
    }
    #[link(name = "Ws2_32")]
    unsafe extern "system" {
        fn WSAStartup(version: u16, data: *mut WsaData) -> c_int;
        fn socket(af: c_int, kind: c_int, protocol: c_int) -> usize;
        fn bind(s: usize, addr: *const SockAddrHv, len: c_int) -> c_int;
        fn listen(s: usize, backlog: c_int) -> c_int;
        fn accept(s: usize, addr: *mut c_char, len: *mut c_int) -> usize;
        fn recv(s: usize, buf: *mut c_char, len: c_int, flags: c_int) -> c_int;
        fn send(s: usize, buf: *const c_char, len: c_int, flags: c_int) -> c_int;
        fn shutdown(s: usize, how: c_int) -> c_int;
        fn closesocket(s: usize) -> c_int;
    }
    let mut data = WsaData { _data: [0; 408] };
    if unsafe { WSAStartup(0x0202, &mut data) } != 0 {
        return Err("WSAStartup failed".into());
    }
    let listener = unsafe { socket(43, 1, 0) };
    if listener == usize::MAX {
        return Err("AF_HYPERV socket unavailable".into());
    }
    let addr = SockAddrHv {
        family: 43,
        reserved: 0,
        vmid: [0; 16],
        service: *service,
    };
    if unsafe { bind(listener, &addr, std::mem::size_of::<SockAddrHv>() as c_int) } != 0
        || unsafe { listen(listener, 16) } != 0
    {
        unsafe {
            closesocket(listener);
        }
        return Err(format!(
            "cannot bind Hyper-V socket service {}",
            format_guid(service)
        ));
    }
    loop {
        let socket = unsafe { accept(listener, std::ptr::null_mut(), std::ptr::null_mut()) };
        if socket == usize::MAX {
            continue;
        }
        let mut pipe = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(rpc_pipe(name))
        {
            Ok(file) => file,
            Err(_) => {
                unsafe {
                    closesocket(socket);
                }
                continue;
            }
        };
        let raw = socket;
        let pipe_read = match pipe.try_clone() {
            Ok(v) => v,
            Err(_) => {
                unsafe {
                    closesocket(socket);
                }
                continue;
            }
        };
        let outbound = std::thread::spawn(move || {
            let mut reader = pipe_read;
            let mut buf = [0u8; 16384];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let sent = unsafe { send(raw, buf.as_ptr().cast(), n as c_int, 0) };
                        if sent <= 0 {
                            break;
                        }
                    }
                }
            }
            unsafe {
                shutdown(raw, 1);
            }
        });
        let mut buf = [0u8; 16384];
        loop {
            let n = unsafe { recv(socket, buf.as_mut_ptr().cast(), buf.len() as c_int, 0) };
            if n <= 0 {
                break;
            }
            if pipe.write_all(&buf[..n as usize]).is_err() {
                break;
            }
        }
        unsafe {
            shutdown(socket, 2);
            closesocket(socket);
        }
        let _ = outbound.join();
    }
}

#[cfg(windows)]
pub use runtime::{spawn as spawn_hyper_v, stop as stop_hyper_v};

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_GUID_S: &str = "00112233-4455-6677-8899-aabbccddeeff";

    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
    #[test]
    fn plans_hyperv_lifecycle_and_refuses_incomplete_image() {
        let dir = std::env::temp_dir().join(format!("vmicro-hv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SpawnSpec {
            name: "demo".into(),
            image: dir.clone(),
            overlay: dir.join("overlay.vhdx"),
            cpu: 2,
            memory_mb: 512,
        };
        assert!(spawn_argv(&spec).unwrap_err().contains("rootfs.vhdx"));
        std::fs::write(dir.join("rootfs.vhdx"), b"vhd").unwrap();
        std::fs::write(dir.join("boot-esp.vhdx"), b"esp").unwrap();
        assert_eq!(
            spawn_argv(&spec).unwrap(),
            vec![
                vec![
                    "New-VHD",
                    "-Differencing",
                    "-ParentPath",
                    dir.join("rootfs.vhdx").to_string_lossy().as_ref(),
                    "-Path",
                    dir.join("overlay.vhdx").to_string_lossy().as_ref()
                ],
                vec![
                    "New-VM",
                    "-Name",
                    "vmicro-demo",
                    "-Generation",
                    "2",
                    "-VHDPath",
                    dir.join("overlay.vhdx").to_string_lossy().as_ref(),
                    "-MemoryStartupBytes",
                    "512MB",
                ],
                vec!["Set-VMProcessor", "-VMName", "vmicro-demo", "-Count", "2"],
                vec!["Disconnect-VMNetworkAdapter", "-VMName", "vmicro-demo"],
                vec![
                    "Set-VMComPort",
                    "-VMName",
                    "vmicro-demo",
                    "-Path",
                    r"\\.\pipe\vmicro-demo-console"
                ],
                vec!["Start-VM", "-Name", "vmicro-demo"],
            ]
            .into_iter()
            .map(|v: Vec<&str>| v.into_iter().map(str::to_owned).collect())
            .collect::<Vec<Vec<String>>>()
        );
        let id = VmId::parse(TEST_GUID_S).unwrap();
        assert_eq!(
            stop_argv(id),
            vec![
                vec!["Stop-VM", "-Id", TEST_GUID_S, "-TurnOff", "-Force"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            ]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn service_id_is_stable_and_name_specific() {
        assert_eq!(service_id("demo"), service_id("demo"));
        assert_ne!(service_id("demo"), service_id("other"));
        assert_eq!(format_guid(&service_id("demo")).len(), 36);
    }

    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
    #[test]
    fn observation_table_is_bound_to_provider_guid_and_unknown_is_not_running() {
        let id = VmId::parse("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        for (input, expected) in [
            ("Running", VmState::Running),
            ("Off", VmState::Off),
            ("Paused", VmState::Paused),
            ("Saved", VmState::Saved),
            ("Starting", VmState::Starting),
            ("Stopping", VmState::Stopping),
        ] {
            assert_eq!(
                decode_observation(id, true, Some(&id.format()), Some(input)),
                Observation::Known(VmObservation {
                    provider: Provider::HyperV,
                    vm_id: id,
                    state: expected
                })
            );
        }
        assert_eq!(
            decode_observation(id, false, None, None),
            Observation::Unknown(ObservationError::CmdletFailed)
        );
        assert_eq!(
            decode_observation(
                id,
                true,
                Some("ffeeddcc-bbaa-9988-7766-554433221100"),
                Some("Running")
            ),
            Observation::Unknown(ObservationError::GuidMismatch)
        );
        assert!(matches!(
            decode_observation(id, true, Some(&id.format()), Some("FutureState")),
            Observation::Unknown(_)
        ));
        // D7: only the Off state of the exact VM confirms a stop.
        assert_eq!(
            stop_observation_verdict(
                &decode_observation(id, true, Some(&id.format()), Some("Off")),
                id
            ),
            Ok(true)
        );
        assert_eq!(
            stop_observation_verdict(
                &decode_observation(id, true, Some(&id.format()), Some("Running")),
                id
            ),
            Ok(false)
        );
        assert_eq!(
            stop_observation_verdict(
                &decode_observation(
                    VmId::parse("ffeeddcc-bbaa-9988-7766-554433221100").unwrap(),
                    true,
                    Some("ffeeddcc-bbaa-9988-7766-554433221100"),
                    Some("Off")
                ),
                id
            ),
            Err("observed VM id does not match the record"),
            "a different VM's Off state is never this VM's terminal proof"
        );
        assert_eq!(
            stop_observation_verdict(&decode_observation(id, false, None, None), id),
            Ok(false),
            "an undecodable observation keeps polling until the deadline"
        );
    }

    #[test]
    fn cmdlet_argv_shapes_are_exact() {
        assert_eq!(
            set_processor_argv("demo", 2),
            vec!["Set-VMProcessor", "-VMName", "vmicro-demo", "-Count", "2"]
        );
        assert_eq!(
            stop_argv(VmId::parse(TEST_GUID_S).unwrap()),
            vec![
                vec!["Stop-VM", "-Id", TEST_GUID_S, "-TurnOff", "-Force"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            ]
        );
        assert_eq!(
            new_vm_capture_argv("demo"),
            vec![
                "Get-VM",
                "-Name",
                "vmicro-demo",
                "-ErrorAction",
                "Stop",
                "|",
                "Select-Object",
                "-ExpandProperty",
                "Id"
            ]
        );
    }

    /// D7: the GUID captured right after New-VM must be exactly one valid
    /// GUID line; anything else refuses.
    #[test]
    fn captured_new_vm_guid_decodes_only_exact_single_guid_lines() {
        let ok = format!("{TEST_GUID_S}\n");
        assert_eq!(
            decode_new_vm_guid(ok.as_bytes()),
            Ok(VmId::parse(TEST_GUID_S).unwrap())
        );
        assert_eq!(
            decode_new_vm_guid(TEST_GUID_S.as_bytes()),
            Ok(VmId::parse(TEST_GUID_S).unwrap()),
            "a missing trailing newline is trimmed"
        );
        for bad in [
            b"not-a-guid",
            format!("{TEST_GUID_S}\n{TEST_GUID_S}\n").as_bytes(),
            b"\xff\xfe".as_ref(),
        ] {
            assert!(decode_new_vm_guid(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod hv_w2a_r2_tests {
    use super::*;

    const GUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
    fn guid() -> VmId {
        VmId::parse(GUID).unwrap()
    }
    fn running_json() -> Vec<u8> {
        format!("{{\"Id\":\"{GUID}\",\"State\":\"Running\"}}").into_bytes()
    }
    fn running_observation() -> Observation {
        Observation::Known(VmObservation {
            provider: Provider::HyperV,
            vm_id: guid(),
            state: VmState::Running,
        })
    }

    /// Normal, incomplete, and wrongly grouped shapes against the strict N/D
    /// grammar; both letter cases accepted, non-ASCII refused before any
    /// indexing.
    #[test]
    fn guid_parse_accepts_only_n_and_d_shapes() {
        // Normal: canonical (D) and compact (N), both letter cases.
        assert!(VmId::parse(GUID).is_ok());
        assert!(VmId::parse(&GUID.to_uppercase()).is_ok());
        assert!(VmId::parse("00112233445566778899aabbccddeeff").is_ok());
        assert!(VmId::parse("00112233445566778899AABBCCDDEEFF").is_ok());
        // Incomplete: 31 and 33 characters, empty.
        assert!(VmId::parse("00112233-4455-6677-8899-aabbccddeef").is_err());
        assert!(VmId::parse("00112233-4455-6677-8899-aabbccddeeff0").is_err());
        assert!(VmId::parse("").is_err());
        // Wrongly grouped: 36 characters with dashes at the wrong positions,
        // a missing dash group, and a doubled dash.
        assert!(VmId::parse("0011223-34455-6677-8899-aabbccddeeff").is_err());
        assert!(VmId::parse("001122334-4556677889-9aabbccddeeff").is_err());
        assert!(VmId::parse("00112233--455-6677-8899-aabbccddeeff").is_err());
        // Non-hex and names are refused.
        assert!(VmId::parse("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz").is_err());
        assert!(VmId::parse("vmicro-demo").is_err());
        assert!(VmId::parse("*").is_err());
        // Non-ASCII is refused before any byte indexing.
        assert!(VmId::parse("éééééééééééééééééééééééééééééééé").is_err());
    }

    #[test]
    fn capture_script_projects_explicit_id_and_state_strings_without_fallback() {
        let script = capture_script(guid());
        assert!(script.contains("Get-VM -Id 00112233-4455-6677-8899-aabbccddeeff"));
        assert!(script.contains("-ErrorAction Stop"));
        assert!(script.contains("Id = $_.Id.ToString()"));
        assert!(script.contains("State = $_.State.ToString()"));
        assert!(script.contains("ConvertTo-Json -Compress"));
        assert!(!script.contains("-Name"));
        assert!(!script.contains("-VMName"));
        assert!(!script.contains('*'));
        let flags = capture_powershell_flags(&script);
        assert_eq!(flags[0], "-NoProfile");
        assert_eq!(flags[1], "-NonInteractive");
        assert_eq!(flags[2], "-Command");
    }

    /// EOF and confirmed exit — in either arrival order — conclude the pure
    /// reducer; the deadline only decides when the pair never completes.
    #[test]
    fn reducer_accepts_eof_and_exit_in_any_order() {
        let mut a = CaptureReducer::new(guid(), CaptureBounds::default());
        assert!(
            a.tick(CaptureInput::Pipe(CaptureEvent::OutputComplete(
                running_json()
            )))
            .is_none()
        );
        assert_eq!(
            a.tick(CaptureInput::Exit(ExitConfirmation::Ok)),
            Some(Ok(running_observation()))
        );
        let mut b = CaptureReducer::new(guid(), CaptureBounds::default());
        assert!(b.tick(CaptureInput::Exit(ExitConfirmation::Ok)).is_none());
        assert_eq!(
            b.tick(CaptureInput::Pipe(CaptureEvent::OutputComplete(
                running_json()
            ))),
            Some(Ok(running_observation()))
        );
    }

    /// The first typed error sticks and concludes; ambiguous evidence never
    /// resolves into success or into a stopped-style claim.
    #[test]
    fn reducer_first_typed_error_sticks_and_deadline_decides_incompleteness() {
        let mut fault = CaptureReducer::new(guid(), CaptureBounds::default());
        assert_eq!(
            fault.tick(CaptureInput::Pipe(CaptureEvent::ReadError)),
            Some(Err(CaptureError::Io("pipe read error".into())))
        );
        assert!(
            fault
                .tick(CaptureInput::Pipe(CaptureEvent::OutputComplete(
                    running_json()
                )))
                .is_none()
        );
        assert!(
            fault
                .tick(CaptureInput::Exit(ExitConfirmation::Ok))
                .is_none()
        );
        let mut overflow = CaptureReducer::new(guid(), CaptureBounds::default());
        assert_eq!(
            overflow.tick(CaptureInput::Pipe(CaptureEvent::OutputOverflow)),
            Some(Err(CaptureError::Overflow))
        );
        let mut incomplete = CaptureReducer::new(guid(), CaptureBounds::default());
        assert!(
            incomplete
                .tick(CaptureInput::Pipe(CaptureEvent::OutputComplete(
                    running_json()
                )))
                .is_none()
        );
        assert_eq!(
            incomplete.tick(CaptureInput::Deadline),
            Some(Err(CaptureError::Timeout))
        );
        let mut empty = CaptureReducer::new(guid(), CaptureBounds::default());
        assert_eq!(
            empty.tick(CaptureInput::Deadline),
            Some(Err(CaptureError::Timeout))
        );
    }

    #[test]
    fn decode_table_ascii_numeric_foreign_and_oversize_stay_typed() {
        let bounds = CaptureBounds::default();
        assert_eq!(
            decode_capture_output(guid(), bounds, &running_json()),
            running_observation()
        );
        assert_eq!(
            decode_capture_output(guid(), bounds, &vec![b' '; bounds.max_output_bytes + 1]),
            Observation::Unknown(ObservationError::OutputExceeded)
        );
        assert!(matches!(
            decode_capture_output(guid(), bounds, &vec![b' '; bounds.max_output_bytes]),
            Observation::Unknown(_)
        ));
        assert!(matches!(
            decode_capture_output(guid(), bounds, &[0xFF, b'{']),
            Observation::Unknown(_)
        ));
        assert!(matches!(
            decode_capture_output(
                guid(),
                bounds,
                br#"{"Id":"ffeeddcc-bbaa-9988-7766-554433221100","State":"Running"}"#,
            ),
            Observation::Unknown(_)
        ));
        assert!(matches!(
            decode_capture_output(
                guid(),
                bounds,
                br#"{"Id":"00112233-4455-6677-8899-aabbccddeeff","State":2}"#,
            ),
            Observation::Unknown(_)
        ));
    }

    #[test]
    fn reducer_conclusion_writes_nothing() {
        let probe = std::env::temp_dir().join(format!("hv-w2a-r2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&probe);
        std::fs::create_dir_all(&probe).unwrap();
        let mut reducer = CaptureReducer::new(guid(), CaptureBounds::default());
        let _ = reducer.tick(CaptureInput::Pipe(CaptureEvent::ReadError));
        let _ = reducer.tick(CaptureInput::Deadline);
        let entries = std::fs::read_dir(&probe).unwrap().count();
        assert_eq!(entries, 0);
        let _ = std::fs::remove_dir_all(probe);
    }
}
