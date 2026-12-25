//! Windows Hyper-V provider planning and lifecycle.

//! Bin-crate note: this module's items are consumed across the crate-root
//! boundary (`main.rs`, and the integration-test `#[path]` includes) in a
//! tree where no module is exportable, so cross-module items keep
//! `pub(super)`/`pub(crate)` visibility. `clippy::redundant_pub_crate` cannot
//! model that consumption and is allowed at this module boundary, once, with
//! this justification; item-level visibility stays as narrow as it can be.
#![allow(clippy::redundant_pub_crate)]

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
        if bytes == [0; 16] {
            return Err("Hyper-V VM id cannot be the nil GUID".into());
        }
        Ok(Self(bytes))
    }
    pub(super) fn format(self) -> String {
        format_guid(&self.0)
    }

    #[cfg(windows)]
    pub(super) const fn into_bytes(self) -> [u8; 16] {
        self.0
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

// The capture command projects explicit string fields. PowerShell 5.1
// otherwise serializes Hyper-V state as an enum number. Every provider
// operation resolves a single exact GUID, never a reusable name.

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

fn capture_script(id: VmId, owner: &OwnerMarker) -> String {
    let select = select_vm_object_script(id);
    let check_owner = owner.check_script();
    format!(
        "{select}{check_owner}$vm | ForEach-Object {{ @{{ Id = $_.Id.ToString(); State = $_.State.ToString() }} | ConvertTo-Json -Compress }}"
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
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "PascalCase")]
    struct ObservationFields {
        id: String,
        state: String,
    }
    if captured.len() > bounds.max_output_bytes {
        return Observation::Unknown(ObservationError::OutputExceeded);
    }
    let Ok(text) = std::str::from_utf8(captured) else {
        return Observation::Unknown(ObservationError::InvalidOutput);
    };
    if !text.is_ascii() {
        return Observation::Unknown(ObservationError::InvalidOutput);
    }
    let Ok(fields) = serde_json::from_str::<ObservationFields>(text.trim()) else {
        return Observation::Unknown(ObservationError::InvalidOutput);
    };
    decode_observation(expected, true, Some(&fields.id), Some(&fields.state))
}

#[derive(Debug, Clone)]
pub(super) struct SpawnSpec {
    pub name: String,
    pub image: PathBuf,
    pub overlay: PathBuf,
    pub cpu: u32,
    pub memory_mb: u32,
    #[cfg(windows)]
    pub control_port: u16,
}

fn vm_name(name: &str) -> String {
    format!("vmicro-{name}")
}

fn console_pipe(id: VmId) -> String {
    format!(r"\\.\pipe\vmicro-{}-console", id.format())
}
pub(super) fn rpc_pipe(id: VmId) -> PathBuf {
    PathBuf::from(format!(r"\\.\pipe\vmicro-{}", id.format()))
}

/// Hyper-V's documented Linux `AF_VSOCK` template; `Data1` is the guest port.
pub(super) const fn service_id(port: u16) -> [u8; 16] {
    let [hi, lo] = port.to_be_bytes();
    [
        0, 0, hi, lo, 0xfa, 0xcb, 0x11, 0xe6, 0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3,
    ]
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

/// Ownership namespace on the provider, distinct from the mutable VM name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OwnerMarker(String);

impl OwnerMarker {
    pub(super) fn for_attempt(
        name: &str,
        generation: Option<&str>,
        attempt: Option<&str>,
        owner: Option<&str>,
        disk: Option<&str>,
    ) -> Result<Self, String> {
        let (Some(generation), Some(attempt), Some(owner), Some(disk)) =
            (generation, attempt, owner, disk)
        else {
            return Err("Hyper-V requires a bound generation, attempt, owner and disk".into());
        };
        let hex = |value: &str| value.bytes().all(|b| b.is_ascii_hexdigit());
        let name_field = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        if generation.is_empty()
            || generation.len() > 64
            || !hex(generation)
            || attempt.len() != 32
            || !hex(attempt)
            || !name_field(name)
            || !name_field(owner)
            || !name_field(disk)
        {
            return Err("invalid Hyper-V ownership binding".into());
        }
        let fields = [name, generation, attempt, owner, disk].join("\n");
        Ok(Self(format!(
            "vmicro-owner-v1:{}",
            crate::sha256_hex(fields.as_bytes())
        )))
    }

    fn check_script(&self) -> String {
        // The marker is a fixed ASCII prefix and the lowercase hex digest
        // of the binding, never raw input written into executable source.
        format!(
            "if ($vm.Notes -cne '{}') {{ throw 'Hyper-V VM ownership marker mismatch' }}; ",
            self.0
        )
    }
}

fn select_vm_object_script(id: VmId) -> String {
    format!(
        "$expected = [guid]'{}'; \
         $found = @(Hyper-V\\Get-VM -Id $expected -ErrorAction Stop); \
         if ($found.Count -ne 1 -or $found[0].Id -ne $expected) {{ \
             throw 'Hyper-V did not return the exact VM object' \
         }}; $vm = $found[0]; ",
        id.format()
    )
}

/// Encode strings as data, not PowerShell source (also for smart quotes,
/// backticks and other Unicode). Use UTF-16 code units like Win32 does.
fn ps_text(value: &str) -> Result<String, String> {
    use std::fmt::Write as _;
    if value.contains('\0') || value.encode_utf16().count() > 1024 {
        return Err("Hyper-V text argument is invalid or too long".into());
    }
    let mut literal = String::from("([string]::new([char[]]@(");
    for (index, unit) in value.encode_utf16().enumerate() {
        if index != 0 {
            literal.push(',');
        }
        let _ = write!(literal, "{unit}");
    }
    literal.push_str(")))");
    Ok(literal)
}

fn ps_path(path: &std::path::Path) -> Result<String, String> {
    ps_text(
        path.to_str()
            .ok_or("Hyper-V file path is not valid Unicode")?,
    )
}

fn esp_overlay_path(spec: &SpawnSpec) -> Result<PathBuf, String> {
    // A per-attempt differencing disk also protects the pinned ESP parent
    // from guest EFI writes. Never use a shared ESP as a writable device.
    let path = spec.overlay.with_extension("esp.vhdx");
    if path == spec.overlay {
        return Err("Hyper-V root and ESP overlay paths must differ".into());
    }
    Ok(path)
}

fn create_vm_script(spec: &SpawnSpec) -> Result<String, String> {
    let parent = spec.image.join("rootfs.vhdx");
    let esp = spec.image.join("boot-esp.vhdx");
    if !parent.is_file() {
        return Err(format!("image missing required file: {}", parent.display()));
    }
    if !esp.is_file() {
        return Err(format!("image missing required file: {}", esp.display()));
    }
    let parent = ps_path(&parent)?;
    let esp_parent = ps_path(&esp)?;
    let overlay = ps_path(&spec.overlay)?;
    let esp_overlay = ps_path(&esp_overlay_path(spec)?)?;
    let name = ps_text(&vm_name(&spec.name))?;
    let memory = u64::from(spec.memory_mb) * 1024 * 1024;
    Ok(format!(
        "$null = Hyper-V\\New-VHD -Differencing -ParentPath {parent} -Path {overlay} -ErrorAction Stop; \
         $null = Hyper-V\\New-VHD -Differencing -ParentPath {esp_parent} -Path {esp_overlay} -ErrorAction Stop; \
         $created = @(Hyper-V\\New-VM -Name {name} -Generation 2 -NoVHD \
             -MemoryStartupBytes {memory} -ErrorAction Stop); \
         if ($created.Count -ne 1 -or $created[0].Id -isnot [guid] \
             -or $created[0].Id -eq [guid]::Empty) {{ throw 'New-VM emitted no unique non-nil Id' }}; \
         [Console]::Out.WriteLine($created[0].Id.ToString('D'));"
    ))
}

fn configure_vm_script(spec: &SpawnSpec, id: VmId, owner: &OwnerMarker) -> Result<String, String> {
    let select = select_vm_object_script(id);
    let console = ps_text(&console_pipe(id))?;
    let check_owner = owner.check_script();
    let root_overlay = ps_path(&spec.overlay)?;
    let esp_overlay = ps_path(&esp_overlay_path(spec)?)?;
    Ok(format!(
        "{select}if ($vm.State.ToString() -cne 'Off' -or -not [string]::IsNullOrEmpty($vm.Notes)) {{ \
             throw 'Hyper-V newly-created VM is not Off and unclaimed' \
         }}; \
         Hyper-V\\Set-VM -VM $vm -Notes '{}' -ErrorAction Stop; \
         {select}{check_owner}Hyper-V\\Set-VMProcessor -VM $vm -Count {} -ErrorAction Stop; \
         Hyper-V\\Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -ControllerNumber 0 \
             -ControllerLocation 0 -Path {root_overlay} -ErrorAction Stop; \
         $esp = @(Hyper-V\\Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -ControllerNumber 0 \
             -ControllerLocation 1 -Path {esp_overlay} -Passthru -ErrorAction Stop); \
         if ($esp.Count -ne 1 -or $esp[0].ControllerNumber -ne 0 -or $esp[0].ControllerLocation -ne 1) {{ \
             throw 'Hyper-V did not return the attached ESP device' \
         }}; \
         Hyper-V\\Set-VMFirmware -VM $vm -BootOrder $esp[0] -EnableSecureBoot On \
             -SecureBootTemplate MicrosoftUEFICertificateAuthority -ErrorAction Stop; \
         Hyper-V\\Get-VMNetworkAdapter -VM $vm -ErrorAction Stop \
             | Hyper-V\\Disconnect-VMNetworkAdapter -ErrorAction Stop; \
         Hyper-V\\Set-VMComPort -VM $vm -Number 1 -Path {console} -ErrorAction Stop;",
        owner.0, spec.cpu
    ))
}

fn start_vm_script(id: VmId, owner: &OwnerMarker) -> String {
    let select = select_vm_object_script(id);
    let check_owner = owner.check_script();
    format!("{select}{check_owner}Hyper-V\\Start-VM -VM $vm -ErrorAction Stop;")
}

fn stop_vm_script(id: VmId, owner: &OwnerMarker) -> String {
    let select = select_vm_object_script(id);
    let check_owner = owner.check_script();
    format!(
        "{select}{check_owner} \
         if ($vm.State.ToString() -cne 'Off') {{ \
             Hyper-V\\Stop-VM -VM $vm -Confirm:$false -ErrorAction Stop \
         }};"
    )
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
        Observation::Unknown(ObservationError::GuidMismatch) => {
            Err("observed VM id does not match the record")
        }
        Observation::Unknown(_) => Ok(false),
    }
}

/// Keep transport and boot-media qualification independent of the protected
/// state prerequisite. An eventual NTFS implementation alone must not turn
/// on native Hyper-V launches or the name-scoped bridge.
#[cfg(windows)]
pub(super) fn require_launch_qualification() -> Result<(), &'static str> {
    Err("Hyper-V boot media and owned guest transport are not qualified; launch refused")
}

#[cfg(windows)]
mod bridge;
#[cfg(windows)]
mod powershell;
#[cfg(windows)]
mod runtime {
    use super::powershell;
    use super::{CaptureBounds, OwnerMarker, SpawnSpec, VmId};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    /// Only an independent typed observation of this owned VM as Off
    /// allows the caller to proceed to its local receipt/cleanup path.
    fn observe_until_off(
        id: VmId,
        owner: &OwnerMarker,
        executable: &Path,
        deadline: Instant,
    ) -> Result<(), String> {
        let script = super::capture_script(id, owner);
        let bounds = CaptureBounds::default();
        loop {
            let attempt_deadline =
                deadline.min(Instant::now() + Duration::from_secs(bounds.timeout_secs));
            let bytes = powershell::capture(
                executable,
                &script,
                bounds.max_output_bytes,
                attempt_deadline,
            )?;
            let observation = super::decode_capture_output(id, bounds, &bytes);
            if super::stop_observation_verdict(&observation, id)? {
                return Ok(());
            }
            let sleep = deadline.saturating_duration_since(Instant::now());
            if sleep.is_zero() {
                return Err("the Hyper-V VM did not reach Off before the stop deadline".into());
            }
            std::thread::sleep(sleep.min(Duration::from_millis(200)));
        }
    }

    fn launch_bridge(id: VmId, port: u16, deadline: Instant) -> Result<Child, String> {
        let exe =
            std::env::current_exe().map_err(|e| format!("cannot locate vmicro executable: {e}"))?;
        let mut bridge = Command::new(exe)
            .arg("__hyperv-bridge")
            .arg(id.format())
            .arg(port.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start Hyper-V socket bridge: {e}"))?;
        let ready = super::bridge_ready_line(id, port);
        let ready_deadline = deadline.min(Instant::now() + Duration::from_secs(5));
        if let Err(error) = powershell::await_ready(&mut bridge, ready.as_bytes(), ready_deadline) {
            // The held child handle targets only this bridge. No VM or
            // previously registered endpoint can be stopped on this path.
            let _ = bridge.kill();
            return Err(error);
        }
        Ok(bridge)
    }

    pub(crate) fn spawn(
        spec: &SpawnSpec,
        owner: &OwnerMarker,
        executable: &Path,
    ) -> Result<VmId, String> {
        super::require_launch_qualification()?;
        let create = super::create_vm_script(spec)?;
        let deadline = Instant::now() + Duration::from_secs(60);
        let bytes = powershell::capture(executable, &create, 1024, deadline)
            .map_err(|e| format!("Hyper-V create uncertain; preserving provider state: {e}"))?;
        let id = super::decode_new_vm_guid(&bytes).map_err(|e| {
            format!("Hyper-V create has no exact GUID; preserving provider state: {e}")
        })?;
        let preserve = |e| format!("Hyper-V VM {} is held for reconciliation: {e}", id.format());
        let configure = super::configure_vm_script(spec, id, owner).map_err(preserve)?;
        powershell::capture(executable, &configure, 1024, deadline).map_err(preserve)?;
        let _bridge = launch_bridge(id, spec.control_port, deadline).map_err(preserve)?;
        // The bridge attests that its listeners are reserved, not guest
        // readiness. Native launch remains behind qualification admission.
        let start = super::start_vm_script(id, owner);
        powershell::capture(executable, &start, 1024, deadline).map_err(preserve)?;
        Ok(id)
    }

    pub(crate) fn stop(id: VmId, owner: &OwnerMarker, executable: &Path) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(60);
        let request = super::stop_vm_script(id, owner);
        powershell::capture(executable, &request, 1024, deadline)?;
        observe_until_off(id, owner, executable, deadline)
    }
}

#[cfg(windows)]
fn bridge_ready_line(id: VmId, port: u16) -> String {
    format!("vmicro-bridge-ready {} {port}\n", id.format())
}

#[cfg(windows)]
pub(super) fn bridge_main(id: VmId, port: u16) -> Result<(), String> {
    use std::io::Write as _;
    bridge::serve(id, port, || {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(bridge_ready_line(id, port).as_bytes())?;
        stdout.flush()
    })
    .map_err(|error| error.to_string())
}

#[cfg(windows)]
pub(super) use runtime::{spawn as spawn_hyper_v, stop as stop_hyper_v};

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_GUID_S: &str = "00112233-4455-6677-8899-aabbccddeeff";

    fn marker() -> OwnerMarker {
        OwnerMarker::for_attempt(
            "demo",
            Some("a1"),
            Some("00112233445566778899aabbccddeeff"),
            Some("owner-a"),
            Some("disk-a"),
        )
        .unwrap()
    }

    fn spawn_fixture(dir: &std::path::Path) -> SpawnSpec {
        SpawnSpec {
            name: "demo".into(),
            image: dir.to_path_buf(),
            overlay: dir.join("te'st 检查.vhdx"),
            cpu: 2,
            memory_mb: 512,
            #[cfg(windows)]
            control_port: 1024,
        }
    }

    #[test]
    fn create_refuses_incomplete_images_and_returns_the_new_object_id() {
        let dir = std::env::temp_dir().join(format!("vmicro-hv-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let spec = spawn_fixture(&dir);
        assert!(create_vm_script(&spec).unwrap_err().contains("rootfs.vhdx"));
        std::fs::write(dir.join("rootfs.vhdx"), b"vhd").unwrap();
        assert!(
            create_vm_script(&spec)
                .unwrap_err()
                .contains("boot-esp.vhdx")
        );
        std::fs::write(dir.join("boot-esp.vhdx"), b"esp").unwrap();
        let create = create_vm_script(&spec).unwrap();
        assert!(create.contains(r"$created = @(Hyper-V\New-VM"));
        assert!(create.contains("$created[0].Id.ToString('D')"));
        assert!(create.contains("$created[0].Id -eq [guid]::Empty"));
        assert!(create.contains("-MemoryStartupBytes 536870912"));
        assert_eq!(create.matches("New-VHD -Differencing").count(), 2);
        assert!(create.contains("-Generation 2 -NoVHD"));
        assert!(create.is_ascii());
        assert!(!create.contains("te'st"));
        assert!(!create.contains("Get-VM"));
        assert!(!create.contains("Start-VM"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn configuration_binds_devices_and_boot_order_to_the_owned_vm() {
        let spec = spawn_fixture(std::path::Path::new("fixture"));
        let id = VmId::parse(TEST_GUID_S).unwrap();
        let configure = configure_vm_script(&spec, id, &marker()).unwrap();
        assert!(configure.contains(r"Hyper-V\Set-VM -VM $vm -Notes"));
        assert!(configure.contains(r"Hyper-V\Set-VMProcessor -VM $vm -Count 2"));
        assert!(configure.contains(r"Hyper-V\Get-VMNetworkAdapter -VM $vm"));
        assert!(configure.contains(r"Hyper-V\Set-VMComPort -VM $vm -Number 1"));
        assert_eq!(
            configure
                .matches(r"Hyper-V\Add-VMHardDiskDrive -VM $vm")
                .count(),
            2
        );
        assert!(configure.contains("-ControllerLocation 0"));
        assert!(configure.contains("-ControllerLocation 1"));
        assert!(
            configure.contains(
                r"Hyper-V\Set-VMFirmware -VM $vm -BootOrder $esp[0] -EnableSecureBoot On"
            )
        );
        assert!(configure.contains("-SecureBootTemplate MicrosoftUEFICertificateAuthority"));
        assert!(!configure.contains("-Name"));
        assert!(!configure.contains("-VMName"));
    }

    #[test]
    fn service_guid_uses_linux_vsock_template_and_endpoint_is_vm_specific() {
        assert_eq!(
            format_guid(&service_id(2761)),
            "00000ac9-facb-11e6-bd58-64006a7986d3"
        );
        assert_ne!(service_id(2761), service_id(2762));
        let id = VmId::parse(TEST_GUID_S).unwrap();
        assert_eq!(
            rpc_pipe(id),
            PathBuf::from(r"\\.\pipe\vmicro-00112233-4455-6677-8899-aabbccddeeff")
        );
        assert_ne!(
            rpc_pipe(id),
            rpc_pipe(VmId::parse("ffeeddcc-bbaa-9988-7766-554433221100").unwrap())
        );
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
    fn launch_and_graceful_stop_use_owned_objects_never_by_name() {
        let id = VmId::parse(TEST_GUID_S).unwrap();
        let ownership = marker();
        let start = start_vm_script(id, &ownership);
        let stop = stop_vm_script(id, &ownership);
        let observe = capture_script(id, &ownership);
        for script in [&start, &stop, &observe] {
            assert!(script.contains(TEST_GUID_S));
            assert!(script.contains(r"Hyper-V\Get-VM -Id $expected"));
            assert!(script.contains("$found.Count -ne 1"));
            assert!(script.contains("$found[0].Id -ne $expected"));
            assert!(script.contains("$vm.Notes -cne 'vmicro-owner-v1:"));
            assert!(!script.contains("-Name"));
            assert!(!script.contains("-VMName"));
        }
        assert!(start.ends_with(r"Hyper-V\Start-VM -VM $vm -ErrorAction Stop;"));
        assert!(stop.contains(r"Hyper-V\Stop-VM -VM $vm -Confirm:$false -ErrorAction Stop"));
        assert!(!stop.contains("-Force"));
        assert!(!stop.contains("-TurnOff"));
        assert!(!stop.contains("Stop-VM -Id"));
        assert!(!observe.contains("Stop-VM"));
    }

    #[test]
    fn ownership_marker_changes_for_different_attempts_and_requires_a_complete_binding() {
        let attempt = "00112233445566778899aabbccddeeff";
        let other = "10112233445566778899aabbccddeeff";
        let owner = OwnerMarker::for_attempt(
            "demo",
            Some("a1"),
            Some(attempt),
            Some("owner-a"),
            Some("disk-a"),
        );
        assert_eq!(owner.unwrap(), marker());
        let different = OwnerMarker::for_attempt(
            "demo",
            Some("a1"),
            Some(other),
            Some("owner-a"),
            Some("disk-a"),
        );
        assert_ne!(different.unwrap(), marker());
        assert!(
            OwnerMarker::for_attempt("demo", Some("a1"), Some(attempt), None, Some("disk-a"))
                .is_err()
        );
        assert!(
            OwnerMarker::for_attempt(
                "demo",
                Some("a1"),
                Some(attempt),
                Some("owner'a"),
                Some("disk-a")
            )
            .is_err()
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
            b"not-a-guid".as_slice(),
            b"00000000-0000-0000-0000-000000000000",
            format!("{TEST_GUID_S}\n{TEST_GUID_S}\n").as_bytes(),
            b"\xff\xfe".as_ref(),
        ] {
            assert!(decode_new_vm_guid(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod capture_tests {
    use super::*;

    const GUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
    fn guid() -> VmId {
        VmId::parse(GUID).unwrap()
    }
    fn running_json() -> Vec<u8> {
        format!("{{\"Id\":\"{GUID}\",\"State\":\"Running\"}}").into_bytes()
    }
    fn marker() -> OwnerMarker {
        OwnerMarker::for_attempt(
            "capture",
            Some("bb"),
            Some("0123456789abcdef0123456789abcdef"),
            Some("fixture"),
            Some("disk"),
        )
        .unwrap()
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
        let script = capture_script(guid(), &marker());
        assert!(script.contains("Get-VM -Id $expected"));
        assert!(script.contains(GUID));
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
    fn foreign_and_nil_observations_cannot_confirm_off() {
        let bounds = CaptureBounds::default();
        for bad in [
            br#"{"Id":"ffeeddcc-bbaa-9988-7766-554433221100","State":"Off"}"#.as_slice(),
            br#"{"Id":"00000000-0000-0000-0000-000000000000","State":"Off"}"#.as_slice(),
            br#"{"Id":"00112233-4455-6677-8899-aabbccddeeff","State":"Off"} trailing"#.as_slice(),
            br#"{"Id":"00112233-4455-6677-8899-aabbccddeeff","State":"Running","State":"Off"}"#
                .as_slice(),
        ] {
            let decoded = decode_capture_output(guid(), bounds, bad);
            assert_ne!(stop_observation_verdict(&decoded, guid()), Ok(true));
        }
        assert_eq!(
            stop_observation_verdict(
                &decode_capture_output(
                    guid(),
                    bounds,
                    br#"{"Id":"ffeeddcc-bbaa-9988-7766-554433221100","State":"Off"}"#,
                ),
                guid(),
            ),
            Err("observed VM id does not match the record")
        );
    }
}
