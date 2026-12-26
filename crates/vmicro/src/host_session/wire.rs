//! Strict P2 shared grammar. No authentication or permit from wire bytes alone.
#![allow(dead_code, reason = "Private P2 client not wired")]
type Result<T> = std::result::Result<T, String>;
macro_rules! bail {
    ($message:expr) => {
        return Err($message.into())
    };
}
use serde::{Deserialize, Serialize};
use std::path::{Component, Path};

pub(super) const SCHEMA: &str = "veltile.dev/host-effect-session/v2";
pub(super) const MAX_FRAME: usize = 64 * 1024;
pub(super) const MAX_SPAWN: usize = 16 * 1024;

pub(super) fn canonical(value: &impl Serialize) -> Result<Vec<u8>> {
    // serde_json's default map order is lexical, not Rust field declaration order.
    serde_json::to_vec(&serde_json::to_value(value).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

pub(super) fn decode_hex<const N: usize>(text: &str) -> Result<[u8; N]> {
    if text.len() != N * 2 {
        bail!("invalid fixed-width hex");
    }
    let mut out = [0; N];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        let digit = |value| -> Result<u8> {
            match value {
                b'0'..=b'9' => Ok(value - b'0'),
                b'a'..=b'f' => Ok(value - b'a' + 10),
                _ => bail!("noncanonical hex"),
            }
        };
        *slot = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Ok(out)
}

pub(super) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    out
}

pub(super) fn hash(bytes: &[u8]) -> String {
    crate::sha256_hex(bytes)
}

fn clean_rel(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && !value.chars().any(char::is_control)
        && value
            .split('/')
            .all(|part| !part.is_empty() && part.len() <= 255 && part != "." && part != "..")
        && Path::new(value)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

#[derive(Debug, Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proposal {
    pub owner: String,
    pub machine: String,
    pub generation: String,
    pub attempt: String,
    pub manifest_rel: String,
    pub scope_rel: String,
    pub image_rel: String,
    pub manifest_sha256: String,
    pub image_sha256: String,
    pub spawn_sha256: String,
    pub cpu: u32,
    pub memory_mib: u64,
}

impl Proposal {
    pub(super) fn validate(&self) -> Result<()> {
        let owner = self.owner.strip_prefix('p').ok_or("owner prefix absent")?;
        if decode_hex::<32>(owner)? == [0; 32]
            || decode_hex::<16>(&self.generation)? == [0; 16]
            || decode_hex::<16>(&self.attempt)? == [0; 16]
            || self.machine.is_empty()
            || self.machine.len() > 40
            || !self
                .machine
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            || matches!(
                self.machine.to_ascii_lowercase().as_str(),
                "firecracker"
                    | "vmicro.log"
                    | "images"
                    | "locks"
                    | "logs"
                    | "receipts"
                    | "reservations"
                    | "terminals"
            )
            || self.machine.to_ascii_lowercase().starts_with("workspace-")
            || !self
                .machine
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !clean_rel(&self.manifest_rel)
            || !clean_rel(&self.scope_rel)
            || !clean_rel(&self.image_rel)
            || self.scope_rel != format!(".vmcrate/p/{}", &self.owner[..25])
            || decode_hex::<32>(&self.manifest_sha256)? == [0; 32]
            || decode_hex::<32>(&self.image_sha256)? == [0; 32]
            || decode_hex::<32>(&self.spawn_sha256)? == [0; 32]
            || !(1..=8).contains(&self.cpu)
            || !(1..=8192).contains(&self.memory_mib)
        {
            bail!("invalid exact Create proposal");
        }
        Ok(())
    }

    pub(super) fn digest(&self) -> Result<String> {
        Ok(hash(&canonical(self)?))
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    OpenSession {
        schema: String,
        proposal: Proposal,
    },
    PrepareCreate {
        schema: String,
        session_nonce: String,
        installation: String,
        host_boot_id: String,
        broker_incarnation: String,
        proposal_sha256: String,
        spawn_bytes: String,
    },
}

impl Request {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            bail!("invalid host effect frame length");
        }
        let request: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if canonical(&request)? != bytes {
            bail!("noncanonical host effect request");
        }
        let schema = match &request {
            Self::OpenSession { schema, .. } | Self::PrepareCreate { schema, .. } => schema,
        };
        if schema != SCHEMA {
            bail!("wrong host effect protocol");
        }
        match &request {
            Self::OpenSession { proposal, .. } => proposal.validate()?,
            Self::PrepareCreate {
                session_nonce,
                installation,
                host_boot_id,
                broker_incarnation,
                proposal_sha256,
                spawn_bytes,
                ..
            } => {
                if decode_hex::<32>(session_nonce)? == [0; 32]
                    || decode_hex::<16>(installation)? == [0; 16]
                    || !uuid_boot(host_boot_id)
                    || decode_hex::<32>(broker_incarnation)? == [0; 32]
                    || decode_hex::<32>(proposal_sha256)? == [0; 32]
                    || spawn_bytes.is_empty()
                    || spawn_bytes.len() > MAX_SPAWN * 2
                    || spawn_bytes.len() % 2 != 0
                    || !spawn_bytes
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    bail!("invalid exact PrepareCreate identity or spawn encoding");
                }
            }
        }
        Ok(request)
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub(super) struct Identity {
    pub session_nonce: String,
    pub installation: String,
    pub host_boot_id: String,
    pub broker_incarnation: String,
    pub proposal_sha256: String,
    pub deadline_ms: u64,
}

/// The only possible response type is a non-authorizing session receipt.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    schema: String,
    operation: String,
    status: String,
    session_nonce: String,
    installation: String,
    host_boot_id: String,
    broker_incarnation: String,
    proposal_sha256: String,
    deadline_ms: u64,
    growth_authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct OpenedSession(Identity);
#[derive(Debug, Eq, PartialEq)]
pub(super) struct PreparedHold(Identity);

fn uuid_boot(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_digit() && !(b'a'..=b'f').contains(byte) {
            return false;
        }
    }
    value.bytes().any(|b| b != b'0' && b != b'-')
}
fn response(bytes: &[u8], now_ms: u64, installation: &[u8; 16], boot: &str) -> Result<Reply> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        bail!("invalid host session response length");
    }
    let result: Reply = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if canonical(&result)? != bytes
        || result.schema != SCHEMA
        || result.growth_authorized
        || decode_hex::<32>(&result.session_nonce)? == [0; 32]
        || decode_hex::<16>(&result.installation)? != *installation
        || *installation == [0; 16]
        || !uuid_boot(&result.host_boot_id)
        || result.host_boot_id != boot
        || decode_hex::<32>(&result.broker_incarnation)? == [0; 32]
        || decode_hex::<32>(&result.proposal_sha256)? == [0; 32]
        || result.deadline_ms <= now_ms
        || result.deadline_ms - now_ms > 20_000
    {
        bail!("invalid or unbound nonauthorizing session response");
    }
    Ok(result)
}
impl Reply {
    fn identity(&self) -> Identity {
        Identity {
            session_nonce: self.session_nonce.clone(),
            installation: self.installation.clone(),
            host_boot_id: self.host_boot_id.clone(),
            broker_incarnation: self.broker_incarnation.clone(),
            proposal_sha256: self.proposal_sha256.clone(),
            deadline_ms: self.deadline_ms,
        }
    }
}
impl OpenedSession {
    pub(super) fn parse(
        bytes: &[u8],
        now_ms: u64,
        installation: &[u8; 16],
        boot: &str,
        proposal: &Proposal,
    ) -> Result<Self> {
        proposal.validate()?;
        let result = response(bytes, now_ms, installation, boot)?;
        if result.operation != "open_session"
            || result.status != "session_opened"
            || result.reason.is_some()
            || result.proposal_sha256 != proposal.digest()?
        {
            bail!("opened session differs from exact proposal");
        }
        Ok(Self(result.identity()))
    }
    pub(super) const fn identity(&self) -> &Identity {
        &self.0
    }
    pub(super) fn prepare_request(
        &self,
        proposal: &Proposal,
        spawn: &[u8],
        scope: &Path,
        image: &Path,
    ) -> Result<Vec<u8>> {
        if spawn.is_empty()
            || spawn.len() > MAX_SPAWN
            || proposal.digest()? != self.0.proposal_sha256
        {
            bail!("prepare request not bound to exact opened session");
        }
        let spawn_bytes = hex(spawn);
        exact_spawn(&spawn_bytes, proposal, scope, image)?;
        canonical(&Request::PrepareCreate {
            schema: SCHEMA.into(),
            session_nonce: self.0.session_nonce.clone(),
            installation: self.0.installation.clone(),
            host_boot_id: self.0.host_boot_id.clone(),
            broker_incarnation: self.0.broker_incarnation.clone(),
            proposal_sha256: self.0.proposal_sha256.clone(),
            spawn_bytes,
        })
    }
}
impl PreparedHold {
    pub(super) fn parse(
        bytes: &[u8],
        now_ms: u64,
        installation: &[u8; 16],
        boot: &str,
        opened: &Identity,
    ) -> Result<Self> {
        let result = response(bytes, now_ms, installation, boot)?;
        if result.operation != "prepare_create"
            || result.status != "hold"
            || result.reason.as_deref() != Some("physical_headroom_unknown")
            || result.identity() != *opened
        {
            bail!("response is not exact physical-headroom HOLD");
        }
        Ok(Self(result.identity()))
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Spawn {
    attempt_id: String,
    cpu: u32,
    disk_id: String,
    generation: String,
    image: String,
    image_digest: String,
    intent: String,
    memory_mb: u64,
    name: String,
    overlay: String,
    owner_run_id: String,
    vsock_port_id: u32,
    vsock_socket: String,
}

pub(super) fn exact_spawn(
    encoded: &str,
    proposal: &Proposal,
    scope: &Path,
    image: &Path,
) -> Result<[u8; 32]> {
    proposal.validate()?;
    if encoded.is_empty() || encoded.len() > MAX_SPAWN * 2 || !encoded.len().is_multiple_of(2) {
        bail!("invalid exact spawn byte extent");
    }
    let mut bytes = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().as_chunks::<2>().0 {
        bytes.push(decode_hex::<1>(std::str::from_utf8(pair).map_err(|e| e.to_string())?)?[0]);
    }
    let spawn: Spawn = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let slot = scope.join("micro").join(&proposal.machine);
    if canonical(&spawn)? != bytes
        || hash(&bytes) != proposal.spawn_sha256
        || spawn.name != proposal.machine
        || spawn.owner_run_id != proposal.owner
        || spawn.generation != proposal.generation
        || spawn.attempt_id != proposal.attempt
        || spawn.disk_id != proposal.attempt
        || spawn.intent != "create"
        || spawn.cpu != proposal.cpu
        || spawn.memory_mb != proposal.memory_mib
        || spawn.image != image.to_str().ok_or("non-UTF8 image")?
        || spawn.image_digest != format!("sha256:{}", proposal.image_sha256)
        || spawn.overlay
            != slot
                .join("overlay.img")
                .to_str()
                .ok_or("non-UTF8 overlay")?
        || spawn.vsock_socket != slot.join("rpc.sock").to_str().ok_or("non-UTF8 socket")?
        || spawn.vsock_port_id != 1024
    {
        bail!("noncanonical or changed exact Create spawn bytes");
    }
    decode_hex::<32>(&hash(&bytes))
}

#[cfg(test)]
mod tests {
    use super::{Request, clean_rel, decode_hex};
    #[test]
    fn strict_hex_and_canonical_requests() {
        assert!(matches!(decode_hex::<2>("01af"), Ok([1, 175])));
        assert!(decode_hex::<2>("01AF").is_err());
        assert!(decode_hex::<2>("0").is_err());
        for path in ["", "/tmp/out", "a/../b", "a//b", "a/./b"] {
            assert!(!clean_rel(path));
        }
        assert!(clean_rel(".vmcrate/p/p012345678901234567890123"));
        let raw = br#"{"broker_incarnation":"x","host_boot_id":"x","installation":"x","operation":"prepare_create","proposal_sha256":"x","schema":"veltile.dev/host-effect-session/v2","session_nonce":"x","spawn_bytes":"x"}"#;
        assert!(Request::parse(raw).is_err());
        let mut extra = raw.to_vec();
        extra.push(b'\n');
        assert!(Request::parse(&extra).is_err());
    }
}

#[cfg(test)]
#[test]
fn identical_p2_wire_golden_and_strict_hold_only() -> Result<()> {
    const OPEN: &[u8] = include_bytes!("p2_golden/open.json");
    const OPENED: &[u8] = include_bytes!("p2_golden/opened.json");
    const PREPARE: &[u8] = include_bytes!("p2_golden/prepare.json");
    const HOLD: &[u8] = include_bytes!("p2_golden/hold.json");
    const SPAWN: &[u8] = include_bytes!("p2_golden/spawn.json");
    let Request::OpenSession { proposal, .. } = Request::parse(OPEN)? else {
        bail!("golden exact proposal absent");
    };
    let install = [0x22; 16];
    let boot = "12345678-1234-1234-1234-123456789abc";
    let opened = OpenedSession::parse(OPENED, 1, &install, boot, &proposal)?;
    let scope = Path::new("/home/fixture").join(&proposal.scope_rel);
    let image = Path::new("/home/fixture").join(&proposal.image_rel);
    assert_eq!(
        opened.prepare_request(&proposal, SPAWN, &scope, &image)?,
        PREPARE
    );
    assert!(PreparedHold::parse(HOLD, 1, &install, boot, opened.identity()).is_ok());
    assert!(PreparedHold::parse(OPENED, 1, &install, boot, opened.identity()).is_err());
    assert!(PreparedHold::parse(HOLD, 20000, &install, boot, opened.identity()).is_err());
    assert!(PreparedHold::parse(HOLD, 1, &[0x11; 16], boot, opened.identity()).is_err());
    let mut tampered: serde_json::Value =
        serde_json::from_slice(HOLD).map_err(|error| error.to_string())?;
    tampered["growth_authorized"] = true.into();
    assert!(
        PreparedHold::parse(&canonical(&tampered)?, 1, &install, boot, opened.identity()).is_err()
    );
    tampered["growth_authorized"] = false.into();
    tampered["session_nonce"] = "4".repeat(64).into();
    assert!(
        PreparedHold::parse(&canonical(&tampered)?, 1, &install, boot, opened.identity()).is_err()
    );
    tampered["session_nonce"] = opened.identity().session_nonce.clone().into();
    tampered["broker_incarnation"] = "5".repeat(64).into();
    assert!(
        PreparedHold::parse(&canonical(&tampered)?, 1, &install, boot, opened.identity()).is_err()
    );
    assert!(
        PreparedHold::parse(
            HOLD,
            1,
            &install,
            "12345678-1234-1234-1234-123456789abd",
            opened.identity()
        )
        .is_err()
    );
    Ok(())
}
