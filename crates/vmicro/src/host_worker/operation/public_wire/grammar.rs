//! Bounded canonical encoding and lexical checks.
use crate::Sha256State;
#[cfg(test)]
use serde::Deserialize;
use serde::Serialize;
use std::fmt;

/// Protocol name; distinct from the previous diagnostic session.
pub(in crate::host_worker) const SCHEMA: &str = "veltile.dev/host-effect-command/v3";
/// Maximum bytes in a single JSON frame.
pub(in crate::host_worker) const MAX_FRAME: usize = 64 * 1024;
/// Maximum bytes in the sole Create manifest descriptor.
pub(in crate::host_worker) const MAX_MANIFEST: usize = 1024 * 1024;
/// Maximum duration of the admission window, using host BOOTTIME.
pub(in crate::host_worker) const MAX_AUTH_MS: u64 = 20_000;
/// Maximum duration of the terminal effect observation.
pub(in crate::host_worker) const MAX_OPERATION_MS: u64 = 130_000;
/// Maximum decoded bytes in a guest output or log page.
pub(in crate::host_worker) const MAX_OUTPUT_BYTES: usize = 16 * 1024;

/// Wire failures contain no user-supplied values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::host_worker) enum WireError {
    /// A noncanonical, unknown or malformed field.
    Malformed,
    /// Bounded extent exceeded or required data missing.
    Bounds,
    /// Invalid lexical identity.
    Identity,
    /// Reply does not match the exact admitted request.
    Mismatch,
    /// Admission window is expired or too long.
    #[cfg(test)]
    Deadline,
    /// Broker refused the opening request.
    #[cfg(test)]
    Refused,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "noncanonical host command frame",
            Self::Bounds => "host command frame bounds exceeded",
            Self::Identity => "invalid exact host command identity",
            Self::Mismatch => "host command receipt does not match admission",
            #[cfg(test)]
            Self::Deadline => "host command admission deadline exceeded",
            #[cfg(test)]
            Self::Refused => "host command opening refused",
        })
    }
}
impl std::error::Error for WireError {}

/// Canonical JSON with recursively sorted object keys and bounded extent.
///
/// # Errors
/// Refuses malformed values or an oversized frame.
pub(in crate::host_worker) fn canonical(value: &impl Serialize) -> Result<Vec<u8>, WireError> {
    let mut value = serde_json::to_value(value).map_err(|_| WireError::Malformed)?;
    value.sort_all_objects();
    let bytes = serde_json::to_vec(&value).map_err(|_| WireError::Malformed)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(WireError::Bounds);
    }
    Ok(bytes)
}

#[cfg(test)]
pub(super) fn parse<T>(bytes: &[u8]) -> Result<T, WireError>
where
    T: for<'a> Deserialize<'a> + Serialize,
{
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(WireError::Bounds);
    }
    let value: T = serde_json::from_slice(bytes).map_err(|_| WireError::Malformed)?;
    if canonical(&value)? != bytes {
        return Err(WireError::Malformed);
    }
    Ok(value)
}

/// Encode exact bytes as lowercase hexadecimal.
#[must_use]
pub(in crate::host_worker) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    text
}

/// Digest raw bytes, not reserialized caller input.
#[must_use]
pub(in crate::host_worker) fn digest(bytes: &[u8]) -> String {
    let mut digest = Sha256State::new();
    digest.update(bytes);
    hex(&digest.finish_bytes())
}

pub(super) fn fixed_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value.bytes().all(lower_hex)
        && value.bytes().any(|byte| byte != b'0')
}

fn lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

pub(super) fn binary_hex(value: &str) -> bool {
    value.len().is_multiple_of(2) && value.bytes().all(lower_hex)
}

pub(super) fn boot_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, &b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                lower_hex(b)
            }
        })
        && bytes.iter().any(|&b| b != b'0' && b != b'-')
}

pub(super) fn relative(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value.split('/').all(|part| {
            !part.is_empty()
                && part.len() <= 255
                && !matches!(part, "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

pub(super) fn machine_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 40
        && value
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        && !value.to_ascii_lowercase().starts_with("workspace-")
        && ![
            "firecracker",
            "images",
            "locks",
            "logs",
            "receipts",
            "reservations",
            "terminals",
        ]
        .iter()
        .any(|name| value.eq_ignore_ascii_case(name))
}
