use super::EndpointKey;
use anyhow::{Result, ensure};
use std::collections::BTreeSet;

const VERSION: u8 = 1;
const HEADER: usize = 162;
const RULE: usize = 66;
const MAX_RULES: usize = 8;

/// Directional service rule derived from the validated project manifest.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RouteRule {
    /// Source canonical machine digest.
    pub source: [u8; 32],
    /// Destination canonical machine digest.
    pub destination: [u8; 32],
    /// Independently registered destination TCP service port.
    pub port: u16,
}

/// Exact local route profile pinned in the committed launch boot data.
///
/// A host may only create this from its independently validated manifest
/// and exact attempt authority. It contains no arbitrary address and no
/// peer-supplied authorization. Boot nonce correlation is the separate
/// already-pinned managed shutdown nonce.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteBootProfile {
    /// Broker installation.
    pub installation: [u8; 16],
    /// Exact broker incarnation.
    pub incarnation: [u8; 16],
    /// Manifest revision digest.
    pub epoch: [u8; 32],
    /// Canonical project scope digest.
    pub scope_digest: [u8; 32],
    /// Exact local run identity.
    pub local: EndpointKey,
    /// Small bounded directional rule inventory.
    pub rules: Vec<RouteRule>,
}

impl RouteBootProfile {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.installation != [0; 16]
                && self.incarnation != [0; 16]
                && self.epoch != [0; 32]
                && self.scope_digest != [0; 32]
                && self.local.machine_digest != [0; 32]
                && self.local.generation != [0; 16]
                && self.local.attempt != [0; 16],
            "null boot route identity"
        );
        ensure!(
            !self.rules.is_empty() && self.rules.len() <= MAX_RULES,
            "boot route inventory limit"
        );
        let mut seen = BTreeSet::new();
        for rule in &self.rules {
            ensure!(
                rule.port != 0
                    && rule.source != [0; 32]
                    && rule.destination != [0; 32]
                    && rule.source != rule.destination
                    && (rule.source == self.local.machine_digest
                        || rule.destination == self.local.machine_digest)
                    && seen.insert(*rule),
                "invalid boot route rule"
            );
        }
        // Canonical order prevents differently encoded equivalent inventories.
        ensure!(
            self.rules.windows(2).all(|pair| pair[0] < pair[1]),
            "boot route rules must be sorted"
        );
        Ok(())
    }

    /// Canonical lower-hex boot argument value for a committed launch.
    ///
    /// # Errors
    ///
    /// Invalid identity/rule/size or duplicate/unsorted rule inventory.
    pub fn encode(&self) -> Result<String> {
        self.validate()?;
        let mut bytes = Vec::with_capacity(HEADER + self.rules.len() * RULE);
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.installation);
        bytes.extend_from_slice(&self.incarnation);
        bytes.extend_from_slice(&self.epoch);
        bytes.extend_from_slice(&self.scope_digest);
        bytes.extend_from_slice(&self.local.machine_digest);
        bytes.extend_from_slice(&self.local.generation);
        bytes.extend_from_slice(&self.local.attempt);
        bytes.push(u8::try_from(self.rules.len())?);
        for rule in &self.rules {
            bytes.extend_from_slice(&rule.source);
            bytes.extend_from_slice(&rule.destination);
            bytes.extend_from_slice(&rule.port.to_be_bytes());
        }
        Ok(encode_hex(&bytes))
    }

    /// Decode exact independently supplied launch bytes, not wire data.
    ///
    /// # Errors
    ///
    /// Invalid lower hex, version, canonical identity, inventory or size.
    pub fn decode(text: &str) -> Result<Self> {
        ensure!(
            text.len() >= (HEADER + RULE) * 2 && text.len() <= (HEADER + MAX_RULES * RULE) * 2,
            "boot route profile size"
        );
        let bytes = decode_hex(text)?;
        let mut remaining = bytes.as_slice();
        ensure!(
            take::<1>(&mut remaining)? == [VERSION],
            "unsupported boot route profile"
        );
        let installation = take(&mut remaining)?;
        let incarnation = take(&mut remaining)?;
        let epoch = take(&mut remaining)?;
        let scope_digest = take(&mut remaining)?;
        let local = EndpointKey {
            machine_digest: take(&mut remaining)?,
            generation: take(&mut remaining)?,
            attempt: take(&mut remaining)?,
        };
        let count = usize::from(take::<1>(&mut remaining)?[0]);
        ensure!(
            (1..=MAX_RULES).contains(&count) && remaining.len() == count * RULE,
            "invalid boot route count"
        );
        let mut rules = Vec::with_capacity(count);
        for _ in 0..count {
            rules.push(RouteRule {
                source: take(&mut remaining)?,
                destination: take(&mut remaining)?,
                port: u16::from_be_bytes(take(&mut remaining)?),
            });
        }
        let profile = Self {
            installation,
            incarnation,
            epoch,
            scope_digest,
            local,
            rules,
        };
        ensure!(profile.encode()? == text, "noncanonical boot route profile");
        Ok(profile)
    }
}

/// Parse an independently supplied 32-digit non-null boot attempt/nonce.
///
/// # Errors
///
/// Invalid canonical lower hex or null discriminator.
pub fn decode_boot_id(text: &str) -> Result<[u8; 16]> {
    ensure!(text.len() == 32, "invalid boot identifier length");
    let bytes: [u8; 16] = decode_hex(text)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid boot identifier"))?;
    ensure!(bytes != [0; 16], "null boot identifier");
    Ok(bytes)
}

fn take<const N: usize>(remaining: &mut &[u8]) -> Result<[u8; N]> {
    let (field, rest) = remaining
        .split_at_checked(N)
        .ok_or_else(|| anyhow::anyhow!("truncated boot profile"))?;
    *remaining = rest;
    field
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid boot field size"))
}

fn nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => anyhow::bail!("noncanonical boot hex"),
    }
}

fn decode_hex(text: &str) -> Result<Vec<u8>> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    ensure!(rest.is_empty(), "odd boot hex length");
    pairs
        .iter()
        .map(|p| Ok((nibble(p[0])? << 4) | nibble(p[1])?))
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    text
}
