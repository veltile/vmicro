//! Fixed-size, versioned guest metrics. A missing source is not a zero.
use anyhow::{Result, bail};

/// Versioned PING capability bit for STATS.
pub const FEATURE_STATS: u8 = 0x10;
/// Zero-body read-only guest stats request.
pub const OP_STATS: u8 = b'T';
/// Opcode, schema version, presence mask and five big-endian u64 fields.
pub const REPLY_LEN: usize = 43;

/// Guest counters. CPU values use Linux `USER_HZ` ticks; deltas form a ratio.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GuestStats {
    /// Cumulative (total, busy) CPU ticks across vCPUs, excluding guest double-counting.
    pub cpu_ticks: Option<(u64, u64)>,
    /// Time since boot in milliseconds.
    pub uptime_ms: Option<u64>,
    /// Linux `MemTotal` in bytes.
    pub mem_total_bytes: Option<u64>,
    /// Linux `MemAvailable` in bytes.
    pub mem_available_bytes: Option<u64>,
}

impl GuestStats {
    /// Serialize the strict v1 reply.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let fields = [
            self.uptime_ms,
            self.mem_total_bytes,
            self.mem_available_bytes,
            self.cpu_ticks.map(|x| x.0),
            self.cpu_ticks.map(|x| x.1),
        ];
        let mut reply = vec![OP_STATS, 1, 0];
        for (i, value) in fields.into_iter().enumerate() {
            if value.is_some() {
                reply[2] |= 1 << i;
            }
            reply.extend_from_slice(&value.unwrap_or_default().to_be_bytes());
        }
        reply
    }

    /// Validate and decode a fixed-size STATS reply.
    ///
    /// # Errors
    ///
    /// Returns an error when the reply length or schema version is wrong,
    /// the presence mask exceeds the defined fields, an absent field carries
    /// nonzero bytes, or the CPU tick fields are inconsistent.
    pub fn decode(reply: &[u8]) -> Result<Self> {
        if reply.len() != REPLY_LEN || reply[..2] != [OP_STATS, 1] || reply[2] & !31 != 0 {
            bail!("malformed STATS reply");
        }
        let mut fields = [None; 5];
        for (i, chunk) in reply[3..].as_chunks::<8>().0.iter().enumerate() {
            let value = u64::from_be_bytes(*chunk);
            if reply[2] & (1 << i) != 0 {
                fields[i] = Some(value);
            } else if value != 0 {
                bail!("nonzero absent STATS field");
            }
        }
        let cpu_ticks = match (fields[3], fields[4]) {
            (Some(total), Some(busy)) if busy <= total => Some((total, busy)),
            (None, None) => None,
            _ => bail!("inconsistent CPU STATS fields"),
        };
        Ok(Self {
            uptime_ms: fields[0],
            mem_total_bytes: fields[1],
            mem_available_bytes: fields[2],
            cpu_ticks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_is_distinct_from_zero() {
        let stats = GuestStats {
            uptime_ms: Some(0),
            cpu_ticks: Some((100, 10)),
            ..Default::default()
        };
        let reply = stats.encode();
        assert_eq!(GuestStats::decode(&reply).unwrap(), stats);
        assert!(GuestStats::decode(&reply[..42]).is_err());
        let mut malformed = reply;
        malformed[2] &= !(1 << 4);
        assert!(GuestStats::decode(&malformed).is_err());
    }
}
