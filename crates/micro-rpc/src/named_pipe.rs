//! Windows named-pipe byte stream dialer.

/// Declarative pipe policy. Creation remains platform work and is not implied by this plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipePlan {
    /// Fully qualified local pipe path.
    pub path: String,
    /// Sole authorized server identity.
    pub server_owner: PipeOwner,
    /// Principal allowed to connect.
    pub acl: PipeAcl,
    /// Maximum application frame size.
    pub max_frame_bytes: usize,
    /// I/O timeout budget in milliseconds.
    pub io_timeout_ms: u64,
    /// Must be exactly one to preserve a single server owner.
    pub server_instances: u8,
    /// Whether provider ownership was independently established.
    pub ownership_verified: bool,
}
/// Identity class to which a pipe server belongs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeOwner {
    /// Interactive operator account.
    Operator(String),
    /// Named service identity.
    Service(String),
}
/// Requested pipe access control principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeAcl {
    /// Exact principal name; platform code must resolve and enforce it.
    pub allowed_principal: String,
}
impl PipePlan {
    /// Validate declared invariants; this does not prove OS ACL application.
    pub fn authorize(&self) -> Result<(), &'static str> {
        if self.server_instances != 1 {
            return Err("pipe_requires_single_server_owner");
        }
        if self.path.is_empty() || self.max_frame_bytes == 0 || self.io_timeout_ms == 0 {
            return Err("pipe_plan_invalid_bounds");
        }
        if !self.ownership_verified || self.acl.allowed_principal.is_empty() {
            return Err("pipe_acl_or_owner_unverified");
        }
        Ok(())
    }
}

/// Return the frame only when it fits the caller supplied maximum.
pub fn decode_bounded_frame(bytes: &[u8], max_frame_bytes: usize) -> Result<&[u8], &'static str> {
    if bytes.len() > max_frame_bytes {
        return Err("pipe_frame_too_large");
    }
    Ok(bytes)
}

#[cfg(test)]
mod fixture_tests {
    use super::*;
    #[test]
    fn pipe_plan_and_frame_limits_fail_closed() {
        let plan = PipePlan {
            path: r"\\.\pipe\vmicro-demo".into(),
            server_owner: PipeOwner::Service("vmicro".into()),
            acl: PipeAcl {
                allowed_principal: "operator".into(),
            },
            max_frame_bytes: 8,
            io_timeout_ms: 100,
            server_instances: 1,
            ownership_verified: true,
        };
        assert_eq!(plan.authorize(), Ok(()));
        assert_eq!(decode_bounded_frame(b"12345678", 8), Ok(&b"12345678"[..]));
        assert_eq!(
            decode_bounded_frame(b"123456789", 8),
            Err("pipe_frame_too_large")
        );
        assert_eq!(
            PipePlan {
                server_instances: 2,
                ..plan
            }
            .authorize(),
            Err("pipe_requires_single_server_owner")
        );
    }
}

#[cfg(windows)]
mod windows_impl {
    use crate::dial::{ByteStream, ByteStreamDialer};
    use std::{fs::OpenOptions, io, path::PathBuf, time::Instant};

    #[derive(Debug)]
    pub struct NamedPipeDialer {
        path: PathBuf,
    }

    impl NamedPipeDialer {
        pub fn new(path: impl Into<PathBuf>) -> io::Result<Self> {
            let path = path.into();
            if path.as_os_str().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "RPC named pipe path is empty",
                ));
            }
            Ok(Self { path })
        }
    }

    impl ByteStreamDialer for NamedPipeDialer {
        type Stream = std::fs::File;
        fn dial(&self, deadline: Instant) -> io::Result<Self::Stream> {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "named pipe connect timed out",
                ));
            }
            OpenOptions::new().read(true).write(true).open(&self.path)
        }
    }

    impl ByteStream for std::fs::File {
        fn set_deadline(&mut self, deadline: Instant) -> io::Result<()> {
            if Instant::now() >= deadline {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "named pipe deadline exceeded",
                ))
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(windows)]
pub use windows_impl::NamedPipeDialer;
