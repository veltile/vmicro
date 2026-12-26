//! Closed v1.19 Firecracker jailer shape, independent of untrusted path strings.
use crate::firecracker_retirement::transaction::paths::Properties;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CacheField {
    Size,
    Level,
    Type,
    SharedCpuMap,
    CoherencyLineSize,
    NumberOfSets,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum JailPath {
    Attempt,
    JailerLog,
    JailerLogAudit,
    Root,
    Kernel,
    Rootfs,
    Workspace,
    Run,
    ApiSocket,
    VsockSocket,
    Pid,
    Executable,
    Dev,
    Kvm,
    Urandom,
    Net,
    Tun,
    Sys,
    Devices,
    System,
    Cpu,
    Cpu0,
    Cache,
    Index(u8),
    Attribute(u8, CacheField),
    Regs,
    Identification,
    Midr,
}

impl JailPath {
    pub(super) const fn parent(self) -> Option<Self> {
        use JailPath::{
            Attempt, Cache, Cpu, Cpu0, Dev, Devices, Identification, Index, Net, Regs, Root, Run,
            Sys, System,
        };
        Some(match self {
            Attempt => return None,
            Self::JailerLog | Self::JailerLogAudit | Root => Attempt,
            Self::Kernel
            | Self::Rootfs
            | Self::Workspace
            | Run
            | Self::Pid
            | Self::Executable
            | Dev
            | Sys => Root,
            Self::ApiSocket | Self::VsockSocket => Run,
            Self::Kvm | Self::Urandom | Net => Dev,
            Self::Tun => Net,
            Devices => Sys,
            System => Devices,
            Cpu => System,
            Cpu0 => Cpu,
            Cache | Regs => Cpu0,
            Index(_) => Cache,
            Self::Attribute(index, _) => Index(index),
            Identification => Regs,
            Self::Midr => Identification,
        })
    }

    pub(super) fn child(self, child: &[u8]) -> Option<Self> {
        use JailPath::{
            ApiSocket, Attempt, Cache, Cpu, Cpu0, Dev, Devices, Executable, Identification, Index,
            JailerLog, JailerLogAudit, Kernel, Kvm, Midr, Net, Pid, Regs, Root, Rootfs, Run, Sys,
            System, Tun, Urandom, VsockSocket, Workspace,
        };
        Some(match (self, child) {
            (Attempt, b"root") => Root,
            (Attempt, b"jailer.log") => JailerLog,
            (Attempt, b"jailer.log.audit.json") => JailerLogAudit,
            (Root, b"vmlinux") => Kernel,
            (Root, b"rootfs.ext4") => Rootfs,
            (Root, b"workspace.img") => Workspace,
            (Root, b"run") => Run,
            (Root, b"dev") => Dev,
            (Root, b"firecracker.pid") => Pid,
            (Root, b"firecracker") => Executable,
            (Root, b"sys") => Sys,
            (Run, b"api.sock") => ApiSocket,
            (Run, b"vsock.sock") => VsockSocket,
            (Dev, b"kvm") => Kvm,
            (Dev, b"urandom") => Urandom,
            (Dev, b"net") => Net,
            (Net, b"tun") => Tun,
            (Sys, b"devices") => Devices,
            (Devices, b"system") => System,
            (System, b"cpu") => Cpu,
            (Cpu, b"cpu0") => Cpu0,
            (Cpu0, b"cache") => Cache,
            (Cpu0, b"regs") => Regs,
            (Regs, b"identification") => Identification,
            (Identification, b"midr_el1") => Midr,
            (Cache, [b'i', b'n', b'd', b'e', b'x', digit @ b'0'..=b'7']) => Index(digit - b'0'),
            (Index(index), name) => Self::Attribute(index, cache_field(name)?),
            _ => return None,
        })
    }

    pub(super) fn relative(self) -> Vec<String> {
        let Some(parent) = self.parent() else {
            return Vec::new();
        };
        let mut result = parent.relative();
        let leaf = match self {
            Self::Attempt => unreachable!("attempt has no parent"),
            Self::JailerLog => "jailer.log",
            Self::JailerLogAudit => "jailer.log.audit.json",
            Self::Root => "root",
            Self::Kernel => "vmlinux",
            Self::Rootfs => "rootfs.ext4",
            Self::Workspace => "workspace.img",
            Self::Run => "run",
            Self::ApiSocket => "api.sock",
            Self::VsockSocket => "vsock.sock",
            Self::Pid => "firecracker.pid",
            Self::Executable => "firecracker",
            Self::Dev => "dev",
            Self::Kvm => "kvm",
            Self::Urandom => "urandom",
            Self::Net => "net",
            Self::Tun => "tun",
            Self::Sys => "sys",
            Self::Devices => "devices",
            Self::System => "system",
            Self::Cpu => "cpu",
            Self::Cpu0 => "cpu0",
            Self::Cache => "cache",
            Self::Index(index) => {
                result.push(format!("index{index}"));
                return result;
            }
            Self::Attribute(_, field) => match field {
                CacheField::Size => "size",
                CacheField::Level => "level",
                CacheField::Type => "type",
                CacheField::SharedCpuMap => "shared_cpu_map",
                CacheField::CoherencyLineSize => "coherency_line_size",
                CacheField::NumberOfSets => "number_of_sets",
            },
            Self::Regs => "regs",
            Self::Identification => "identification",
            Self::Midr => "midr_el1",
        };
        result.push(leaf.to_owned());
        result
    }

    pub(super) const fn directory(self) -> bool {
        matches!(
            self,
            Self::Attempt
                | Self::Root
                | Self::Run
                | Self::Dev
                | Self::Net
                | Self::Sys
                | Self::Devices
                | Self::System
                | Self::Cpu
                | Self::Cpu0
                | Self::Cache
                | Self::Index(_)
                | Self::Regs
                | Self::Identification
        )
    }
    pub(super) const fn has_content_hash(self) -> bool {
        !self.directory()
            && !matches!(
                self,
                Self::Workspace
                    | Self::ApiSocket
                    | Self::VsockSocket
                    | Self::Kvm
                    | Self::Urandom
                    | Self::Tun
            )
    }
    pub(super) const fn regular(self) -> bool {
        self.has_content_hash() || matches!(self, Self::Workspace)
    }

    pub(super) const fn valid_shape(self, prop: &Properties, rdev: u64) -> bool {
        if matches!(self, Self::Index(i) | Self::Attribute(i, _) if i > 7) {
            return false;
        }
        let kind = prop.mode & libc::S_IFMT;
        let mode_safe = if matches!(
            self,
            Self::Kvm | Self::Urandom | Self::Tun | Self::ApiSocket | Self::VsockSocket
        ) {
            prop.mode & 0o7002 == 0
        } else {
            prop.mode & 0o7022 == 0
        };
        let shape = if self.directory() {
            kind == libc::S_IFDIR && rdev == 0
        } else if self.regular() {
            kind == libc::S_IFREG && rdev == 0
        } else if matches!(self, Self::ApiSocket | Self::VsockSocket) {
            kind == libc::S_IFSOCK && rdev == 0
        } else {
            kind == libc::S_IFCHR
                && match self {
                    Self::Kvm => libc::major(rdev) == 10,
                    Self::Tun => rdev == libc::makedev(10, 200),
                    Self::Urandom => rdev == libc::makedev(1, 9),
                    _ => false,
                }
        };
        let audit_safe = !matches!(self, Self::JailerLogAudit)
            || (prop.user == 0 && prop.mode & 0o7777 == 0o400);
        mode_safe && shape && audit_safe
    }
}

const fn cache_field(name: &[u8]) -> Option<CacheField> {
    Some(match name {
        b"size" => CacheField::Size,
        b"level" => CacheField::Level,
        b"type" => CacheField::Type,
        b"shared_cpu_map" => CacheField::SharedCpuMap,
        b"coherency_line_size" => CacheField::CoherencyLineSize,
        b"number_of_sets" => CacheField::NumberOfSets,
        _ => return None,
    })
}
