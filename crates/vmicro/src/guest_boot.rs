//! The shared guest-agent kernel command line.

/// The guest kernel command line, shared by the API `boot-source` body and
/// the forwarded-cmdline builder so both can never drift. The console is
/// per architecture (Firecracker's PL011 is ttyAMA0 on aarch64, the serial
/// port ttyS0 on x86_64); the guest agent runs as PID 1 and listens for
/// host-initiated vsock connections (`--vsock-listen`, default port 1024).
/// `i8042.noaux` is an x86 parameter; the lab boot log shows no rejection
/// on aarch64 and Linux ignores unknown parameters, so it stays on both.
pub(super) fn guest_boot_args(arch: &str) -> Result<&'static str, &'static str> {
    match arch {
        "aarch64" => Ok(
            "console=ttyAMA0 reboot=k panic=1 pci=off i8042.noaux quiet init=/vmagent \
             --vsock-listen",
        ),
        "x86_64" => Ok(
            "console=ttyS0 reboot=k panic=1 pci=off i8042.noaux quiet init=/vmagent \
             --vsock-listen",
        ),
        _ => Err("firecracker_unsupported_guest_architecture"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_boot_args_are_per_architecture_and_shared() {
        let arm = guest_boot_args("aarch64").unwrap();
        let x86 = guest_boot_args("x86_64").unwrap();
        assert!(arm.contains("console=ttyAMA0"), "{arm}");
        assert!(x86.contains("console=ttyS0"), "{x86}");
        assert!(!arm.contains("ttyS0"), "{arm}");
        for args in [arm, x86] {
            assert!(args.contains("reboot=k panic=1 pci=off"), "{args}");
            assert!(args.contains("i8042.noaux quiet"), "{args}");
            assert!(args.contains("init=/vmagent --vsock-listen"), "{args}");
            assert!(!args.contains("--vsock "), "{args}");
        }
        assert_eq!(
            guest_boot_args("riscv64"),
            Err("firecracker_unsupported_guest_architecture")
        );
    }
}
