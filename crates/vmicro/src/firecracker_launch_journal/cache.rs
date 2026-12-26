//! Linux managed Spawn pins a bundle by exact bytes in an immutable cache
//! object under the held engine root. No image-manifest migration or
//! pathname cleanup is part of this operation.

use super::LaunchScope;
use super::component;
use super::spawn_lock::{
    ensure_runtime_child, make_runtime_child, open_cache_file, open_runtime_directory,
    verify_runtime_child,
};
use crate::purge_history::open_at;
use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt as _, MetadataExt};
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

const ASSETS: [&CStr; 2] = [c"vmlinux", c"rootfs.ext4"];

fn refuse(detail: &str) -> io::Error {
    io::Error::other(format!("HOLD: Firecracker cache {detail}"))
}

#[cfg(test)]
fn input_asset(parent: &File, leaf: &CStr) -> io::Result<File> {
    let observed = open_at(parent, leaf, libc::O_PATH, 0)?;
    let meta = observed.metadata()?;
    if !meta.is_file() {
        return Err(refuse("bundle source is not a regular file"));
    }
    let file = open_at(parent, leaf, libc::O_RDONLY, 0)?;
    let named = file.metadata()?;
    if !named.is_file() || named.dev() != meta.dev() || named.ino() != meta.ino() {
        return Err(refuse("bundle source changed during open"));
    }
    Ok(file)
}

fn output_asset(parent: &File, leaf: &CStr) -> io::Result<File> {
    let file = open_at(
        parent,
        leaf,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o644,
    )?;
    // SAFETY: newly and exclusively created cache asset descriptor.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o644) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn hash_asset(
    hash: &mut crate::Sha256State,
    input: File,
    mut output: Option<File>,
) -> io::Result<()> {
    let declared = input.metadata()?.len();
    hash.update(&declared.to_le_bytes());
    let mut buffer = vec![0; crate::IMAGE_CHUNK_BYTES];
    let mut streamed = 0_u64;
    loop {
        let length = input.read_at(&mut buffer, streamed)?;
        if length == 0 {
            break;
        }
        streamed = streamed
            .checked_add(length as u64)
            .ok_or_else(|| refuse("bundle size overflow"))?;
        if streamed > declared {
            return Err(refuse("bundle grew while copying"));
        }
        hash.update(&buffer[..length]);
        if let Some(file) = &mut output {
            file.write_all(&buffer[..length])?;
        }
    }
    if streamed != declared {
        return Err(refuse("bundle size changed while reading"));
    }
    if let Some(file) = output {
        file.sync_all()?;
    }
    Ok(())
}

fn digest_object(object: &File) -> io::Result<String> {
    if std::fs::read_dir(format!("/proc/self/fd/{}", object.as_raw_fd()))?
        .take(3)
        .collect::<io::Result<Vec<_>>>()?
        .len()
        != ASSETS.len()
    {
        return Err(refuse("object has unexpected entries"));
    }
    digest_assets(object)
}

fn digest_assets(directory: &File) -> io::Result<String> {
    let mut hash = crate::Sha256State::new();
    hash.update(b"vmicro-image-v1");
    for name in ASSETS {
        hash_asset(&mut hash, open_cache_file(directory, name)?, None)?;
    }
    Ok(format!("sha256:{}", hash.finish_hex()))
}

fn copy_held_object(inputs: [File; 2], staging: &File, expected: &str) -> io::Result<()> {
    let mut hash = crate::Sha256State::new();
    hash.update(b"vmicro-image-v1");
    for (input, name) in inputs.into_iter().zip(ASSETS) {
        hash_asset(&mut hash, input, Some(output_asset(staging, name)?))?;
    }
    if format!("sha256:{}", hash.finish_hex()) != expected || digest_object(staging)? != expected {
        return Err(refuse("copied bundle digest differs"));
    }
    staging.sync_all()
}

fn publish_object(parent: &File, stage: &CStr, object: &CStr) -> io::Result<()> {
    // SAFETY: both components are fixed names below the held directory;
    // Linux renameat2 NOREPLACE never replaces an existing content object.
    // Direct syscall also works with static musl, which has no C renameat2 symbol.
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            parent.as_raw_fd(),
            stage.as_ptr(),
            parent.as_raw_fd(),
            object.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    parent.sync_all()
}

fn link_asset(source: &File, destination: &File, name: &CStr) -> io::Result<()> {
    let held = open_cache_file(source, name)?;
    let before = held.metadata()?;
    // SAFETY: both parents are held verified directories, fixed NUL-terminated
    // asset leaf. linkat refuses an existing destination atomically.
    if unsafe {
        libc::linkat(
            source.as_raw_fd(),
            name.as_ptr(),
            destination.as_raw_fd(),
            name.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let after = open_cache_file(destination, name)?.metadata()?;
    if after.dev() != before.dev() || after.ino() != before.ino() {
        return Err(refuse("staged asset does not match held pinned inode"));
    }
    Ok(())
}

impl super::PublishedIntent<'_> {
    pub(super) fn stage_cache_assets(&self) -> io::Result<()> {
        self.verify()?;
        let expected = &self.record.binding.image_digest;
        let hex = expected
            .strip_prefix("sha256:")
            .ok_or_else(|| refuse("invalid digest"))?;
        let images = open_runtime_directory(&self.scope.root, c"images")?;
        let objects = open_runtime_directory(&images, c"objects")?;
        let leaf = component(hex)?;
        let object = open_runtime_directory(&objects, &leaf)?;
        if digest_object(&object)? != *expected {
            return Err(refuse("pinned cache bytes changed before staging"));
        }
        let jail = self.held_jail_root()?;
        for name in ASSETS {
            link_asset(&object, &jail, name)?;
        }
        jail.sync_all()?;
        self.verify()?;
        verify_runtime_child(&self.scope.root, c"images", &images)?;
        verify_runtime_child(&images, c"objects", &objects)?;
        verify_runtime_child(&objects, &leaf, &object)?;
        self.verify_cache_assets()
    }

    pub(super) fn verify_cache_assets(&self) -> io::Result<()> {
        self.verify()?;
        if digest_assets(&self.held_jail_root()?)? != self.record.binding.image_digest {
            return Err(refuse(
                "staged bundle digest differs from exact launch intent",
            ));
        }
        self.verify()
    }

    fn held_jail_root(&self) -> io::Result<File> {
        let exec = open_runtime_directory(&self.scope.root, c"firecracker")?;
        let attempt = open_runtime_directory(
            &exec,
            &component(&crate::jail_short_id(&self.record.binding.attempt))?,
        )?;
        open_runtime_directory(&attempt, c"root")
    }
}

impl LaunchScope<'_> {
    /// Pin without updating a legacy image manifest. A valid existing
    /// content object is read-only reuse; partial or foreign bytes HOLD.
    #[allow(
        clippy::redundant_pub_crate,
        reason = "Private managed Spawn cache effect"
    )]
    #[cfg(test)]
    pub(crate) fn pin_linux_bundle(
        &self,
        source: &Path,
        expected: &str,
        attempt: &str,
    ) -> io::Result<(PathBuf, PathBuf)> {
        self.pin_linux_bundle_with(expected, attempt, || {
            let source = super::open_root(&source.canonicalize()?)?;
            Ok([
                input_asset(&source, ASSETS[0])?,
                input_asset(&source, ASSETS[1])?,
            ])
        })
    }

    /// Use exact worker-held source descriptors, never the sender's pathname.
    pub(crate) fn pin_linux_bundle_held(
        &self,
        kernel: &File,
        rootfs: &File,
        expected: &str,
        attempt: &str,
    ) -> io::Result<(PathBuf, PathBuf)> {
        self.pin_linux_bundle_with(expected, attempt, || {
            Ok([kernel.try_clone()?, rootfs.try_clone()?])
        })
    }

    fn pin_linux_bundle_with(
        &self,
        expected: &str,
        attempt: &str,
        open_inputs: impl FnOnce() -> io::Result<[File; 2]>,
    ) -> io::Result<(PathBuf, PathBuf)> {
        self.verify_scope()?;
        if !crate::valid_digest(expected) || !super::canonical_run_id(attempt) {
            return Err(refuse("invalid digest or attempt"));
        }
        let hex = expected
            .strip_prefix("sha256:")
            .ok_or_else(|| refuse("invalid digest"))?;
        let leaf = component(hex)?;
        let images = ensure_runtime_child(&self.root, c"images", 0o700)?;
        let objects = ensure_runtime_child(&images, c"objects", 0o700)?;
        let object = match open_runtime_directory(&objects, &leaf) {
            Ok(held) => held,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let inputs = open_inputs()?;
                let stage_name = component(&format!("staging-{attempt}"))?;
                let staged = make_runtime_child(&objects, &stage_name, 0o700)?;
                copy_held_object(inputs, &staged, expected)?;
                self.verify_scope()?;
                verify_runtime_child(&self.root, c"images", &images)?;
                verify_runtime_child(&images, c"objects", &objects)?;
                verify_runtime_child(&objects, &stage_name, &staged)?;
                match publish_object(&objects, &stage_name, &leaf) {
                    Ok(()) => {
                        verify_runtime_child(&objects, &leaf, &staged)?;
                        staged
                    }
                    // Concurrent publisher is not authority to clean our
                    // retained staging by path. Verify the winner instead.
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        open_runtime_directory(&objects, &leaf)?
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        };
        if digest_object(&object)? != expected {
            return Err(refuse("existing object digest differs"));
        }
        self.verify_scope()?;
        verify_runtime_child(&self.root, c"images", &images)?;
        verify_runtime_child(&images, c"objects", &objects)?;
        verify_runtime_child(&objects, &leaf, &object)?;
        let path = self.state_path.join("images").join("objects").join(hex);
        Ok((path.join("vmlinux"), path.join("rootfs.ext4")))
    }
}

#[cfg(test)]
mod tests;
