//! Atomic receipt publication plus explicit filesystem persistence checkpoints.
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug)]
pub(crate) enum ReceiptArtifact {
    Stop,
    ResumeReference,
}

impl fmt::Display for ReceiptArtifact {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self {
            Self::Stop => "stop receipt",
            Self::ResumeReference => "resume receipt reference",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    OpenDirectory,
    CreateStagingFile,
    WritePayload,
    SyncPayload,
    Rename,
    #[cfg(unix)]
    SyncDirectory,
}

#[derive(Debug)]
pub(crate) struct PublicationError {
    artifact: ReceiptArtifact,
    stage: Stage,
    path: PathBuf,
    source: io::Error,
}

impl PublicationError {
    fn new(artifact: ReceiptArtifact, stage: Stage, path: &Path, source: io::Error) -> Self {
        Self {
            artifact,
            stage,
            path: path.to_owned(),
            source,
        }
    }
}

impl fmt::Display for PublicationError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        let action = match self.stage {
            Stage::OpenDirectory => "prepare directory for",
            Stage::CreateStagingFile => "stage",
            Stage::WritePayload => "write",
            Stage::SyncPayload => "sync payload for",
            Stage::Rename => "publish",
            #[cfg(unix)]
            Stage::SyncDirectory => "sync parent directory for",
        };
        write!(
            output,
            "cannot {action} {} at {}: {}",
            self.artifact,
            self.path.display(),
            self.source
        )
    }
}

/// Per-instance writers already hold the runner's lifecycle lock on Unix.
/// Keep the handles needed to sync the namespace from the leaf up to the
/// existing state root, including directories just created by this writer.
pub(crate) struct ReceiptStore {
    #[cfg(unix)]
    directories: Vec<(PathBuf, File)>,
}

impl ReceiptStore {
    pub(crate) fn open(
        state_root: &Path,
        namespace: &Path,
        parent: &Path,
    ) -> Result<Self, PublicationError> {
        let error = |directory: &Path, cause| {
            PublicationError::new(
                ReceiptArtifact::Stop,
                Stage::OpenDirectory,
                directory,
                cause,
            )
        };
        #[cfg(unix)]
        let mut directories = vec![(
            state_root.to_owned(),
            open_directory(state_root).map_err(|cause| error(state_root, cause))?,
        )];
        #[cfg(not(unix))]
        let _ = state_root;

        for directory in std::iter::once(namespace).chain((parent != namespace).then_some(parent)) {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            if let Err(cause) = builder.create(directory)
                && cause.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(error(directory, cause));
            }
            #[cfg(unix)]
            directories.push((
                directory.to_owned(),
                open_directory(directory).map_err(|cause| error(directory, cause))?,
            ));
            #[cfg(not(unix))]
            if !fs::symlink_metadata(directory)
                .map_err(|cause| error(directory, cause))?
                .file_type()
                .is_dir()
            {
                return Err(error(directory, io::ErrorKind::NotADirectory.into()));
            }
        }
        Ok(Self {
            #[cfg(unix)]
            directories,
        })
    }

    pub(crate) fn publish(
        &self,
        artifact: ReceiptArtifact,
        path: &Path,
        bytes: &[u8],
    ) -> Result<(), PublicationError> {
        self.publish_with(artifact, path, bytes, |file, _| file.sync_all())
    }

    fn publish_with(
        &self,
        artifact: ReceiptArtifact,
        path: &Path,
        bytes: &[u8],
        mut sync: impl FnMut(&File, &Path) -> io::Result<()>,
    ) -> Result<(), PublicationError> {
        let error = |stage, cause| PublicationError::new(artifact, stage, path, cause);
        let staging_path = path.with_extension(format!("tmp.{}", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut staging = options
            .open(&staging_path)
            .map_err(|cause| error(Stage::CreateStagingFile, cause))?;
        let written = (|| {
            staging
                .write_all(bytes)
                .map_err(|cause| error(Stage::WritePayload, cause))?;
            sync(&staging, path).map_err(|cause| error(Stage::SyncPayload, cause))
        })();
        drop(staging); // Required before rename on hosts without delete sharing.
        if let Err(failure) = written.and_then(|()| {
            fs::rename(&staging_path, path).map_err(|cause| error(Stage::Rename, cause))
        }) {
            let _ = fs::remove_file(&staging_path);
            return Err(failure);
        }
        // A failed directory sync cannot undo an already-visible rename.
        // Keep the bytes, return failure, and synchronize again on retry.
        self.sync_directories(artifact, sync)
    }

    /// A visible checkpoint may be from an interrupted publication (or an
    /// older runner). Prove its payload and directory entries before building
    /// any new reference to it. Its data and time stamp are left unchanged.
    pub(crate) fn sync_existing(
        &self,
        artifact: ReceiptArtifact,
        path: &Path,
    ) -> Result<(), PublicationError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let error = |cause| PublicationError::new(artifact, Stage::SyncPayload, path, cause);
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(error)?;
            if !file.metadata().map_err(error)?.is_file() {
                return Err(error(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "checkpoint is not a regular file",
                )));
            }
            file.sync_all().map_err(error)?;
            self.sync_directories(artifact, |directory, _| directory.sync_all())
        }
        #[cfg(not(unix))]
        {
            // No equivalent parent-directory durability contract is adopted
            // for Windows yet. Do not claim Unix checkpoint recovery there.
            let _ = (self, artifact, path);
            Ok(())
        }
    }

    fn sync_directories(
        &self,
        artifact: ReceiptArtifact,
        mut sync: impl FnMut(&File, &Path) -> io::Result<()>,
    ) -> Result<(), PublicationError> {
        #[cfg(unix)]
        for (path, directory) in self.directories.iter().rev() {
            sync(directory, path).map_err(|cause| {
                PublicationError::new(artifact, Stage::SyncDirectory, path, cause)
            })?;
        }
        #[cfg(not(unix))]
        let _ = (self, artifact, &mut sync);
        Ok(())
    }
}

#[cfg(unix)]
fn open_directory(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn standalone_same_disk_accepts_new_attempt_only_in_original_generation() {
        use std::os::unix::fs::DirBuilderExt;
        let state = std::env::temp_dir().join(format!(
            "vmicro-standalone-stable-generation-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        let paths = crate::ResolvedPaths {
            config_path: state.join("config.toml"),
            config: crate::Config::default(),
            state_dir: state.clone(),
        };
        let name = "machine";
        let slot = state.join(name);
        fs::DirBuilder::new().mode(0o700).create(&slot).unwrap();
        let disk_id = "dddddddddddddddddddddddddddddddd";
        fs::write(
            slot.join("disk.json"),
            format!(r#"{{"disk_id":"{disk_id}"}}"#),
        )
        .unwrap();
        let attempt1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let attempt2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let generation = "abcdea";
        let synthetic = |attempt: &str, generation: &str, claim: &str| crate::Instance {
            pid: 1,
            proc_start: Some(1),
            socket_path: slot.join("relay.sock"),
            image: slot.join("overlay.img").display().to_string(),
            created_unix: 1,
            generation: Some(generation.to_owned()),
            attempt_id: Some(attempt.to_owned()),
            disk_id: Some(disk_id.to_owned()),
            spawn_claim_id: Some(claim.to_owned()),
            owner_run_id: None,
            service_id: None,
            hyperv_vmid: None,
            transport: None,
            vsock_cid: None,
            forwards: Vec::new(),
        };
        let held = crate::lock_instance_lifecycle(&state, name).unwrap();
        let first = synthetic(attempt1, generation, "00000000000000000000000000000001");
        crate::write_stop_receipt(name, &first, false, &paths).unwrap();
        let journal = state.join("receipts").join(name);
        let old = journal.join(format!("{attempt1}.json"));
        let old_receipt = fs::read(&old).unwrap();
        let resume = journal.join("resume.json");
        let old_pointer = fs::read(&resume).unwrap();
        let second_path = journal.join(format!("{attempt2}.json"));

        let drift = synthetic(attempt2, "abcdeb", "00000000000000000000000000000002");
        assert!(
            crate::write_stop_receipt(name, &drift, false, &paths)
                .unwrap_err()
                .contains("resume receipt belongs to another machine binding")
        );
        assert_eq!(fs::read(&old).unwrap(), old_receipt);
        assert_eq!(fs::read(&resume).unwrap(), old_pointer);
        assert!(!second_path.exists());

        let continuation = synthetic(attempt2, generation, "00000000000000000000000000000002");
        crate::write_stop_receipt(name, &continuation, false, &paths).unwrap();
        assert_eq!(fs::read(&old).unwrap(), old_receipt);
        let second = crate::read_resume_receipt(name, &paths).unwrap().unwrap();
        assert_eq!(second.generation.as_deref(), Some(generation));
        assert_eq!(second.disk_id.as_deref(), Some(disk_id));
        assert_eq!(second.attempt_id.as_deref(), Some(attempt2));
        assert!(second.owner_run_id.is_none());
        drop(held);
        // Only owned synthetic receipt artifacts in this fresh root.
        fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn sync_failure_retains_only_the_already_published_checkpoint() {
        let state =
            std::env::temp_dir().join(format!("vmicro-receipt-sync-{}", std::process::id()));
        fs::create_dir(&state).unwrap();
        let namespace = state.join("receipts");
        let parent = namespace.join("machine");
        let receipt = parent.join("attempt.json");
        let reference = parent.join("resume.json");
        let store = ReceiptStore::open(&state, &namespace, &parent).unwrap();

        let failure = store
            .publish_with(ReceiptArtifact::Stop, &receipt, b"exact", |_, _| {
                Err(io::Error::other("synthetic payload sync failure"))
            })
            .unwrap_err();
        assert_eq!(failure.stage, Stage::SyncPayload);
        assert!(!receipt.exists());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);

        let mut sync_order = Vec::new();
        let failure = store
            .publish_with(ReceiptArtifact::Stop, &receipt, b"exact", |_, path| {
                sync_order.push(path.to_owned());
                if path == receipt {
                    assert!(!receipt.exists(), "payload sync must precede rename");
                } else {
                    assert_eq!(fs::read(&receipt).unwrap(), b"exact");
                }
                if path == namespace {
                    return Err(io::Error::other("synthetic directory sync failure"));
                }
                Ok(())
            })
            .unwrap_err();
        assert_eq!(failure.stage, Stage::SyncDirectory);
        assert_eq!(
            sync_order,
            [receipt.clone(), parent.clone(), namespace.clone()]
        );
        assert!(!reference.exists());

        store
            .sync_existing(ReceiptArtifact::Stop, &receipt)
            .unwrap();
        sync_order.clear();
        store
            .publish_with(
                ReceiptArtifact::ResumeReference,
                &reference,
                b"pointer",
                |_, path| {
                    sync_order.push(path.to_owned());
                    assert_eq!(fs::read(&receipt).unwrap(), b"exact");
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            sync_order,
            [reference.clone(), parent, namespace, state.clone()]
        );
        assert_eq!(fs::read(&reference).unwrap(), b"pointer");
        fs::remove_dir_all(state).unwrap();
    }
}
