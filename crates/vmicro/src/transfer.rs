use micro_rpc::TransferEntry;
#[cfg(not(target_os = "linux"))]
use micro_rpc::{
    ByteStreamDialer, DialerKind, MAX_FRAME_BYTES, MAX_TRANSFER_BLOB_BYTES, SerialRpcClient,
};

// Publish through a same-directory temp file and an atomic rename.
static EXPORT_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The guest client over THIS host's transport (review §6: shared
/// transfer stays parametric over the platform dialer — unix sockets on
/// unix hosts, the Hyper-V named pipe on windows).
#[cfg(not(target_os = "linux"))]
type HostClient = SerialRpcClient<DialerKind>;
use std::fs;
use std::io::Write;
use std::path::{Component, Path};
#[cfg(not(target_os = "linux"))]
use std::time::Duration;

/// The copy-in batch budget (review §14): the whole batch must fit one RPC
/// frame, and the caps apply BEFORE anything is read into memory — count,
/// nesting depth, and the running byte total are checked with
/// `checked_add` as entries are collected.
#[cfg(not(target_os = "linux"))]
const MAX_TRANSFER_ENTRIES: usize = 1024;
#[cfg(not(target_os = "linux"))]
const MAX_TRANSFER_DEPTH: usize = 32;
/// One frame, minus a margin for the batch envelope and per-entry headers.
#[cfg(not(target_os = "linux"))]
const MAX_TRANSFER_TOTAL_BYTES: usize = MAX_FRAME_BYTES - 64 * 1024;

/// The running collection budget shared across one `visit` tree.
#[derive(Default)]
#[cfg(not(target_os = "linux"))]
struct CollectBudget {
    total_bytes: usize,
}

fn validate_path(path: &Path) -> Result<(), String> {
    if path.is_absolute() {
        return Err("absolute transfer path is forbidden".into());
    }
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_str().ok_or("transfer path must be UTF-8")?;
                if text == ".." {
                    return Err("parent path component is forbidden".into());
                }
                if text.starts_with('.') {
                    return Err("hidden paths are forbidden".into());
                }
                parts.push(text);
            }
            _ => return Err("invalid transfer path component".into()),
        }
    }
    if parts.windows(2).any(|p| p[0] == ".git" && p[1] == "hooks") {
        return Err(".git/hooks is forbidden".into());
    }
    Ok(())
}

// Consumed across the crate-root boundary from a non-exportable bin-crate
// module tree; `clippy::redundant_pub_crate` cannot model that use.
#[allow(clippy::redundant_pub_crate)]
#[cfg(not(target_os = "linux"))]
pub(super) fn collect(src: &Path) -> Result<Vec<TransferEntry>, String> {
    let root = fs::canonicalize(src).map_err(|e| format!("source directory: {e}"))?;
    if !root.is_dir() {
        return Err("--src must be a directory".into());
    }
    let mut files = Vec::new();
    let mut budget = CollectBudget::default();
    visit(&root, &root, &mut files, 0, &mut budget)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[cfg(not(target_os = "linux"))]
fn visit(
    root: &Path,
    dir: &Path,
    out: &mut Vec<TransferEntry>,
    depth: usize,
    budget: &mut CollectBudget,
) -> Result<(), String> {
    use std::io::Read as _;
    if depth > MAX_TRANSFER_DEPTH {
        return Err(format!(
            "directory nesting exceeds {MAX_TRANSFER_DEPTH} levels: {}",
            dir.display()
        ));
    }
    let mut children = fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    children.sort_by_key(fs::DirEntry::file_name);
    for child in children {
        if out.len() >= MAX_TRANSFER_ENTRIES {
            return Err(format!(
                "copy-in exceeds {MAX_TRANSFER_ENTRIES} entries for one frame"
            ));
        }
        let path = child.path();
        let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
        validate_path(rel)?;
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!("symlink refused: {}", rel.display()));
        }
        if meta.is_dir() {
            visit(root, &path, out, depth + 1, budget)?;
        } else if meta.is_file() {
            // Stat first: the size cap refuses before any bytes are read,
            // so a multi-gigabyte file never reaches memory.
            let declared = meta.len();
            if declared > MAX_TRANSFER_BLOB_BYTES as u64 {
                return Err(format!("file exceeds 6 MiB: {}", rel.display()));
            }
            // Read bounded by the declared size plus one byte, so a file
            // that grew while being read is a refusal, not a bigger buffer.
            let mut file = fs::File::open(&path).map_err(|e| e.to_string())?;
            // `declared` is checked against the 6 MiB cap above, so the
            // capacity cast never truncates.
            #[allow(clippy::cast_possible_truncation)]
            let mut data = Vec::with_capacity(declared as usize);
            (&mut file)
                .take(MAX_TRANSFER_BLOB_BYTES as u64 + 1)
                .read_to_end(&mut data)
                .map_err(|e| e.to_string())?;
            if data.len() > MAX_TRANSFER_BLOB_BYTES {
                return Err(format!("file exceeds 6 MiB: {}", rel.display()));
            }
            if data.len() as u64 != declared {
                return Err(format!(
                    "{} changed while it was being read: declared {declared} bytes, read {}",
                    rel.display(),
                    data.len()
                ));
            }
            let path_bytes = rel
                .to_str()
                .ok_or("transfer path must be UTF-8")?
                .as_bytes();
            let entry_bytes = data
                .len()
                .checked_add(path_bytes.len())
                .and_then(|sum| sum.checked_add(64))
                .ok_or("transfer size overflow")?;
            budget.total_bytes = budget
                .total_bytes
                .checked_add(entry_bytes)
                .ok_or("transfer size overflow")?;
            if budget.total_bytes > MAX_TRANSFER_TOTAL_BYTES {
                return Err(format!(
                    "copy-in exceeds the one-frame budget of {MAX_TRANSFER_TOTAL_BYTES} bytes"
                ));
            }
            out.push(TransferEntry {
                path: path_bytes.to_vec(),
                mode: if is_executable(&meta) { 0o755 } else { 0o644 },
                data,
            });
        } else {
            return Err(format!("unsupported source entry: {}", rel.display()));
        }
    }
    Ok(())
}
#[cfg(all(unix, not(target_os = "linux")))]
fn is_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}
#[cfg(not(unix))]
fn is_executable(_: &fs::Metadata) -> bool {
    false
}

// Consumed across the crate-root boundary from a non-exportable bin-crate
// module tree; `clippy::redundant_pub_crate` cannot model that use.
#[allow(clippy::redundant_pub_crate)]
#[cfg(not(target_os = "linux"))]
pub(super) fn copy_in(client: &HostClient, src: &Path) -> Result<(), String> {
    let entries = collect(src)?;
    client
        .copy_in(&entries, Duration::from_secs(300))
        .map_err(|e| e.to_string())
}
// Consumed across the crate-root boundary from a non-exportable bin-crate
// module tree; `clippy::redundant_pub_crate` cannot model that use.
#[allow(clippy::redundant_pub_crate)]
#[cfg(not(target_os = "linux"))]
pub(super) fn export<D: ByteStreamDialer>(
    client: &SerialRpcClient<D>,
    out: &Path,
) -> Result<(), String> {
    let entries = client
        .export_diff(Duration::from_secs(300))
        .map_err(|e| e.to_string())?;
    write_export(out, &entries)
}

fn write_export(out: &Path, entries: &[TransferEntry]) -> Result<(), String> {
    // Validate the WHOLE export before the destination is touched: a late
    // refusal (a too-long name, a hostile path) must leave any previous
    // file byte-identical (review §14).
    for entry in entries {
        validate_path(Path::new(
            std::str::from_utf8(&entry.path).map_err(|e| e.to_string())?,
        ))?;
        let name = std::str::from_utf8(&entry.path).map_err(|e| e.to_string())?;
        if name.len() > 100 {
            return Err(format!("ustar path too long: {name}"));
        }
    }
    // Publish through a same-directory temp file and an atomic rename.
    let (tmp, mut file) = loop {
        let unique = EXPORT_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = out.with_file_name(format!(
            ".vmicro-export-{}-{unique}.tmp",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(file) => break (tmp, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.to_string()),
        }
    };
    let result = (|| {
        for entry in entries {
            write_tar_entry(&mut file, entry)?;
        }
        file.write_all(&[0; 1024]).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    fs::rename(&tmp, out).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}
fn write_tar_entry<W: Write>(out: &mut W, entry: &TransferEntry) -> Result<(), String> {
    let name = std::str::from_utf8(&entry.path).map_err(|e| e.to_string())?;
    if name.len() > 100 {
        return Err(format!("ustar path too long: {name}"));
    }
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    octal(&mut h[100..108], u64::from(entry.mode));
    octal(&mut h[108..116], 0);
    octal(&mut h[116..124], 0);
    octal(&mut h[124..136], entry.data.len() as u64);
    octal(&mut h[136..148], 0);
    h[148..156].fill(b' ');
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
    octal(&mut h[148..156], sum);
    out.write_all(&h)
        .and_then(|()| out.write_all(&entry.data))
        .map_err(|e| e.to_string())?;
    let pad = (512 - entry.data.len() % 512) % 512;
    out.write_all(&vec![0; pad]).map_err(|e| e.to_string())
}
fn octal(field: &mut [u8], value: u64) {
    let text = format!("{:0width$o}\0", value, width = field.len() - 1);
    field.copy_from_slice(&text.as_bytes()[text.len() - field.len()..]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use micro_rpc::TransferEntry;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_dir() -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "vmicro-export-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    fn entry(path: &str, data: &[u8]) -> TransferEntry {
        TransferEntry {
            path: path.as_bytes().to_vec(),
            mode: 0o644,
            data: data.to_vec(),
        }
    }

    #[test]
    fn path_policy_rejects_unsafe_components() {
        assert!(validate_path(Path::new("../escape")).is_err());
        assert!(validate_path(Path::new("/absolute")).is_err());
        assert!(validate_path(Path::new(".secret")).is_err());
        assert!(validate_path(Path::new(".git/hooks/x")).is_err());
        assert!(validate_path(Path::new("src/main.rs")).is_ok());
    }

    #[test]
    fn export_tar_round_trips_entries_with_minimal_ustar_parser() {
        let dir = temp_dir();
        let out = dir.join("snapshot.tar");
        write_export(
            &out,
            &[
                entry("a.txt", b"alpha"),
                entry("nested/b.bin", &[0, 1, 255]),
            ],
        )
        .unwrap();
        let tar = fs::read(&out).unwrap();
        let mut offset = 0;
        let mut extracted = Vec::new();
        while offset + 512 <= tar.len() {
            let header = &tar[offset..offset + 512];
            if header.iter().all(|b| *b == 0) {
                break;
            }
            let name_end = header[..100].iter().position(|b| *b == 0).unwrap_or(100);
            let name = std::str::from_utf8(&header[..name_end]).unwrap().to_owned();
            let size_text = std::str::from_utf8(&header[124..136])
                .unwrap()
                .trim_matches('\0')
                .trim();
            let size = usize::from_str_radix(size_text, 8).unwrap();
            let start = offset + 512;
            extracted.push((name, tar[start..start + size].to_vec()));
            offset = start + size + (512 - size % 512) % 512;
        }
        assert_eq!(
            extracted,
            vec![
                ("a.txt".into(), b"alpha".to_vec()),
                ("nested/b.bin".into(), vec![0, 1, 255])
            ]
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn late_validation_failure_preserves_destination_and_removes_temp() {
        let dir = temp_dir();
        let out = dir.join("snapshot.tar");
        fs::write(&out, b"previous archive bytes").unwrap();
        let previous = fs::read(&out).unwrap();
        let err = write_export(
            &out,
            &[entry("valid.txt", b"ok"), entry(&"x".repeat(101), b"bad")],
        )
        .unwrap_err();
        assert!(err.contains("ustar path too long"));
        assert_eq!(fs::read(&out).unwrap(), previous);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn export_replaces_existing_destination_without_appending() {
        let dir = temp_dir();
        let out = dir.join("snapshot.tar");
        fs::write(&out, b"old content that must disappear").unwrap();
        write_export(&out, &[entry("new.txt", b"replacement")]).unwrap();
        let tar = fs::read(&out).unwrap();
        assert_eq!(&tar[512..523], b"replacement");
        assert_eq!(tar.len(), 2048);
        fs::remove_dir_all(dir).unwrap();
    }
}
