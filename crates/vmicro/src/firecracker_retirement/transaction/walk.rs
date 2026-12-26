//! Exact descriptor-relative traversal and unlink of planned entries only.
use super::generation::{Links, Node};
use super::paths::{self, invalid};
use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::time::{Duration, Instant};

pub(super) fn optional(parent: &File, leaf: &CStr) -> io::Result<Option<File>> {
    paths::leaf(leaf)?;
    match paths::open_at(parent, leaf, libc::O_PATH) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn readable(file: &File, directory: bool) -> io::Result<File> {
    let flags = libc::O_NONBLOCK | libc::O_CLOEXEC | if directory { libc::O_DIRECTORY } else { 0 };
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    if paths::properties(file)? != paths::properties(&opened)? {
        return Err(invalid("held path changed during open"));
    }
    Ok(opened)
}

fn check_metadata(file: &File, node: &Node) -> io::Result<()> {
    let meta = file.metadata()?;
    if paths::properties(file)? != node.properties
        || meta.rdev() != node.rdev
        || (node.links == Links::Single && meta.nlink() != 1)
        || (matches!(node.links, Links::Pinned | Links::Workspace) && meta.nlink() == 0)
    {
        return Err(invalid("cleanup entry identity/type/link changed"));
    }
    super::plan::require_held_acl_absent(file, node.links == Links::Directory)
}

fn check_bytes(file: &File, node: &Node, deadline: Instant) -> io::Result<()> {
    let Some(expected) = &node.sha256 else {
        return Ok(());
    };
    let mut input = readable(file, false)?;
    let before = input.metadata()?;
    let cap = match node.relative.as_slice() {
        [leaf] if leaf == "jailer.log" => 32 * 1024 * 1024,
        [leaf] if leaf == "jailer.log.audit.json" => 1024,
        _ => 64 * 1024 * 1024 * 1024,
    };
    if !before.is_file() || before.len() > cap {
        return Err(invalid("cleanup byte bound or type"));
    }
    let mut hash = crate::Sha256State::new();
    let mut total = 0_u64;
    let mut buffer = vec![0; 64 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err(invalid("cleanup content proof deadline"));
        }
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > before.len() {
            return Err(invalid("cleanup file grew"));
        }
        hash.update(&buffer[..count]);
    }
    let after = input.metadata()?;
    if total != before.len()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || hash.finish_hex() != *expected
    {
        return Err(invalid("cleanup exact content differs"));
    }
    Ok(())
}

/// Validate complete expected names and object identity, with at most
/// the single pending delete permitted absent after its durable intent.
pub(super) fn verify_tree(root: &File, remaining: &[(&Node, bool)]) -> io::Result<()> {
    let first = remaining
        .iter()
        .find(|(node, _)| node.relative.is_empty())
        .ok_or_else(|| invalid("missing subtree root"))?;
    verify_children(root, first.0, remaining, None)
}

fn verify_children(
    file: &File,
    node: &Node,
    remaining: &[(&Node, bool)],
    deadline: Option<Instant>,
) -> io::Result<()> {
    check_metadata(file, node)?;
    if let Some(deadline) = deadline {
        check_bytes(file, node, deadline)?;
    }
    if node.links != Links::Directory {
        return Ok(());
    }
    let children = remaining
        .iter()
        .filter(|(child, _)| {
            child.relative.len() == node.relative.len() + 1
                && child.relative.starts_with(&node.relative)
        })
        .collect::<Vec<_>>();
    let mut expected = std::collections::BTreeSet::new();
    for &&(child, maybe_absent) in &children {
        let leaf = child
            .relative
            .last()
            .ok_or_else(|| invalid("missing planned leaf"))?;
        let leaf = CString::new(leaf.as_str()).map_err(invalid)?;
        if let Some(held) = optional(file, &leaf)? {
            expected.insert(leaf.as_bytes().to_vec());
            verify_children(&held, child, remaining, deadline)?;
        } else if !maybe_absent {
            return Err(invalid("planned child missing before own delete intent"));
        }
    }
    if paths::names(file, expected.len())? != expected {
        return Err(invalid("unknown child in staged generation subtree"));
    }
    Ok(())
}

pub(super) fn verify_bytes(root: &File, nodes: &[Node], deadline: Instant) -> io::Result<()> {
    let items = nodes.iter().map(|node| (node, false)).collect::<Vec<_>>();
    let first = nodes
        .last()
        .ok_or_else(|| invalid("empty staged subtree"))?;
    verify_children(root, first, &items, Some(deadline))
}

pub(super) fn target_absent(
    escrow: &File,
    root_name: &CStr,
    nodes: &[Node],
    target: &Node,
) -> io::Result<bool> {
    let (parent, leaf) = locate_parent(escrow, root_name, nodes, target)?;
    Ok(optional(&parent, &leaf)?.is_none())
}

pub(super) fn delete_exact(
    escrow: &File,
    root_name: &CStr,
    nodes: &[Node],
    target: &Node,
    workspace_links: u64,
) -> io::Result<()> {
    let (parent, leaf) = locate_parent(escrow, root_name, nodes, target)?;
    if let Some(file) = optional(&parent, &leaf)? {
        check_metadata(&file, target)?;
        check_bytes(&file, target, Instant::now() + Duration::from_secs(4))?;
        if target.links == Links::Workspace && file.metadata()?.nlink() != workspace_links {
            return Err(invalid("retirement workspace link count changed"));
        }
        let flags = if target.links == Links::Directory {
            if !paths::names(&file, 0)?.is_empty() {
                return Err(invalid("nonempty planned directory"));
            }
            libc::AT_REMOVEDIR
        } else {
            0
        };
        // SAFETY: exact held parent, validated single-component leaf and
        // checked identity/type. No recursive traversal or special open.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), flags) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if target.links == Links::Workspace
            && file.metadata()?.nlink() != workspace_links.saturating_sub(1)
        {
            return Err(invalid("workspace decrement differs; preserve ledger"));
        }
    }
    parent.sync_all()?;
    if optional(&parent, &leaf)?.is_some() {
        return Err(invalid("deleted name reappeared"));
    }
    Ok(())
}

fn locate_parent(
    escrow: &File,
    root_name: &CStr,
    nodes: &[Node],
    target: &Node,
) -> io::Result<(File, CString)> {
    if target.relative.is_empty() {
        return Ok((
            escrow.try_clone()?,
            CString::new(root_name.to_bytes()).map_err(invalid)?,
        ));
    }
    let root = optional(escrow, root_name)?
        .ok_or_else(|| invalid("staged root absent before child delete"))?;
    let root_plan = nodes
        .last()
        .ok_or_else(|| invalid("missing planned root"))?;
    check_metadata(&root, root_plan)?;
    let mut parent = readable(&root, true)?;
    for (index, part) in target.relative[..target.relative.len() - 1]
        .iter()
        .enumerate()
    {
        let leaf = CString::new(part.as_str()).map_err(invalid)?;
        let file = optional(&parent, &leaf)?.ok_or_else(|| invalid("planned parent absent"))?;
        let parent_plan = nodes
            .iter()
            .find(|n| n.relative == target.relative[..=index] && n.links == Links::Directory)
            .ok_or_else(|| invalid("unbound cleanup parent"))?;
        check_metadata(&file, parent_plan)?;
        parent = readable(&file, true)?;
    }
    let leaf = target
        .relative
        .last()
        .ok_or_else(|| invalid("missing target leaf"))?;
    Ok((parent, CString::new(leaf.as_str()).map_err(invalid)?))
}
