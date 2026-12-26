//! Derive a closed plan from held, independently authenticated sources.

use super::generation::GenerationPlan;
use super::generation::Links;
use super::generation::Node;
use super::generation::Origin;
use super::generation::Root;
use super::paths;
use super::paths::invalid;
use super::plan::capture_jail_inventory;
use crate::firecracker_launch_journal::RetirementSource;
use crate::sha256_hex;
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;

pub(super) fn plan_generation(
    slot_name: &str,
    source: &RetirementSource,
    uid: u32,
    gid: u32,
) -> io::Result<GenerationPlan> {
    let root = paths::properties(&source.root)?.identity;
    let mut roots = Vec::with_capacity(source.jail_dirs.len() + 2);
    for (_, leaf, jail) in &source.jail_dirs {
        if !paths::properties(jail)?.identity.same_mount(root) {
            return Err(invalid("retained jail crossed state mount"));
        }
        let held = capture_jail_inventory(jail, uid, gid, &source.backing)?;
        held.verify_current()?;
        roots.push(held.record().historical_root(&held, leaf.clone())?);
    }
    let slot = capture_slot(slot_name, source)?;
    let workspace_props = paths::properties(&source.backing)?;
    let metadata = source.backing.metadata()?;
    if !workspace_props.identity.same_mount(root)
        || !metadata.is_file()
        || metadata.nlink() != source.jail_dirs.len() as u64 + 1
    {
        return Err(invalid("workspace backing alias count or identity invalid"));
    }
    roots.push(slot);
    roots.push(Root {
        origin: Origin::Workspace,
        leaf: source.workspace_leaf.clone(),
        nodes: vec![Node {
            relative: Vec::new(),
            properties: workspace_props,
            rdev: metadata.rdev(),
            links: Links::Workspace,
            sha256: None,
        }],
    });
    let plan = GenerationPlan {
        authority_sha256: source.authority_sha256.clone(),
        roots,
    };
    plan.verify()?;
    Ok(plan)
}

pub(super) fn capture_slot(name: &str, source: &RetirementSource) -> io::Result<Root> {
    let held = &source.slot;
    let attempts = paths::open_owned(held, c"attempts", true)?;
    let names = source
        .attempt_ids
        .iter()
        .map(|id| id.as_bytes().to_vec())
        .collect::<BTreeSet<_>>();
    if paths::names(held, 2)? != BTreeSet::from([b"attempts".to_vec(), b"disk.json".to_vec()])
        || paths::names(&attempts.file, names.len())? != names
    {
        return Err(invalid("foreign child in engine slot or attempt storage"));
    }
    let mut nodes = Vec::new();
    for name in &source.attempt_ids {
        let directory = CString::new(name.as_str()).map_err(invalid)?;
        let held_attempt = paths::open_owned(&attempts.file, &directory, true)?;
        if paths::names(&held_attempt.file, 2)?
            != BTreeSet::from([b"instance.json".to_vec(), b"provider.json".to_vec()])
        {
            return Err(invalid("foreign child in engine attempt"));
        }
        for file in [c"instance.json", c"provider.json"] {
            let leaf = file.to_str().map_err(invalid)?.into();
            let child = paths::open_owned(&held_attempt.file, file, false)?;
            nodes.push(slot_node(
                &child.file,
                vec!["attempts".into(), name.clone(), leaf],
                false,
            )?);
        }
        nodes.push(slot_node(
            &held_attempt.file,
            vec!["attempts".into(), name.clone()],
            true,
        )?);
    }
    let disk = paths::open_owned(held, c"disk.json", false)?;
    nodes.push(slot_node(&disk.file, vec!["disk.json".into()], false)?);
    nodes.push(slot_node(&attempts.file, vec!["attempts".into()], true)?);
    nodes.push(slot_node(held, Vec::new(), true)?);
    nodes.sort_by(|a, b| {
        b.relative
            .len()
            .cmp(&a.relative.len())
            .then_with(|| a.relative.cmp(&b.relative))
    });
    Ok(Root {
        origin: Origin::Slot,
        leaf: name.into(),
        nodes,
    })
}

pub(super) fn slot_node(file: &File, relative: Vec<String>, directory: bool) -> io::Result<Node> {
    let properties = paths::properties(file)?;
    paths::owned(properties, directory)?;
    paths::no_acl(file, directory)?;
    let links = if directory {
        Links::Directory
    } else {
        Links::Single
    };
    let sha256 = if directory {
        None
    } else {
        let metadata = file.metadata()?;
        if metadata.nlink() != 1 {
            return Err(invalid("engine metadata has additional aliases"));
        }
        Some(sha256_hex(&paths::bounded_bytes(file, 64 * 1024)?))
    };
    Ok(Node {
        relative,
        properties,
        rdev: 0,
        links,
        sha256,
    })
}
