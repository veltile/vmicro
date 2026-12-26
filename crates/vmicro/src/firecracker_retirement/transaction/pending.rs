//! Exact per-generation retirement; all roots staged before any unlink.

use super::{generation::GenerationPlan, paths, prepare, stages::HeldStages};
use crate::firecracker_launch_journal::{
    LaunchScope, ProofSeal, RetirementAnchor, RetirementInput, RetirementSource,
};
use crate::firecracker_retirement::RetirementLogWitness;
use crate::sha256_hex;
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
const PLAN_LIMIT: usize = 8 * 1024 * 1024;
const SCHEMA: &str = "veltile.dev/firecracker-purge-completion/v2";
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
    terminal_sha256: String,
    plan_sha256: String,
    proof: Vec<ProofSeal>,
    parents: Vec<Option<String>>,
    directory: paths::Identity,
}
impl Binding {
    fn matches(&self, e: &RetirementInput<'_>) -> bool {
        self.name == e.name
            && self.generation == e.generation
            && self.attempt_id.as_str() == e.attempt
            && self.owner_run_id == e.owner
            && self.disk_id == e.disk
    }
}
#[derive(Serialize)]
struct Completion {
    schema: String,
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
    terminal_sha256: String,
    plan_sha256: String,
    ledger_tip_sha256: String,
}
fn make_dir(parent: &File, leaf: &CStr) -> io::Result<File> {
    paths::leaf(leaf)?;
    // SAFETY: validated single leaf, held parent.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    parent.sync_all()?;
    Ok(paths::open_owned(parent, leaf, true)?.file)
}
fn single(parent: &File, leaf: &CStr, max: usize) -> io::Result<(File, Vec<u8>)> {
    let held = paths::open_owned(parent, leaf, false)?;
    if held.properties.mode & 0o7777 != 0o600 || held.file.metadata()?.nlink() != 1 {
        return Err(paths::invalid(
            "retirement record not private/single-linked",
        ));
    }
    let bytes = paths::bounded_bytes(&held.file, max)?;
    Ok((held.file, bytes))
}
fn write_once(parent: &File, leaf: &CStr, bytes: &[u8]) -> io::Result<File> {
    let mut held = paths::open_at(parent, leaf, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
    held.write_all(bytes)?;
    held.sync_all()?;
    parent.sync_all()?;
    let (named, raw) = single(parent, leaf, PLAN_LIMIT)?;
    if paths::properties(&held)? != paths::properties(&named)? || raw != bytes {
        return Err(paths::invalid("immutable retirement file readback differs"));
    }
    Ok(named)
}
fn canonical<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(paths::invalid)
}
fn decode<T: Serialize + for<'a> Deserialize<'a>>(raw: &[u8]) -> io::Result<T> {
    let value = serde_json::from_slice(raw).map_err(paths::invalid)?;
    if canonical(&value)? != raw {
        return Err(paths::invalid("noncanonical retirement record"));
    }
    Ok(value)
}
/// Full immutable retirement binding shape only; no authorization to retire.
pub(crate) fn sibling_purge_binding_shape(raw: &[u8]) -> io::Result<bool> {
    let binding: Binding = decode(raw)?;
    Ok(!binding.proof.is_empty()
        && binding.parents.len() >= 2
        && binding.terminal_sha256.len() == 64
        && binding.plan_sha256.len() == 64)
}

fn held_parents(root: &File, names: &[Option<String>]) -> io::Result<Vec<File>> {
    names
        .iter()
        .map(|name| match name {
            Some(name) => Ok(paths::open_owned(
                root,
                &CString::new(name.as_str()).map_err(paths::invalid)?,
                true,
            )?
            .file),
            None => root.try_clone(),
        })
        .collect()
}
fn pending_leaf(e: &RetirementInput<'_>) -> io::Result<CString> {
    if e.name.len() > 40
        || e.generation.len() != 32
        || !e
            .generation
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(paths::invalid("invalid retirement generation"));
    }
    CString::new(format!("{}.{}.firecracker-purge", e.name, e.generation)).map_err(paths::invalid)
}
const fn parts(i: paths::Identity) -> (u64, u64, u64) {
    (i.device, i.inode, i.mount)
}
fn verify_anchors(
    plan: &GenerationPlan,
    e: &RetirementInput<'_>,
    anchors: &[RetirementAnchor],
) -> io::Result<()> {
    let count = anchors.len();
    if count == 0 || plan.roots.len() != count + 2 {
        return Err(paths::invalid("retirement anchor count differs"));
    }
    let workspace = plan
        .roots
        .last()
        .ok_or_else(|| paths::invalid("workspace absent"))?;
    let slot = &plan.roots[count];
    if workspace.leaf != format!("workspace-{}-{}.ext4", e.name, e.generation)
        || slot.leaf != e.name
    {
        return Err(paths::invalid(
            "retirement plan escaped exact instance scope",
        ));
    }
    let mut required = std::collections::BTreeSet::from([
        vec![],
        vec!["attempts".to_owned()],
        vec!["disk.json".to_owned()],
    ]);
    for (anchor, root) in anchors.iter().zip(&plan.roots[..count]) {
        if root.leaf != crate::jail_short_id(&anchor.attempt)
            || parts(root.root_node()?.properties.identity) != anchor.jail
            || parts(workspace.root_node()?.properties.identity) != anchor.backing
        {
            return Err(paths::invalid(
                "retirement jail or backing differs from commit",
            ));
        }
        required.insert(vec!["attempts".into(), anchor.attempt.clone()]);
        for (leaf, sha) in [
            ("instance.json", &anchor.marker_sha256),
            ("provider.json", &anchor.manifest_sha256),
        ] {
            let relative = vec!["attempts".into(), anchor.attempt.clone(), leaf.into()];
            if !slot
                .nodes
                .iter()
                .any(|node| node.relative == relative && node.sha256.as_ref() == Some(sha))
            {
                return Err(paths::invalid("retirement marker differs from commit"));
            }
            required.insert(relative);
        }
    }
    if slot
        .nodes
        .iter()
        .map(|node| node.relative.clone())
        .collect::<std::collections::BTreeSet<_>>()
        != required
    {
        return Err(paths::invalid("unexpected engine slot inventory"));
    }
    Ok(())
}
fn initialize(
    scope: &LaunchScope<'_>,
    e: &RetirementInput<'_>,
    namespace: (&File, &File),
    leaf: &CStr,
    admission: ((u32, u32), Option<RetirementLogWitness>),
) -> io::Result<File> {
    let (owner, witness) = admission;
    let source = scope.retirement(e)?;
    let plan = prepare::plan_generation(e.name, &source, owner.0, owner.1)?;
    if let Some(exact) = witness {
        plan.require_terminal_output_witness(exact)?;
    }
    initialize_plan(scope, e, namespace, leaf, (source, &plan))
}
fn initialize_plan(
    scope: &LaunchScope<'_>,
    e: &RetirementInput<'_>,
    namespace: (&File, &File),
    leaf: &CStr,
    admission: (RetirementSource, &GenerationPlan),
) -> io::Result<File> {
    let (source, plan) = admission;
    let (root, locks) = namespace;
    let proof = scope.retirement_proofs(e)?;
    verify_anchors(plan, e, &scope.retirement_anchors(e)?)?;
    if !proof
        .last()
        .is_some_and(|seal| seal.matches_terminal(e, &source.terminal_sha256))
    {
        return Err(paths::invalid("retirement exact terminal changed"));
    }
    let mut parents: Vec<_> = source
        .jail_dirs
        .iter()
        .map(|(exec, _, _)| Some(exec.clone()))
        .collect();
    parents.extend([None, None]);
    let held_parents = held_parents(root, &parents)?;
    let directory = make_dir(locks, leaf)?;
    let binding = Binding {
        name: e.name.into(),
        generation: e.generation.into(),
        attempt_id: e.attempt.into(),
        owner_run_id: e.owner.into(),
        disk_id: e.disk.into(),
        terminal_sha256: source.terminal_sha256,
        plan_sha256: plan.digest()?,
        proof,
        parents,
        directory: paths::properties(&directory)?.identity,
    };
    write_once(&directory, c"plan.json", &canonical(plan)?)?;
    write_once(&directory, c"binding.json", &canonical(&binding)?)?;
    let escrow = make_dir(&directory, c"escrow")?;
    let ledger = make_dir(&directory, c"ledger")?;
    let stages = HeldStages {
        plan,
        parents: &held_parents,
        sealed: &directory,
        escrow: &escrow,
        ledger: &ledger,
    };
    write_once(
        &directory,
        c"scope.json",
        &canonical(&stages.capture_seal()?)?,
    )?;
    Ok(directory)
}
struct Pending<'a> {
    scope: &'a LaunchScope<'a>,
    expected: &'a RetirementInput<'a>,
    root: File,
    locks: File,
    directory: File,
    leaf: CString,
    plan: GenerationPlan,
    binding: Binding,
    parents: Vec<File>,
    sealed: File,
    escrow: File,
    ledger: File,
}
impl<'a> Pending<'a> {
    fn open(
        scope: &'a LaunchScope<'a>,
        expected: &'a RetirementInput<'a>,
        uid: u32,
        gid: u32,
    ) -> io::Result<Self> {
        Self::open_mode(scope, expected, Some((uid, gid)), None)
    }

    fn open_mode(
        scope: &'a LaunchScope<'a>,
        expected: &'a RetirementInput<'a>,
        owner: Option<(u32, u32)>,
        witness: Option<RetirementLogWitness>,
    ) -> io::Result<Self> {
        let (root, locks) = scope.retirement_namespaces()?;
        let leaf = pending_leaf(expected)?;
        let directory = match paths::optional(&locks, &leaf, true)? {
            Some(held) => held.file,
            None => initialize(
                scope,
                expected,
                (&root, &locks),
                &leaf,
                (
                    owner.ok_or_else(|| {
                        paths::invalid("HOLD: read-only retirement has no existing namespace")
                    })?,
                    witness,
                ),
            )?,
        };
        let plan: GenerationPlan = decode(&single(&directory, c"plan.json", PLAN_LIMIT)?.1)?;
        let binding: Binding = decode(&single(&directory, c"binding.json", PLAN_LIMIT)?.1)?;
        if !binding.matches(expected)
            || binding.plan_sha256 != plan.digest()?
            || binding.directory != paths::properties(&directory)?.identity
        {
            return Err(paths::invalid("retirement binding or plan differs"));
        }
        verify_anchors(&plan, expected, &scope.retirement_anchors(expected)?)?;
        if let Some(exact) = witness {
            plan.require_terminal_output_witness(exact)?;
        }
        if !binding
            .proof
            .last()
            .is_some_and(|seal| seal.matches_terminal(expected, &binding.terminal_sha256))
        {
            return Err(paths::invalid("terminal anchor differs"));
        }
        let parents = held_parents(&root, &binding.parents)?;
        let sealed = single(&directory, c"scope.json", 64 * 1024)?.0;
        let escrow = paths::open_owned(&directory, c"escrow", true)?.file;
        let ledger = paths::open_owned(&directory, c"ledger", true)?.file;
        let pending = Self {
            scope,
            expected,
            root,
            locks,
            directory,
            leaf,
            plan,
            binding,
            parents,
            sealed,
            escrow,
            ledger,
        };
        pending.verify()?;
        Ok(pending)
    }
    fn verify(&self) -> io::Result<()> {
        let (root, locks) = self.scope.retirement_namespaces()?;
        if paths::properties(&root)? != paths::properties(&self.root)?
            || paths::properties(&locks)? != paths::properties(&self.locks)?
            || self.binding.proof != self.scope.retirement_proofs(self.expected)?
        {
            return Err(paths::invalid("retirement history or root changed"));
        }
        let current = paths::open_owned(&locks, &self.leaf, true)?.file;
        if paths::properties(&current)?.identity != self.binding.directory {
            return Err(paths::invalid("retirement directory replaced"));
        }
        let mut required = std::collections::BTreeSet::from([
            b"binding.json".to_vec(),
            b"plan.json".to_vec(),
            b"scope.json".to_vec(),
            b"escrow".to_vec(),
            b"ledger".to_vec(),
        ]);
        if paths::optional(&current, c"completion.json", false)?.is_some() {
            required.insert(b"completion.json".to_vec());
        }
        if paths::names(&current, required.len())? != required {
            return Err(paths::invalid("unknown pending object"));
        }
        let parents = held_parents(&root, &self.binding.parents)?;
        if parents.len() != self.parents.len() {
            return Err(paths::invalid("retirement parent count changed"));
        }
        for (a, b) in parents.iter().zip(&self.parents) {
            if paths::properties(a)? != paths::properties(b)? {
                return Err(paths::invalid("source parent replaced"));
            }
        }
        if single(&current, c"binding.json", PLAN_LIMIT)?.1 != canonical(&self.binding)?
            || single(&current, c"plan.json", PLAN_LIMIT)?.1 != canonical(&self.plan)?
        {
            return Err(paths::invalid("retirement binding or plan changed"));
        }
        for (leaf, held) in [(c"escrow", &self.escrow), (c"ledger", &self.ledger)] {
            if paths::properties(&paths::open_owned(&current, leaf, true)?.file)?
                != paths::properties(held)?
            {
                return Err(paths::invalid("staged namespace replaced"));
            }
        }
        if paths::properties(&single(&current, c"scope.json", 64 * 1024)?.0)?
            != paths::properties(&self.sealed)?
        {
            return Err(paths::invalid("scope seal replaced"));
        }
        Ok(())
    }
    fn execute(&self, checkpoint: impl Fn(usize) -> io::Result<()>) -> io::Result<Vec<u8>> {
        self.execute_mode(checkpoint, true)
    }

    fn execute_mode(
        &self,
        checkpoint: impl Fn(usize) -> io::Result<()>,
        allow_publish: bool,
    ) -> io::Result<Vec<u8>> {
        let stages = HeldStages {
            plan: &self.plan,
            parents: &self.parents,
            sealed: &self.sealed,
            escrow: &self.escrow,
            ledger: &self.ledger,
        };
        let existing = paths::optional(&self.directory, c"completion.json", false)?;
        if !allow_publish && existing.is_none() {
            return Err(paths::invalid(
                "HOLD: completion missing on read-only status",
            ));
        }
        if existing.is_some() {
            let expected = self.plan.expectations()?;
            let records =
                super::ledger::read_prefix(&self.ledger, &self.binding.plan_sha256, &expected)?;
            if records.len() != expected.len() {
                return Err(paths::invalid("completion has incomplete ledger"));
            }
        }
        let tip = stages.execute_guarded(|| self.verify(), checkpoint)?;
        self.receipt(tip, existing.is_none() && allow_publish)
    }

    fn receipt(&self, tip: String, allow_publish: bool) -> io::Result<Vec<u8>> {
        let result = Completion {
            schema: SCHEMA.into(),
            name: self.binding.name.clone(),
            generation: self.binding.generation.clone(),
            attempt_id: self.binding.attempt_id.clone(),
            owner_run_id: self.binding.owner_run_id.clone(),
            disk_id: self.binding.disk_id.clone(),
            terminal_sha256: self.binding.terminal_sha256.clone(),
            plan_sha256: self.binding.plan_sha256.clone(),
            ledger_tip_sha256: tip,
        };
        let raw = canonical(&result)?;
        if allow_publish {
            write_once(&self.directory, c"completion.json", &raw)?;
        }
        self.verify()?;
        if single(&self.directory, c"completion.json", PLAN_LIMIT)?.1 != raw {
            return Err(paths::invalid("retirement completion differs"));
        }
        let mut response = serde_json::to_value(&result).map_err(paths::invalid)?;
        response["completion_sha256"] = sha256_hex(&raw).into();
        canonical(&response)
    }
}
/// Read completed retirement only if an exact persisted completion and
/// complete ledger exist. No directory creation or stage/delete on replay.
pub(crate) fn completed(
    scope: &LaunchScope<'_>,
    expected: &RetirementInput<'_>,
) -> io::Result<Option<Vec<u8>>> {
    let (_, locks) = scope.retirement_namespaces()?;
    let Some(directory) = paths::optional(&locks, &pending_leaf(expected)?, true)? else {
        return Ok(None);
    };
    if paths::optional(&directory.file, c"completion.json", false)?.is_none() {
        return Err(paths::invalid("HOLD: retirement pending"));
    }
    let pending = Pending::open_mode(scope, expected, None, None)?;
    let expected_count = pending.plan.expectations()?;
    let records = super::ledger::read_prefix(
        &pending.ledger,
        &pending.binding.plan_sha256,
        &expected_count,
    )?;
    if records.len() != expected_count.len() {
        return Err(paths::invalid("HOLD: completion ledger incomplete"));
    }
    if scope.historical_generation(expected)? {
        let stages = HeldStages {
            plan: &pending.plan,
            parents: &pending.parents,
            sealed: &pending.sealed,
            escrow: &pending.escrow,
            ledger: &pending.ledger,
        };
        pending.verify()?;
        stages.verify_scope(&stages.capture_seal()?)?;
        if !paths::names(&pending.escrow, 0)?.is_empty() {
            return Err(paths::invalid(
                "HOLD: historical retirement escrow not empty",
            ));
        }
        let tip = records
            .last()
            .ok_or_else(|| paths::invalid("missing historical ledger tip"))?;
        return pending.receipt(sha256_hex(tip), false).map(Some);
    }
    pending
        .execute_mode(
            |_| Err(paths::invalid("no retirement effects allowed in status")),
            false,
        )
        .map(Some)
}

pub(super) fn purge(
    scope: &LaunchScope<'_>,
    expected: &RetirementInput<'_>,
    uid: u32,
    gid: u32,
) -> io::Result<Vec<u8>> {
    Pending::open(scope, expected, uid, gid)?.execute(|_| Ok(()))
}

/// Used only by the independently verified private v3 operation worker.
pub(super) fn purge_with_output_witness(
    scope: &LaunchScope<'_>,
    expected: &RetirementInput<'_>,
    uid: u32,
    gid: u32,
    witness: RetirementLogWitness,
) -> io::Result<Vec<u8>> {
    Pending::open_mode(scope, expected, Some((uid, gid)), Some(witness))?.execute(|_| Ok(()))
}

#[cfg(test)]
fn fixture_plan(
    source: &RetirementSource,
    expected: &RetirementInput<'_>,
) -> io::Result<GenerationPlan> {
    use super::generation::{Links, Node, Origin, Root};
    use super::prepare::{capture_slot, slot_node};
    // Minimal fixture lacks real sockets/devices: production admission must refuse.
    assert!(prepare::plan_generation(expected.name, source, 0, 0).is_err());
    let mut roots = Vec::new();
    for (_, id, jail) in &source.jail_dirs {
        let root = paths::open_owned(jail, c"root", true)?.file;
        let workspace = paths::open_at(&root, c"workspace.img", libc::O_PATH)?;
        roots.push(Root {
            origin: Origin::Jail,
            leaf: id.clone(),
            nodes: vec![
                Node {
                    relative: vec!["root".into(), "workspace.img".into()],
                    properties: paths::properties(&workspace)?,
                    rdev: 0,
                    links: Links::Workspace,
                    sha256: None,
                },
                slot_node(&root, vec!["root".into()], true)?,
                slot_node(jail, vec![], true)?,
            ],
        });
    }
    roots.push(capture_slot(expected.name, source)?);
    roots.push(Root {
        origin: Origin::Workspace,
        leaf: source.workspace_leaf.clone(),
        nodes: vec![Node {
            relative: vec![],
            properties: paths::properties(&source.backing)?,
            rdev: 0,
            links: Links::Workspace,
            sha256: None,
        }],
    });
    Ok(GenerationPlan {
        authority_sha256: source.authority_sha256.clone(),
        roots,
    })
}

#[cfg(test)]
pub(crate) fn exercise_fixture(
    scope: &LaunchScope<'_>,
    expected: &RetirementInput<'_>,
) -> io::Result<Vec<u8>> {
    let source = scope.retirement(expected)?;
    let plan = fixture_plan(&source, expected)?;
    let (root, locks) = scope.retirement_namespaces()?;
    initialize_plan(
        scope,
        expected,
        (&root, &locks),
        &pending_leaf(expected)?,
        (source, &plan),
    )?;
    let pending = Pending::open(scope, expected, 0, 0)?;
    let mut wrong = pending.plan.clone();
    wrong.roots[0].leaf = "foreign".into();
    assert!(verify_anchors(&wrong, expected, &scope.retirement_anchors(expected)?).is_err());
    let interrupted = pending.execute(|n| {
        if n == 0 {
            Err(paths::invalid("fixture interrupted after stage"))
        } else {
            Ok(())
        }
    });
    assert_eq!(
        interrupted.unwrap_err().to_string(),
        "fixture interrupted after stage"
    );
    let count = pending.plan.roots.len();
    drop(pending);
    let pending = Pending::open(scope, expected, 0, 0)?;
    assert!(
        pending
            .execute(|n| if n == count {
                Err(paths::invalid("fixture interrupted after unlink"))
            } else {
                Ok(())
            })
            .is_err()
    );
    drop(pending);
    let pending = Pending::open(scope, expected, 0, 0)?;
    let result = pending.execute(|_| Ok(()))?;
    let replay = Pending::open(scope, expected, 0, 0)?
        .execute(|_| Err(paths::invalid("unexpected repeat effect")))?;
    assert_eq!(result, replay);
    let (_, raw) = single(&pending.directory, c"completion.json", PLAN_LIMIT)?;
    let response: serde_json::Value = serde_json::from_slice(&result).map_err(paths::invalid)?;
    assert_eq!(response["completion_sha256"], sha256_hex(&raw));
    assert!(paths::names(&pending.escrow, 0)?.is_empty());
    exercise_readonly_completion(&pending, &result)?;
    write_once(&pending.directory, c"foreign", b"retained")?;
    assert!(Pending::open(scope, expected, 0, 0).is_err());
    std::fs::remove_file(format!(
        "/proc/self/fd/{}/foreign",
        pending.directory.as_raw_fd()
    ))?;
    Ok(result)
}

#[cfg(test)]
fn exercise_readonly_completion(pending: &Pending<'_>, result: &[u8]) -> io::Result<()> {
    let readonly = completed(pending.scope, pending.expected)?
        .ok_or_else(|| paths::invalid("completed transaction missing on status"))?;
    assert_eq!(readonly, result);
    // Status must refuse a missing completion without re-creating it,
    // even with a full ledger. Move only the exact disposable test file.
    let source = format!(
        "/proc/self/fd/{}/completion.json",
        pending.directory.as_raw_fd()
    );
    let moved = format!(
        "/proc/self/fd/{}/fixture-completion.saved",
        pending.directory.as_raw_fd()
    );
    std::fs::rename(&source, &moved)?;
    assert!(completed(pending.scope, pending.expected).is_err());
    assert!(!std::path::Path::new(&source).exists());
    std::fs::rename(moved, source)?;
    Ok(())
}
