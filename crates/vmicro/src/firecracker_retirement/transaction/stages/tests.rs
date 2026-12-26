//! Real filesystem interruption and conservative recovery, without a provider.

use super::{HeldStages, paths};
use crate::firecracker_retirement::transaction::generation::{
    GenerationPlan, Links, Node, Origin, Root,
};
use crate::sha256_hex;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

struct Fixture {
    root: PathBuf,
    plan: GenerationPlan,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "vmicro-stages-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        private_dir(&root);
        for dir in [
            "jails",
            "state",
            "escrow",
            "ledger",
            "jails/first",
            "jails/second",
            "state/slot",
        ] {
            private_dir(&root.join(dir));
        }
        let workspace = root.join("state/workspace.ext4");
        let disk = root.join("state/slot/disk.json");
        private_file(&workspace, b"workspace");
        private_file(&disk, b"disk metadata");
        for name in ["first", "second"] {
            fs::hard_link(&workspace, root.join(format!("jails/{name}/workspace.img"))).unwrap();
        }
        private_file(
            &root.join("state/cache"),
            b"shared cache, not owned by this plan",
        );
        private_file(&root.join("jails/foreign"), b"unrelated instance");
        let roots = fixture_roots(&root, &workspace, &disk);
        let fixture = Self {
            root,
            plan: GenerationPlan {
                authority_sha256: "a".repeat(64),
                roots,
            },
        };
        let seal = fixture.root.join("sealed");
        private_file(&seal, b"");
        let bytes = fixture
            .with_stages(|stages| serde_json::to_vec(&stages.capture_seal().unwrap()).unwrap());
        let mut file = OpenOptions::new().write(true).open(&seal).unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
        fixture
    }

    fn with_stages<T>(&self, operation: impl FnOnce(&HeldStages<'_>) -> T) -> T {
        let open = |name| File::open(self.root.join(name)).unwrap();
        let parents = [open("jails"), open("jails"), open("state"), open("state")];
        operation(&HeldStages {
            plan: &self.plan,
            parents: &parents,
            sealed: &open("sealed"),
            escrow: &open("escrow"),
            ledger: &open("ledger"),
        })
    }

    fn contents(&self, name: &str) -> Vec<u8> {
        fs::read(self.root.join(name)).unwrap()
    }
}

fn fixture_roots(root: &Path, workspace: &Path, disk: &Path) -> Vec<Root> {
    let mut roots = ["first", "second"]
        .into_iter()
        .map(|leaf| {
            let base = root.join("jails").join(leaf);
            Root {
                leaf: leaf.into(),
                origin: Origin::Jail,
                nodes: vec![
                    node(
                        &base.join("workspace.img"),
                        &["workspace.img"],
                        Links::Workspace,
                        None,
                    ),
                    node(&base, &[], Links::Directory, None),
                ],
            }
        })
        .collect::<Vec<_>>();
    roots.push(Root {
        leaf: "slot".into(),
        origin: Origin::Slot,
        nodes: vec![
            node(disk, &["disk.json"], Links::Single, Some(b"disk metadata")),
            node(&root.join("state/slot"), &[], Links::Directory, None),
        ],
    });
    roots.push(Root {
        leaf: "workspace.ext4".into(),
        origin: Origin::Workspace,
        nodes: vec![node(workspace, &[], Links::Workspace, None)],
    });
    roots
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Only the private test fixture created by this test.
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn private_file(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn node(path: &Path, relative: &[&str], links: Links, bytes: Option<&[u8]>) -> Node {
    let file = File::open(path).unwrap();
    Node {
        relative: relative.iter().map(|part| (*part).to_owned()).collect(),
        properties: paths::properties(&file).unwrap(),
        rdev: file.metadata().unwrap().rdev(),
        links,
        sha256: bytes.map(sha256_hex),
    }
}

fn cut_at(expected: usize, current: usize) -> io::Result<()> {
    if current == expected {
        Err(io::Error::other(
            "fixture interrupted immediately after effect",
        ))
    } else {
        Ok(())
    }
}

#[test]
fn resumes_after_stage_and_unlink_with_fresh_handles() {
    let fixture = Fixture::new();
    let first = fixture
        .with_stages(|scope| scope.execute(|step| cut_at(0, step)))
        .unwrap_err();
    assert_eq!(
        first.to_string(),
        "fixture interrupted immediately after effect"
    );
    assert!(!fixture.root.join("jails/first").exists());
    assert!(fixture.root.join("escrow/root-0/workspace.img").exists());
    assert!(fixture.root.join("jails/second/workspace.img").exists());
    assert!(fixture.root.join("state/slot/disk.json").exists());
    let backing = fixture.root.join("state/workspace.ext4");
    assert_eq!(fs::metadata(&backing).unwrap().nlink(), 3);
    let first_unlink = fixture
        .with_stages(|scope| scope.execute(|step| cut_at(4, step)))
        .unwrap_err();
    assert_eq!(
        first_unlink.to_string(),
        "fixture interrupted immediately after effect"
    );
    assert!(!fixture.root.join("escrow/root-0/workspace.img").exists());
    assert_eq!(
        fs::metadata(fixture.root.join("escrow/root-3"))
            .unwrap()
            .nlink(),
        2
    );
    let tip = fixture
        .with_stages(|scope| scope.execute(|_| Ok(())))
        .unwrap();
    let repeated = fixture
        .with_stages(|scope| {
            scope.execute(|_| {
                Err(io::Error::other(
                    "completed transaction attempted another effect",
                ))
            })
        })
        .unwrap();
    assert_eq!(tip, repeated);
    assert_eq!(
        fs::read_dir(fixture.root.join("escrow")).unwrap().count(),
        0
    );
    assert_eq!(
        fixture.contents("state/cache"),
        b"shared cache, not owned by this plan"
    );
    assert_eq!(fixture.contents("jails/foreign"), b"unrelated instance");
}

#[test]
fn unknown_escrow_object_holds_without_any_more_effects() {
    let fixture = Fixture::new();
    assert!(
        fixture
            .with_stages(|scope| scope.execute(|step| cut_at(0, step)))
            .is_err()
    );
    private_file(&fixture.root.join("escrow/foreign"), b"not ours");
    let effects = std::cell::Cell::new(0);
    let refusal = fixture.with_stages(|scope| {
        scope.execute(|_| {
            effects.set(effects.get() + 1);
            Err(io::Error::other("unexpected effect"))
        })
    });
    assert!(refusal.is_err());
    assert_eq!(effects.get(), 0);
    assert_eq!(fixture.contents("escrow/foreign"), b"not ours");
    assert!(fixture.root.join("jails/second/workspace.img").exists());
    assert_eq!(
        fs::metadata(fixture.root.join("state/workspace.ext4"))
            .unwrap()
            .nlink(),
        3
    );
}
