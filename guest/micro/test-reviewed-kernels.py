#!/usr/bin/env python3
"""Fail-closed kernel pin/producer regressions; no network or VM."""
import importlib.util
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

spec = importlib.util.spec_from_file_location("reviewed_kernels", Path(__file__).with_name("fetch-reviewed-kernels.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


def run(k):
    return {"id": k["run_id"], "workflow_id": k["workflow_id"], "path": k["workflow_path"],
            "name": "micro-kernel", "event": "workflow_dispatch", "head_sha": k["head_sha"],
            "head_branch": k["head_branch"], "run_attempt": k["run_attempt"], "status": "completed",
            "conclusion": "success", "repository": {"id": k["repository_id"]},
            "head_repository": {"id": k["repository_id"]}}


def artifact(k, a):
    return {"id": a["id"], "name": a["name"], "size_in_bytes": a["size"],
            "digest": "sha256:" + a["archive_sha256"], "expired": False, "workflow_run": {
                "id": k["run_id"], "head_sha": k["head_sha"], "head_branch": k["head_branch"],
                "repository_id": k["repository_id"], "head_repository_id": k["repository_id"]}}


def make_zip(arch="arm64", transform=lambda rows: rows):
    image_name = p.ARCHES[arch][0]
    image = bytearray(1024)
    if arch == "arm64":
        image[56:60] = b"ARMd"
    else:
        image[514:518] = b"HdrS"
    image, config = bytes(image), b"CONFIG_TEST=y\n"
    manifest = (p.sha(image) + "  " + image_name + "\n" + p.sha(config) + "  .config\n").encode()
    rows = [(image_name, image, stat.S_IFREG | 0o644), (".config", config, stat.S_IFREG | 0o644),
            ("SHA256SUMS", manifest, stat.S_IFREG | 0o644)]
    out = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # synthetic duplicate ZIP member
        with zipfile.ZipFile(out, "w") as z:
            for name, data, mode in transform(rows):
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = mode << 16
                z.writestr(entry, data)
    raw = out.getvalue()
    return raw, {"image": image_name, "image_size": len(image), "image_sha256": p.sha(image),
                 "config_size": len(config), "config_sha256": p.sha(config),
                 "archive_sha256": p.sha(raw), "size": len(raw)}


class Kernel(unittest.TestCase):
    def setUp(self):
        self.k = p.pins()

    def test_exact_run_and_artifacts(self):
        p.verify_run(run(self.k), self.k)
        rows = [artifact(self.k, item) for item in self.k["artifacts"].values()]
        p.verify_artifact_list({"total_count": 2, "artifacts": rows}, self.k)

    def test_old_or_wrong_run(self):
        for field, wrong in (("id", 1), ("workflow_id", 1), ("path", ".github/workflows/other.yml"),
                             ("head_sha", "d" * 40), ("head_branch", "other"), ("run_attempt", 2),
                             ("status", "in_progress"), ("conclusion", "failure"),
                             ("event", "push"), ("head_repository", {"id": 1})):
            r = run(self.k)
            r[field] = wrong
            with self.subTest(field=field), self.assertRaises(ValueError):
                p.verify_run(r, self.k)

    def test_old_or_foreign_artifact(self):
        item = self.k["artifacts"]["arm64"]
        for field, wrong in (("id", 123), ("name", "kernel-old"), ("size_in_bytes", 10),
                             ("expired", True), ("digest", None), ("workflow_run", {"id": 12})):
            row = artifact(self.k, item)
            row[field] = wrong
            with self.subTest(field=field), self.assertRaises(ValueError):
                p.verify_artifact(row, item, self.k)

    def test_missing_extra_duplicate(self):
        rows = [artifact(self.k, a) for a in self.k["artifacts"].values()]
        for bad in (rows[:1], rows + [rows[0]], [rows[1], rows[1]]):
            with self.assertRaises(ValueError):
                p.verify_artifact_list({"total_count": len(bad), "artifacts": bad}, self.k)

    def test_both_zip_architectures(self):
        for arch in p.ARCHES:
            raw, item = make_zip(arch)
            self.assertIn(item["image"], p.verify_kernel_zip(raw, item, arch))

    def test_raw_zip_hash_and_size(self):
        raw, item = make_zip()
        for bad in (dict(item, archive_sha256="d" * 64), dict(item, size=item["size"] + 1)):
            with self.assertRaises(ValueError):
                p.verify_kernel_zip(raw, bad, "arm64")

    def test_zip_wrong_members_and_symlink(self):
        for transform in (lambda r: r[:-1], lambda r: r + [("../escape", b"x", stat.S_IFREG | 0o644)],
                          lambda r: r + [r[0]], lambda r: [(r[0][0], b"link", stat.S_IFLNK | 0o777)] + r[1:],
                          lambda r: [(r[0][0], b"z" * len(r[0][1]), r[0][2])] + r[1:],
                          lambda r: r[:-1] + [(r[-1][0], b"x" * len(r[-1][1]), r[-1][2])]):
            raw, item = make_zip(transform=transform)
            with self.assertRaises(ValueError):
                p.verify_kernel_zip(raw, item, "arm64")

    def test_wrong_architecture(self):
        raw, item = make_zip("x86_64")
        with self.assertRaises(ValueError):
            p.verify_kernel_zip(raw, item, "arm64")

    def test_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            p.doc(b'{"id":1,"id":1}')


class Fetch(unittest.TestCase):
    def setUp(self):
        self.k = p.pins()
        self.archives = {}
        for arch, item in self.k["artifacts"].items():
            raw, pin = make_zip(arch)
            item.update(pin)
            self.archives[item["id"]] = raw
        self.rows = {"total_count": len(self.k["artifacts"]),
                     "artifacts": [artifact(self.k, item) for item in self.k["artifacts"].values()]}
        self.endpoints = []

    def metadata(self, endpoint):
        self.endpoints.append(endpoint)
        repo = "repos/" + self.k["repository"]
        start = f"{repo}/actions/runs/{self.k['run_id']}"
        if endpoint == start:
            return run(self.k)
        if endpoint == start + "/artifacts?per_page=100":
            return self.rows
        raise AssertionError("unreviewed metadata endpoint")

    def download(self, args, *, stdout, check, timeout):
        self.assertEqual(args[:4], ["gh", "api", "--method", "GET"])
        self.assertTrue(check)
        self.assertGreater(timeout, 0)
        self.endpoints.append(args[4])
        prefix = "repos/" + self.k["repository"] + "/actions/artifacts/"
        for identifier, raw in self.archives.items():
            if args[4] == f"{prefix}{identifier}/zip":
                stdout.write(raw)
                return subprocess.CompletedProcess(args, 0)
        raise AssertionError("unreviewed download endpoint")

    def test_fetch_both_exact_ids(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(p, "pins", return_value=self.k), \
                patch.object(p, "gh_api", side_effect=self.metadata), patch.object(p.subprocess, "run", side_effect=self.download):
            dst = Path(temporary) / "kernels"
            p.fetch_kernels(dst)
            self.assertEqual(len(self.endpoints), 4)
            for arch, item in self.k["artifacts"].items():
                self.assertEqual(p.sha((dst / arch / item["image"]).read_bytes()), item["image_sha256"])

    def test_second_archive_failure_has_no_output(self):
        self.archives[self.k["artifacts"]["x86_64"]["id"]] = b"bad"
        with tempfile.TemporaryDirectory() as temporary, patch.object(p, "pins", return_value=self.k), \
                patch.object(p, "gh_api", side_effect=self.metadata), patch.object(p.subprocess, "run", side_effect=self.download):
            dst = Path(temporary) / "kernels"
            with self.assertRaises(ValueError):
                p.fetch_kernels(dst)
            self.assertFalse(dst.exists())

    def test_stale_inventory_refuses_before_download(self):
        self.rows["artifacts"][0]["expired"] = True
        with tempfile.TemporaryDirectory() as temporary, patch.object(p, "pins", return_value=self.k), \
                patch.object(p, "gh_api", side_effect=self.metadata), patch.object(p.subprocess, "run", side_effect=self.download):
            dst = Path(temporary) / "kernels"
            with self.assertRaises(ValueError):
                p.fetch_kernels(dst)
            self.assertFalse(dst.exists())
            self.assertEqual(len(self.endpoints), 2)

    def test_existing_destination_refuses_before_lookup(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(p, "gh_api", side_effect=self.metadata):
            with self.assertRaises(ValueError):
                p.fetch_kernels(Path(temporary))
            self.assertEqual(self.endpoints, [])


class Workflow(unittest.TestCase):
    def test_pinned_workflow_and_image_pins(self):
        k = p.pins()
        workflow = (p.HERE.parent.parent / ".github/workflows/image.yml").read_text()
        self.assertNotIn("gh run list", workflow)
        self.assertNotIn("actions/download-artifact", workflow)
        # A reviewed manual dispatch replaces the old automatic kernel-run trigger.
        # Keep kernel provenance independent of image workflow dispatch.
        triggers = workflow.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(re.findall(r"^  (\w+):", triggers, re.MULTILINE), ["workflow_dispatch"])
        self.assertNotIn("github.event.workflow_run", workflow)
        self.assertIn("ref: ${{ inputs.source_sha }}", workflow)
        for name, field in (("EXPECTED_REF", "ref"), ("EXPECTED_SHA", "source_sha"),
                            ("EXPECTED_TREE", "source_tree"), ("BUILD_LANE", "lane")):
            self.assertIn(f"{name}: ${{{{ inputs.{field} }}}}", workflow)
        gate = self.step_script(workflow, "Require exact reviewed workflow source")
        checkout = self.step_script(workflow, "Verify checkout and install pinned Rust toolchain")
        self.assertLess(workflow.index("name: Require exact reviewed workflow source"),
                        workflow.index("uses: actions/checkout@"))
        self.assertLess(workflow.index("name: Verify checkout and install pinned Rust toolchain"),
                        workflow.index("name: Test reviewed kernel input verification"))
        self.check_dispatch_gate(gate)
        self.check_checkout_gate(checkout)
        for arch, item in k["artifacts"].items():
            self.assertIn(f'KERNEL_IMAGE_SHA256_{arch.upper()}: "{item["image_sha256"]}"', workflow)
        self.assertIn("python3 -B guest/micro/test-reviewed-kernels.py", workflow)
        self.assertLess(workflow.index("fetch-reviewed-kernels.py --out kernels"),
                        workflow.index("name: Build guest images"))
        checks = list(re.finditer(r"^          verify_kernel (arm64|x86_64) ", workflow, re.MULTILINE))
        self.assertEqual(len(checks), 2)
        self.assertLess(checks[-1].start(), workflow.index("sudo --preserve-env"))

    @staticmethod
    def step_script(workflow, name):
        match = re.search(r"^      - name: " + re.escape(name) +
                          r"\n        run: \|\n((?:          .*\n)+)", workflow, re.MULTILINE)
        if match is None:
            raise AssertionError(f"missing executable workflow step: {name}")
        return "\n".join(line[10:] for line in match[1].splitlines())

    def check_dispatch_gate(self, gate):
        source, tree = "1" * 40, "2" * 40
        ref = "refs/heads/qualification/test"
        env = dict(os.environ, GITHUB_REPOSITORY="veltile/vmicro",
                   GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF=ref,
                   GITHUB_REF_TYPE="branch", GITHUB_SHA=source,
                   GITHUB_REF_PROTECTED="false", EXPECTED_REF=ref, EXPECTED_SHA=source,
                   EXPECTED_TREE=tree, BUILD_LANE="qualification")
        for changes, expected in (
            ({}, 0),
            ({"GITHUB_REPOSITORY": "foreign/repo"}, 2),
            ({"GITHUB_EVENT_NAME": "workflow_run"}, 2),
            ({"GITHUB_EVENT_NAME": "push"}, 2),
            ({"GITHUB_REF": "refs/heads/stale"}, 2),
            ({"GITHUB_REF_TYPE": "tag"}, 2),
            ({"GITHUB_SHA": "3" * 40}, 2),
            ({"EXPECTED_SHA": "0" * 40, "GITHUB_SHA": "0" * 40}, 2),
            ({"EXPECTED_TREE": "0" * 40}, 2),
            ({"EXPECTED_TREE": "bad"}, 2),
            ({"BUILD_LANE": "unknown"}, 2),
            ({"BUILD_LANE": "protected-candidate", "GITHUB_REF_PROTECTED": "true"}, 2),
            ({"BUILD_LANE": "protected-candidate", "EXPECTED_REF": "refs/heads/main",
              "GITHUB_REF": "refs/heads/main"}, 2),
            ({"BUILD_LANE": "protected-candidate", "EXPECTED_REF": "refs/heads/main",
              "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true"}, 0),
        ):
            with self.subTest(dispatch=changes):
                actual = subprocess.run(["bash", "-c", gate], env=dict(env, **changes),
                                        capture_output=True, timeout=5)
                self.assertEqual(actual.returncode, expected, actual.stderr.decode())

    def check_checkout_gate(self, checkout):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo, bin_dir = root / "repo", root / "bin"
            repo.mkdir()
            bin_dir.mkdir()
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            clean_env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")

            def git(*argv):
                return subprocess.check_output(
                    ["git", "-c", "init.templateDir=", "-c", "core.hooksPath=/dev/null",
                     "-c", "commit.gpgSign=false", *argv], cwd=repo, env=clean_env,
                    timeout=5, stderr=subprocess.STDOUT).decode().strip()
            git("init", "-q")
            (repo / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.100.1"\n')
            git("add", "rust-toolchain.toml")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "-qm", "fixture")
            source, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
            marker = root / "tool-calls"
            # Run the exact checkout step. Only network/toolchain effects are fixture stubs.
            for name in ("rustup", "cargo"):
                tool = bin_dir / name
                tool.write_text('#!/bin/sh\nprintf "%s\\n" "$0 $*" >> "$TOOL_CALLS"\n')
                tool.chmod(0o700)
            env = dict(clean_env, PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
                       EXPECTED_SHA=source, EXPECTED_TREE=tree, TOOL_CALLS=str(marker))
            for changes, dirty, ready in (({}, False, True),
                                          ({"EXPECTED_SHA": "3" * 40}, False, False),
                                          ({"EXPECTED_TREE": "4" * 40}, False, False),
                                          ({}, True, False)):
                with self.subTest(checkout=changes, dirty=dirty):
                    if marker.exists():
                        marker.unlink()
                    if dirty:
                        (repo / "foreign").write_text("unexpected")
                    actual = subprocess.run(["bash", "-c", checkout], env=dict(env, **changes),
                                            cwd=repo, capture_output=True, timeout=5)
                    if ready:
                        self.assertEqual(actual.returncode, 0, actual.stderr.decode())
                        self.assertEqual(marker.read_text().splitlines(), [
                            f"{bin_dir / 'rustup'} toolchain install 1.100.1 --profile minimal --target aarch64-unknown-linux-musl --target x86_64-unknown-linux-musl",
                            f"{bin_dir / 'cargo'} +1.100.1 fetch --locked"])
                    else:
                        self.assertNotEqual(actual.returncode, 0)
                        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
