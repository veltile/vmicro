#!/usr/bin/env python3
"""Rootless small-byte custody fixtures; no image build or mount."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("reviewed_output", Path(__file__).with_name("reviewed-image-output.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class Custody(unittest.TestCase):
    def test_invalid_ancestors_never_create(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            link = root / "alias"
            link.symlink_to(root, target_is_directory=True)
            for path in ("relative", str(root / "../foreign"), str(link / "output"), str(root / "output")):
                with self.assertRaises((OSError, ValueError)):
                    p.reserve(path)
            self.assertFalse((root / "output").exists())

    def test_publish_uses_exclusive_leaves_and_manifest_last(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, output = root / "source", root / "output"
            source.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            # BSD directory creation can inherit the parent group rather
            # than the caller's effective group; observe fixture ownership.
            owner = (source.stat().st_uid, source.stat().st_gid)
            self.assertEqual((output.stat().st_uid, output.stat().st_gid), owner)
            for name in p.FILES:
                (source / name).write_text(name)
            sd = os.open(source, p.DIR_FLAGS)
            od = os.open(output, p.DIR_FLAGS)
            try:
                (output / "vmlinux").write_text("foreign")
                with self.assertRaises(ValueError):
                    p.publish_files(od, sd, owner)
                self.assertEqual((output / "vmlinux").read_text(), "foreign")
                self.assertFalse((output / "manifest").exists())
                (output / "vmlinux").unlink()
                p.publish_files(od, sd, owner)
                for name in p.FILES:
                    self.assertEqual((output / name).read_text(), name)
            finally:
                os.close(od)
                os.close(sd)

    def test_raced_destination_never_overwrites(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, output = root / "source", root / "output"
            source.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            owner = (source.stat().st_uid, source.stat().st_gid)
            for name in p.FILES:
                (source / name).write_text(name)
            sd = os.open(source, p.DIR_FLAGS)
            od = os.open(output, p.DIR_FLAGS)
            try:
                original = os.listdir

                def raced(fd):
                    before = original(fd)
                    (output / "vmlinux").write_text("foreign after the empty check")
                    return before

                with patch.object(p.os, "listdir", side_effect=raced):
                    with self.assertRaises(FileExistsError):
                        p.publish_files(od, sd, owner)
                self.assertEqual((output / "vmlinux").read_text(), "foreign after the empty check")
                self.assertFalse((output / "manifest").exists())
            finally:
                os.close(od)
                os.close(sd)

    def test_source_refusal_leaves_no_final_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, output = root / "source", root / "output"
            source.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            owner = (source.stat().st_uid, source.stat().st_gid)
            self.assertEqual((output.stat().st_uid, output.stat().st_gid), owner)
            (source / "vmlinux").write_text("kernel")
            (source / "rootfs.ext4").symlink_to(source / "vmlinux")
            (source / "manifest").write_text("complete")
            sd = os.open(source, p.DIR_FLAGS)
            od = os.open(output, p.DIR_FLAGS)
            try:
                with self.assertRaises(OSError):
                    p.publish_files(od, sd, owner)
                self.assertEqual((output / "vmlinux").read_text(), "kernel")
                self.assertFalse((output / "manifest").exists())
            finally:
                os.close(od)
                os.close(sd)


if __name__ == "__main__":
    unittest.main(verbosity=2)
