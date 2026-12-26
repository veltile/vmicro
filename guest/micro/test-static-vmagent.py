#!/usr/bin/env python3
"""Synthetic ARM ELF verifier regressions; no binary is executed or built."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("guest_elf", Path(__file__).with_name("check-static-vmagent.py"))
elf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf)


def sample(kind=2, flags=5, segment=1, entry=0x4000a0):
    data = bytearray(192)
    data[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, kind, 183, 1, entry, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", data, 64, segment, flags, 0, 0x400000, 0, len(data), len(data), 4096)
    return data


class StaticAgent(unittest.TestCase):
    def check(self, data, accepted):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fixture"
            path.write_bytes(data)
            path.chmod(0o700)
            pin = hashlib.sha256(data).hexdigest()
            if accepted:
                self.assertEqual(elf.static_digest(path, "arm64", pin), pin)
                with self.assertRaises(ValueError):
                    elf.static_digest(path, "arm64", "0" * 64)
            else:
                # The provided hash matches the inert malformed fixture.
                # Shape, not merely content digest, must reject it.
                with self.assertRaises(ValueError):
                    elf.static_digest(path, "arm64", pin)

    def test_executable_and_pie_shape(self):
        self.check(sample(), True)
        self.check(sample(kind=3), True)

    def test_invalid_class_endianness_version(self):
        for offset, value in ((4, 1), (5, 2), (6, 0)):
            with self.subTest(offset=offset):
                data = sample()
                data[offset] = value
                self.check(data, False)

    def test_elf_type_and_executable_load(self):
        for data in (sample(kind=1), sample(flags=4), sample(segment=0), sample(entry=0x500000), sample(segment=3)):
            self.check(data, False)

    def test_static_dynamic_table_rejects_needed(self):
        data = sample()
        struct.pack_into("<H", data, 56, 2)
        struct.pack_into("<IIQQQQQQ", data, 120, 2, 4, 176, 0x4000b0, 0, 16, 16, 8)
        struct.pack_into("<qQ", data, 176, 1, 0)
        self.check(data, False)
        # A static PIE dynamic table has no external dependency and is terminated.
        struct.pack_into("<qQ", data, 176, 0, 0)
        self.check(data, True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
