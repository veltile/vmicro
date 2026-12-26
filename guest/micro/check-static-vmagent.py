#!/usr/bin/env python3
"""Verify the exact regular, static ELF64 guest agent bytes without executing them."""
import argparse
import hashlib
import os
import stat
import struct
import sys

MAX_AGENT = 128 * 1024 * 1024
MACHINES = {"arm64": 183, "x86_64": 62}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def verify_elf(data, arch):
    require(len(data) >= 64 and data[:4] == b"\x7fELF", "invalid ELF header")
    require(data[4:7] == b"\x02\x01\x01", "required ELF64 little-endian v1")
    kind, machine, version, entry, phoff, _, _, ehsize, phentsize, phnum, *_ = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    require(kind in (2, 3) and machine == MACHINES[arch] and version == 1,
            "required executable or PIE of the selected machine")
    require(ehsize == 64 and phentsize == 56 and 0 < phnum <= 1024 and phoff >= ehsize
            and phoff + phentsize * phnum <= len(data), "invalid program header table")
    executable_entry = False
    for i in range(phnum):
        segment, flags, offset, vaddr, _, filesz, memsz, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
        require(offset + filesz <= len(data), "segment is outside the file")
        require(segment != 3, "PT_INTERP is forbidden")
        if segment == 1:
            require(filesz <= memsz, "invalid PT_LOAD size")
            executable_entry |= bool(flags & 1 and filesz and entry and vaddr <= entry < vaddr + filesz)
        if segment == 2:
            require(filesz >= 16 and filesz % 16 == 0, "invalid PT_DYNAMIC table")
            tags = [tag for tag, _ in struct.iter_unpack("<qQ", data[offset:offset + filesz])]
            require(0 in tags, "unterminated PT_DYNAMIC table")
            require(1 not in tags, "DT_NEEDED is forbidden")
    require(executable_entry, "ELF entry is not in a file-backed executable PT_LOAD")


def identity(meta):
    return (meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)


def static_digest(path, arch, expected=None):
    before = os.lstat(path)
    require(stat.S_ISREG(before.st_mode) and before.st_mode & 0o111 and 0 < before.st_size <= MAX_AGENT,
            "expected regular executable agent")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as held:
        initial = os.fstat(held.fileno())
        require(identity(initial) == identity(before), "guest agent was replaced")
        data = held.read(MAX_AGENT + 1)
        require(len(data) == initial.st_size and identity(initial) == identity(os.fstat(held.fileno())),
                "guest agent changed during verification")
    require(identity(initial) == identity(os.lstat(path)), "guest agent path changed")
    verify_elf(data, arch)
    actual = hashlib.sha256(data).hexdigest()
    if expected:
        require(len(expected) == 64 and actual == expected.lower(), "guest agent SHA-256 mismatch")
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", required=True)
    parser.add_argument("--arch", choices=MACHINES, required=True)
    parser.add_argument("--sha256", default="")
    args = parser.parse_args()
    try:
        print(static_digest(args.file, args.arch, args.sha256))
    except (OSError, ValueError, struct.error) as error:
        print(f"Guest agent refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
