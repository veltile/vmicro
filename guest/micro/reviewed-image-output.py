#!/usr/bin/env python3
"""Reserve and publish a fresh private, root-owned reviewed image output.

This is a controlled build-directory custody check, not an isolation claim
against a competing administrator/root process or hostile mount namespace.
"""
import argparse
import os
import shutil
import stat
import sys

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILES = ("vmlinux", "rootfs.ext4", "manifest")  # publish the manifest last


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(meta):
    return f"{meta.st_dev}:{meta.st_ino}"


def directory_ok(meta, owner, private=False):
    return (stat.S_ISDIR(meta.st_mode) and (meta.st_uid, meta.st_gid) == owner
            and (stat.S_IMODE(meta.st_mode) == 0o700 if private else not meta.st_mode & 0o022))


def controlled_parent(path):
    require(os.path.isabs(path) and os.path.normpath(path) == path and path != "/",
            "reviewed output must be an exact absolute non-root path")
    parts = path.split("/")[1:]
    fd = os.open("/", DIR_FLAGS)
    try:
        require(directory_ok(os.fstat(fd), (0, 0)), "uncontrolled root ancestor")
        for part in parts[:-1]:
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            require(directory_ok(os.fstat(fd), (0, 0)), "uncontrolled output ancestor")
        require(directory_ok(os.fstat(fd), (0, 0), private=True), "output parent must be private root-owned mode 0700")
        return fd, parts[-1]
    except BaseException:
        os.close(fd)
        raise


def reserve(path):
    parent, leaf = controlled_parent(path)
    try:
        os.mkdir(leaf, 0o700, dir_fd=parent)  # existing leaf is never adopted
        output = os.open(leaf, DIR_FLAGS, dir_fd=parent)
        try:
            require(directory_ok(os.fstat(output), (0, 0), private=True), "uncontrolled new image output")
            os.fsync(parent)
            return identity(os.fstat(output))
        finally:
            os.close(output)
    finally:
        os.close(parent)


def content_identity(meta):
    return (meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)


def publish_files(output, scratch, owner):
    require(directory_ok(os.fstat(output), owner, private=True), "uncontrolled output descriptor")
    require(directory_ok(os.fstat(scratch), owner, private=True), "uncontrolled scratch descriptor")
    require(not os.listdir(output), "reviewed output is not empty")
    for leaf in FILES:
        with os.fdopen(os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=scratch), "rb") as source:
            observed = os.fstat(source.fileno())
            require(stat.S_ISREG(observed.st_mode) and observed.st_nlink == 1 and observed.st_size > 0
                    and (observed.st_uid, observed.st_gid) == owner, "unverified staged image file")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            destination = ".manifest.pending" if leaf == "manifest" else leaf
            with os.fdopen(os.open(destination, flags, 0o644, dir_fd=output), "wb") as target:
                shutil.copyfileobj(source, target, 1024 * 1024)
                target.flush()
                os.fsync(target.fileno())
                require(os.fstat(target.fileno()).st_size == observed.st_size
                        and content_identity(observed) == content_identity(os.fstat(source.fileno())),
                        "staged image changed during publication")
                target_identity = identity(os.fstat(target.fileno()))
                require(target_identity == identity(os.stat(destination, dir_fd=output, follow_symlinks=False)),
                        "published image leaf changed")
                if leaf == "manifest":
                    # A failed or partial write never exposes the final name.
                    # Link creation refuses an existing destination atomically.
                    os.link(destination, leaf, src_dir_fd=output, dst_dir_fd=output, follow_symlinks=False)
                    require(identity(os.stat(leaf, dir_fd=output, follow_symlinks=False)) == target_identity
                            and identity(os.stat(destination, dir_fd=output, follow_symlinks=False)) == target_identity,
                            "manifest path changed")
                    os.unlink(destination, dir_fd=output)
    os.fsync(output)


def publish(path, expected, work, work_identity):
    parent, leaf = controlled_parent(path)
    try:
        output = os.open(leaf, DIR_FLAGS, dir_fd=parent)
        try:
            require(identity(os.fstat(output)) == expected, "reviewed output identity changed")
            scratch = os.open(work, DIR_FLAGS)
            try:
                require(identity(os.fstat(scratch)) == work_identity, "reviewed scratch identity changed")
                publish_files(output, scratch, (0, 0))
            finally:
                os.close(scratch)
            require(identity(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) == expected,
                    "reviewed output path changed")
            os.fsync(parent)
        finally:
            os.close(output)
    finally:
        os.close(parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    create = sub.add_parser("reserve")
    create.add_argument("path")
    commit = sub.add_parser("publish")
    commit.add_argument("path")
    commit.add_argument("identity")
    commit.add_argument("scratch")
    commit.add_argument("scratch_identity")
    args = parser.parse_args()
    try:
        require(os.geteuid() == 0, "reviewed output requires root")
        if args.mode == "reserve":
            print(reserve(args.path))
        else:
            publish(args.path, args.identity, args.scratch, args.scratch_identity)
    except (OSError, ValueError) as error:
        print(f"HOLD reviewed image output: {error}; retained previous/partial files", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
