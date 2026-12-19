#!/bin/bash
# Publish a newly copied and locally signed development helper, without overwrite.
set -euo pipefail

if [[ $# != 2 ]]; then
    printf 'Usage: prepare-vz-helper.sh INPUT OUTPUT\n' >&2
    exit 2
fi
if [[ $(/usr/bin/uname -s) != Darwin ]]; then
    printf 'Preparing a VZ helper requires macOS.\n' >&2
    exit 2
fi

script_dir=$(cd -P -- "$(dirname -- "$0")" && pwd -P)
exec /usr/bin/python3 -I -B - "$1" "$2" "$script_dir" <<'PY'
import os
import secrets
import shutil
import signal
import stat
import subprocess
import sys

source, output, scripts_dir = sys.argv[1:]
parent_arg, name = os.path.split(output)
if name in ("", ".", ".."):
    sys.exit("OUTPUT must name a new regular file")
parent = os.path.realpath(parent_arg or ".")
uid = os.geteuid()
directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

def identity(info):
    return info.st_dev, info.st_ino

def require_private_destination():
    # The pathname used by codesign must not pass through a directory an
    # unrelated user can rename out from under us. Root-owned sticky temp
    # directories are safe for our private child, but not as the output parent.
    current = parent
    while True:
        info = os.stat(current, follow_symlinks=False)
        owner_ok = info.st_uid in (0, uid)
        writable = info.st_mode & 0o022
        sticky_root = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        if not stat.S_ISDIR(info.st_mode) or not owner_ok or (writable and not sticky_root):
            raise ValueError("OUTPUT must be under a trusted local directory")
        if current == parent and (info.st_uid != uid or writable):
            raise ValueError("OUTPUT parent must be owned by you and not group/world writable")
        ancestor = os.path.dirname(current)
        if ancestor == current:
            return
        current = ancestor

def interrupted(signum, _frame):
    raise InterruptedError(f"interrupted by signal {signum}")

signal.signal(signal.SIGTERM, interrupted)

def prepare():
    require_private_destination()
    parent_fd = os.open(parent, directory_flags)
    try:
        try:
            os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError(f"OUTPUT already exists; will not overwrite: {output}")
        input_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(input_fd, "rb") as original:
            before = os.fstat(original.fileno())
            if not stat.S_ISREG(before.st_mode) or not before.st_mode & 0o111:
                raise ValueError("INPUT must be an executable regular file, not a symlink")
            stage = ".prepare-vz-helper-" + secrets.token_hex(12)
            os.mkdir(stage, mode=0o700, dir_fd=parent_fd)
            try:
                stage_fd = os.open(stage, directory_flags, dir_fd=parent_fd)
                try:
                    temp_name = "vz-micro"
                    temp_path = os.path.join(parent, stage, temp_name)
                    stage_identity = identity(os.fstat(stage_fd))
                    def require_same_stage():
                        same_parent = identity(os.stat(parent)) == identity(os.fstat(parent_fd))
                        same_stage = identity(os.stat(os.path.dirname(temp_path), follow_symlinks=False)) == stage_identity
                        if not (same_parent and same_stage):
                            raise ValueError("OUTPUT directory changed during preparation")

                    copy_fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700, dir_fd=stage_fd)
                    try:
                        with os.fdopen(copy_fd, "wb") as candidate:
                            shutil.copyfileobj(original, candidate)
                            candidate.flush()
                            os.fchmod(candidate.fileno(), 0o700)
                        after = os.fstat(original.fileno())
                        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                            after.st_size, after.st_mtime_ns, after.st_ctime_ns
                        ):
                            raise ValueError("INPUT changed while being copied")
                        require_same_stage()
                        entitlements = os.path.join(scripts_dir, "..", "helpers", "vz-micro", "vz-micro.entitlements")
                        subprocess.run([
                            "/usr/bin/codesign", "--force", "--sign", "-", "--entitlements",
                            entitlements, "--", temp_path,
                        ], check=True)
                        require_same_stage()
                        subprocess.run([os.path.join(scripts_dir, "check-vz-helper.sh"), temp_path], check=True)
                        require_same_stage()
                        verified_fd = os.open(temp_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=stage_fd)
                        with os.fdopen(verified_fd, "rb") as verified:
                            info = os.fstat(verified.fileno())
                            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700:
                                raise ValueError("prepared helper is not a private executable file")
                            os.fsync(verified.fileno())
                        # A hard link within the destination filesystem is an
                        # atomic create-if-absent; unlike mv, it cannot clobber.
                        os.link(temp_name, name, src_dir_fd=stage_fd,
                                dst_dir_fd=parent_fd, follow_symlinks=False)
                    finally:
                        try:
                            os.unlink(temp_name, dir_fd=stage_fd)
                        except FileNotFoundError:
                            pass
                finally:
                    os.close(stage_fd)
            finally:
                os.rmdir(stage, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)

try:
    prepare()
except (OSError, ValueError, subprocess.CalledProcessError) as error:
    sys.exit(f"Cannot prepare VZ helper: {error}")
print(f"Prepared new ad hoc signed VZ helper: {output}")
PY
