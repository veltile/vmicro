#!/usr/bin/env python3
"""Fetch and verify the exact reviewed micro-kernel inputs for guest images."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ARCHES = {"arm64": ("Image", b"ARMd"), "x86_64": ("bzImage", b"HdrS")}
MAX_METADATA = 4 << 20


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hex_pin(value, length):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{%d}" % length, value) is not None and int(value, 16) != 0


def doc(raw):
    require(len(raw) <= MAX_METADATA, "metadata too large")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def file_read(path, limit):
    initial = path.lstat()
    require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1 and initial.st_size > 0
            and initial.st_size <= limit, "invalid regular file " + str(path))
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        held = os.fstat(stream.fileno())
        require((held.st_dev, held.st_ino, held.st_size) == (initial.st_dev, initial.st_ino, initial.st_size),
                "file replaced")
        answer = stream.read(limit + 1)
        final = os.fstat(stream.fileno())
        require((held.st_size, held.st_mtime_ns, held.st_ctime_ns) == (final.st_size, final.st_mtime_ns, final.st_ctime_ns)
                and len(answer) == held.st_size, "file changed")
    return answer


def same(record, expected, label):
    require(isinstance(record, dict) and all(type(record.get(k)) is type(v) and record.get(k) == v for k, v in expected.items()), label)


def pins():
    k = doc(file_read(HERE / "kernel-inputs.json", MAX_METADATA))
    same(k, {"schema": "veltile.dev/micro-kernel-inputs/v1", "repository": "veltile/vmicro",
             "repository_id": 1494298072}, "fixed producer repository")
    require(set(k["artifacts"]) == set(ARCHES) and hex_pin(k["head_sha"], 40)
            and k["workflow_path"] == ".github/workflows/kernel.yml"
            and k["head_branch"] == "main"
            and all(type(k[n]) is int and k[n] > 0 for n in ("run_id", "workflow_id", "run_attempt")),
            "invalid kernel inventory")
    for arch, item in k["artifacts"].items():
        require(item["image"] == ARCHES[arch][0] and item["name"] == "kernel-" + arch
                and all(hex_pin(item[n], 64) for n in ("archive_sha256", "image_sha256", "config_sha256"))
                and all(type(item[n]) is int and item[n] > 0 for n in ("id", "size", "image_size", "config_size")),
                "invalid artifact pin")
    require(len({item["id"] for item in k["artifacts"].values()}) == len(ARCHES), "duplicate artifact pin")
    return k


def verify_run(run, k):
    same(run, {"id": k["run_id"], "workflow_id": k["workflow_id"], "path": k["workflow_path"],
               "name": "micro-kernel", "event": "workflow_dispatch", "head_sha": k["head_sha"],
               "head_branch": k["head_branch"], "run_attempt": k["run_attempt"], "status": "completed",
               "conclusion": "success"}, "kernel run identity/result mismatch")
    for key in ("repository", "head_repository"):
        same(run.get(key), {"id": k["repository_id"]}, "foreign kernel producer repository")


def verify_artifact(record, item, k):
    same(record, {"id": item["id"], "name": item["name"], "size_in_bytes": item["size"],
                  "digest": "sha256:" + item["archive_sha256"], "expired": False}, "artifact metadata mismatch")
    require(record["expired"] is False, "unknown artifact expiration")
    same(record.get("workflow_run"), {"id": k["run_id"], "head_sha": k["head_sha"], "head_branch": k["head_branch"],
         "repository_id": k["repository_id"], "head_repository_id": k["repository_id"]}, "foreign artifact source")


def verify_artifact_list(records, k):
    same(records, {"total_count": len(ARCHES)}, "wrong artifact count")
    rows = records.get("artifacts")
    require(isinstance(rows, list) and len(rows) == len(ARCHES), "missing/extra artifacts")
    expected = {item["id"]: item for item in k["artifacts"].values()}
    for row in rows:
        item = expected.pop(row.get("id"), None)
        require(item is not None, "foreign/duplicate artifact")
        verify_artifact(row, item, k)
    require(not expected, "missing artifact")


def verify_kernel_zip(raw, item, arch):
    require(len(raw) == item["size"] and sha(raw) == item["archive_sha256"], "raw ZIP checksum mismatch")
    manifest = (item["image_sha256"] + "  " + item["image"] + "\n" + item["config_sha256"] + "  .config\n").encode()
    expected = {".config": item["config_size"], item["image"]: item["image_size"], "SHA256SUMS": len(manifest)}
    data = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = archive.infolist()
        require(len(members) == len(expected) and {m.filename for m in members} == set(expected),
                "ZIP missing/duplicate/extra member")
        for member in members:
            require(member.orig_filename == member.filename and not member.is_dir() and member.create_system == 3
                    and stat.S_ISREG(member.external_attr >> 16) and not member.flag_bits & 1
                    and member.file_size == expected[member.filename], "invalid ZIP member")
            payload = archive.read(member)
            require(len(payload) == expected[member.filename], "short ZIP member")
            data[member.filename] = payload
    image = data[item["image"]]
    require(data["SHA256SUMS"] == manifest and sha(data[".config"]) == item["config_sha256"]
            and sha(image) == item["image_sha256"], "kernel member mismatch")
    require(image[56:60] == ARCHES[arch][1] if arch == "arm64" else image[514:518] == ARCHES[arch][1], "kernel architecture header")
    return data


def gh_api(endpoint):
    result = subprocess.run(["gh", "api", "--method", "GET", endpoint], check=True, capture_output=True, timeout=180)
    return doc(result.stdout)


def fetch_kernels(destination, arch=None):
    k = pins()
    require(arch is None or arch in ARCHES, "unsupported kernel architecture")
    selected = k["artifacts"] if arch is None else {arch: k["artifacts"][arch]}
    require(not os.path.lexists(destination), "kernel destination exists")
    repo = "repos/" + k["repository"]
    verify_run(gh_api(f"{repo}/actions/runs/{k['run_id']}"), k)
    verify_artifact_list(gh_api(f"{repo}/actions/runs/{k['run_id']}/artifacts?per_page=100"), k)
    with tempfile.TemporaryDirectory(prefix=".verified-kernel-", dir=destination.parent) as temporary:
        verified = {}
        for arch, item in selected.items():
            archive = Path(temporary) / (arch + ".zip")
            with archive.open("xb") as stream:
                subprocess.run(["gh", "api", "--method", "GET", f"{repo}/actions/artifacts/{item['id']}/zip"],
                               stdout=stream, check=True, timeout=180)
            verified[arch] = verify_kernel_zip(file_read(archive, item["size"]), item, arch)
        # Publish only after every selected complete ZIP passes. ARM-only
        # qualification never downloads or emits an x86 kernel.
        destination.mkdir(mode=0o700, exist_ok=False)
        for arch, data in verified.items():
            arch_dir = destination / arch
            arch_dir.mkdir(mode=0o700, exist_ok=False)
            for name, payload in data.items():
                with (arch_dir / name).open("xb") as stream:
                    stream.write(payload)
    print(f"Verified kernel run {k['run_id']} at {k['head_sha']}")
    for arch, item in selected.items():
        print(f"{arch}: artifact {item['id']}, ZIP {item['archive_sha256']}, image {item['image_sha256']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--arch", choices=tuple(ARCHES), help="fetch only this architecture; omit for both")
    parser.add_argument("--print-image-sha256", action="store_true", help="read the pinned image SHA-256 without network")
    args = parser.parse_args()
    try:
        if args.print_image_sha256:
            require(args.arch is not None and args.out is None, "pin lookup requires only --arch")
            print(pins()["artifacts"][args.arch]["image_sha256"])
        else:
            require(args.out is not None, "--out required for fetching kernels")
            fetch_kernels(args.out, args.arch)
    except (ValueError, OSError, KeyError, TypeError, AttributeError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        print(f"Reviewed kernel inputs refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
