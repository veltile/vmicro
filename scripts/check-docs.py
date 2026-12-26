#!/usr/bin/env python3
"""Check the single tracked README and its local links (standard library only)."""
import os
import posixpath
import re
import subprocess
import sys

LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]*)\)|<img\s+[^>]*?src=\"([^\"]+)\"")

def tracked_markdown_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "*.md"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return sorted(line for line in out.splitlines() if line)


def link_errors(path: str, lines: list[str]) -> list[str]:
    errors: list[str] = []
    base_dir = posixpath.dirname(path)
    for number, line in enumerate(lines, start=1):
        # Deliberately light parsing: a link-shaped pattern inside a code
        # block is still checked, which errs towards strictness.
        for match in LINK_RE.finditer(line):
            target = (match.group(1) or match.group(2) or "").strip()
            if not target or target.startswith("#"):
                continue
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1].strip()
                if not target or target.startswith("#"):
                    continue
            target = target.split("#", 1)[0]
            if not target:
                continue
            if posixpath.isabs(target):
                resolved = posixpath.normpath(target.lstrip("/"))
            else:
                resolved = posixpath.normpath(posixpath.join(base_dir, target))
            if not os.path.lexists(resolved):
                errors.append(
                    f"{path}:{number}: broken link: {target!r} "
                    f"(resolves to {resolved!r})"
                )
    return errors



def main() -> int:
    files = tracked_markdown_files()
    if files != ["README.md"]:
        print(f"unexpected tracked Markdown inventory: {files!r}")
        return 1
    with open("README.md", encoding="utf-8") as handle:
        errors = link_errors("README.md", handle.read().splitlines())
    if errors:
        print("\n".join(errors))
        return 1
    print("check-docs: OK (1 tracked README)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
