#!/bin/bash
# Verify the existing helper and embedded entitlement without modifying it.
set -euo pipefail

if [[ $# != 1 ]]; then
    printf 'Usage: check-vz-helper.sh /path/to/vz-micro\n' >&2
    exit 2
fi

helper=$1
if [[ $(/usr/bin/uname -s) != Darwin ]]; then
    printf 'The VZ helper check requires macOS.\n' >&2
    exit 2
fi
if [[ ! -f "$helper" || ! -x "$helper" ]]; then
    printf 'VZ helper is missing or is not an executable file: %s\n' "$helper" >&2
    exit 1
fi

if ! /usr/bin/codesign --verify --strict -- "$helper"; then
    printf 'VZ helper signature verification failed: %s\n' "$helper" >&2
    printf 'See https://github.com/veltile/vmicro#build-and-configure for the signing command.\n' >&2
    exit 1
fi

# Parse the embedded plist instead of searching text that might match a false
# value or a similarly named key. On newer macOS, a bare dash emits a text
# summary; colon-dash requests the serialized plist on stdout without a file.
if ! /usr/bin/codesign -d --entitlements :- -- "$helper" 2>/dev/null |
    /usr/bin/python3 -I -B -c '
import plistlib
import sys

try:
    plist = plistlib.loads(sys.stdin.buffer.read())
except (ValueError, plistlib.InvalidFileException):
    sys.exit(1)
sys.exit(0 if isinstance(plist, dict) and plist.get("com.apple.security.virtualization") is True else 1)
'; then
    printf 'VZ helper lacks a readable boolean com.apple.security.virtualization=true entitlement: %s\n' "$helper" >&2
    printf 'See https://github.com/veltile/vmicro#build-and-configure for the signing command.\n' >&2
    exit 1
fi

printf 'VZ helper passed strict signature verification and has the virtualization entitlement: %s\n' "$helper"
