#!/usr/bin/env python3
"""Managed by-name stop must not touch an exact, live, disposable process."""
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile

WATCHER = r"""
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/sysctl.h>
#include <unistd.h>

static void signal_seen(int number) {
    (void)number;
    static const char note[] = "SIGNAL\n";
    write(STDOUT_FILENO, note, sizeof(note) - 1);
}

int main(void) {
    struct kinfo_proc proc;
    size_t size = sizeof(proc);
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    if (sysctl(mib, 4, &proc, &size, NULL, 0) || size != sizeof(proc)) return 1;
    struct sigaction action = {.sa_handler = signal_seen, .sa_flags = SA_RESTART};
    if (sigemptyset(&action.sa_mask) || sigaction(SIGTERM, &action, NULL) ||
        sigaction(SIGINT, &action, NULL)) return 1;
    printf("%llu\n", (unsigned long long)proc.kp_proc.p_starttime.tv_sec * 1000000000 +
                     (unsigned long long)proc.kp_proc.p_starttime.tv_usec * 1000);
    fflush(stdout);
    char command;
    for (;;) {
        ssize_t count = read(STDIN_FILENO, &command, 1);
        if (!count) return 0;
        if (count < 0 && errno == EINTR) continue;
        if (count != 1 || command != 'p') return 2;
        static const char pong[] = "PONG\n";
        if (write(STDOUT_FILENO, pong, sizeof(pong) - 1) != sizeof(pong) - 1) return 2;
    }
}
"""


def watcher_line(stream):
    if not select.select([stream], [], [], 2)[0]:
        raise AssertionError("owned watcher did not answer in time")
    return stream.readline()


def main():
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_absolute():
        raise SystemExit("usage: test-vz-managed-stop-refusal.py /absolute/known/vz-micro")
    helper = Path(sys.argv[1])
    if not helper.is_file() or not os.access(helper, os.X_OK):
        raise SystemExit("helper must be a trusted local executable")
    # Keep the sockaddr short and all effects under a fresh owner-only root.
    with tempfile.TemporaryDirectory(prefix="vzstop-", dir="/tmp") as scratch:
        root = Path(scratch)
        source = root / "watcher.c"
        watcher = root / "watcher"
        source.write_text(WATCHER)
        subprocess.run(
            ["/usr/bin/clang", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(watcher)],
            check=True, timeout=20,
        )
        with subprocess.Popen(
            [str(watcher)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            start_new_session=True,
        ) as owned:
            try:
                birth = int(watcher_line(owned.stdout))
                assert birth > 0
                cases = {
                    "complete": {"owner_run_id": "owner", "generation": "ab12",
                                 "attempt_id": "a" * 32, "spawn_claim_id": "c" * 32},
                    "owner-only": {"owner_run_id": "owner"},
                    "attempt-only": {"attempt_id": "b" * 32},
                    "claim-without-generation": {"spawn_claim_id": "d" * 32},
                }
                for name, binding in cases.items():
                    instance = root / name
                    instance.mkdir(mode=0o700)
                    endpoint = instance / "relay.sock"
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                        listener.bind(str(endpoint))
                        listener.listen(1)
                        inode = endpoint.stat().st_ino
                        marker = instance / "instance.json"
                        record = {
                            "pid": owned.pid, "proc_start": birth, "image": "/fixture/image",
                            "created_unix": 1, "socket_path": str(endpoint), **binding,
                        }
                        marker.write_text(json.dumps(record, sort_keys=True))
                        expected = marker.read_bytes()
                        result = subprocess.run(
                            [str(helper), "stop", name],
                            env={"VMICRO_STATE_DIR": str(root), "LC_ALL": "C"},
                            capture_output=True, timeout=2, check=False,
                        )
                        assert result.returncode == 1 and not result.stdout, name
                        assert b"managed or ambiguous instance" in result.stderr, name
                        assert marker.read_bytes() == expected, name
                        assert endpoint.stat().st_ino == inode, name
                        assert list(root.glob("terminals/**/\u002a.json")) == [], name
                        assert not (root / "locks").exists(), name
                        assert owned.poll() is None, name
                        owned.stdin.write(b"p")
                        owned.stdin.flush()
                        assert watcher_line(owned.stdout) == b"PONG\n", name
                        print("PASS", name, "no signal or state mutation")
            finally:
                owned.stdin.close()
                owned.wait(timeout=3)


if __name__ == "__main__":
    main()
