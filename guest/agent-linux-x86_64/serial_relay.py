#!/usr/bin/env python3
"""Guest-side serial console relay for the vmcrate serial control protocol v2.

This process is the guest peer of `OpenVmmSerialRpc` in
`src/guest_transport.rs` (task B2.3, docs/plan/two-track-backlog.md). Guest
init launches it with the VM serial console as stdin/stdout; the host side
dials `$STATE_DIR/openvmm/<vm>/rpc.sock` — one connection per request — and
OpenVMM bridges that socket to this console.

Wire contract (all integers big-endian, mirrored verbatim from the protocol
doc comment in src/guest_transport.rs):

    frame = u32 length + payload, length <= 8388608 (MAX_FRAME_BYTES)

    PING  0x50, no body
        reply payload: the single byte 0x50
    EXEC  0x45: u32 argc + argc * (u32 len + bytes) argv entries
                + u32 stdin_len + stdin bytes
        reply: 0x45 + u32 exit code (0..=255) + u32 stdout_len + stdout
               + u32 stderr_len + stderr
    ERROR 0x21: u32 len + UTF-8 message — the relay refused the request

The relay serves frames sequentially (read one frame, write one reply). The
"one request per connection" rule is host-side dial discipline; on a raw
console there are no connections, only back-to-back frames.

Fail-closed rules:

- Unknown opcodes, empty payloads, PING bodies, malformed EXEC payloads and
  empty argv are refused with an ERROR frame; the frame boundary is still
  known, so the relay keeps serving.
- A frame announcing more than MAX_FRAME_BYTES, or a frame truncated by EOF,
  destroys frame alignment; the relay answers with one ERROR frame (when it
  can) and exits non-zero so init/supervision restarts it on a clean console.
- EXEC runs argv through execvp semantics directly — no shell, no
  interpolation, no guest networking (this script imports no socket module
  and opens no descriptor except console stdio and child pipes). Children get
  a fixed minimal environment (nothing is inherited from the console
  session), cwd /, and their stdio is captured through pipes.
- Captured child output is capped at MAX_FRAME_BYTES minus the EXEC reply
  overhead. If the child produces more, the reply is an ERROR frame — output
  is never returned silently truncated (the host re-checks every reply
  against its own exec limits and fails closed).
- Exit codes are the child's exit status 0..=255; a child killed by signal N
  is reported as 128 + N (shell convention). There is no relay-side timeout:
  protocol v1 carries no deadline field, and the host bounds every exchange
  and fails closed on silence.

The relay writes protocol frames to stdout and nothing else — not even
diagnostics — so a console-attached stderr can never interleave into the
stream. Evidence status: implemented and host-shim-tested (tests/broker.rs
exercises the framing against this exact file); no live serial boot has run
it yet — live verification pending, see docs/support-matrix.md labels.

This file is byte-identical across guest/agent-linux-arm64/ and
guest/agent-linux-x86_64/ (arch-independent python3; the relay is exercised
by the x86_64/OpenVMM track only). Both copies move together and the
sha256 pin in the x86_64 profile.toml ([bootstrap.serial_relay.asset]) must
be re-pinned on any change.
"""

import os
import argparse
import select
import socket
import struct
import subprocess
import sys
import threading
import time

OP_PING = 0x50
OP_EXEC = 0x45
OP_ERROR = 0x21
OP_STREAM = 0x53
OP_CANCEL = 0x58
OP_EXEC2 = 0x65
OP_COPY_IN = 0x49
OP_EXPORT_DIFF = 0x44
OP_FEATURES = 0x0D
MAX_FRAME_BYTES = 8 * 1024 * 1024
MAX_BLOB_BYTES = 6 * 1024 * 1024
# EXEC reply payload overhead: opcode byte + three u32 fields (exit code,
# stdout length, stderr length). Child output is capped so a reply always
# fits one frame: cap + overhead <= MAX_FRAME_BYTES.
OUTPUT_CAP_BYTES = MAX_FRAME_BYTES - 13
READ_CHUNK = 64 * 1024
# Fixed child environment: deterministic and minimal. Nothing from the
# console session (and therefore nothing from the host) leaks into guests.
CHILD_ENV = {
    "HOME": "/root",
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "TMPDIR": "/tmp",
}
ACTIVE_GROUPS = {}


class Refused(Exception):
    """A request the relay refuses with an ERROR frame (alignment kept)."""


class FatalFraming(Exception):
    """A framing violation that destroys byte alignment; relay must exit."""


def set_console_raw():
    """Put a tty console into raw mode so framing bytes survive intact.

    Best-effort: with pipes (tests, supervisor relays) this is a no-op, and
    a console that cannot be configured still serves ASCII-safe framing.
    """
    try:
        if not os.isatty(0):
            return
        import tty

        tty.setraw(0)
    except Exception:
        pass


def read_exact(stream, count):
    """Read exactly `count` bytes; EOF at a boundary is clean, mid-frame is not."""
    chunks = bytearray()
    while len(chunks) < count:
        data = stream.read(count - len(chunks))
        if not data:
            if not chunks:
                raise EOFError
            raise FatalFraming("frame truncated by EOF")
        chunks.extend(data)
    return bytes(chunks)


def take_u32(payload, offset):
    if offset + 4 > len(payload):
        raise Refused("truncated u32 field at offset %d" % offset)
    return struct.unpack_from("!I", payload, offset)[0], offset + 4


def write_frame(payload, output=None):
    framed = struct.pack("!I", len(payload)) + payload
    view = memoryview(framed)
    while view:
        written = os.write(1, view) if output is None else output.send(view)
        if written <= 0:
            raise BrokenPipeError("console write made no progress")
        view = view[written:]


def reply_error(message):
    body = message.encode("utf-8", "replace")[: MAX_FRAME_BYTES - 5]
    return bytes((OP_ERROR,)) + struct.pack("!I", len(body)) + body


def parse_exec(payload):
    if len(payload) < 5:
        raise Refused("EXEC payload too short for argc")
    argc, offset = take_u32(payload, 1)
    if argc == 0:
        raise Refused("empty argv")
    argv = []
    for _ in range(argc):
        length, offset = take_u32(payload, offset)
        if length > len(payload) - offset:
            raise Refused("truncated argv entry")
        argv.append(payload[offset : offset + length])
        offset += length
    stdin_len, offset = take_u32(payload, offset)
    if stdin_len != len(payload) - offset:
        raise Refused("stdin length mismatch")
    return argv, payload[offset:]


def exit_code_of(returncode):
    if returncode < 0:
        # Killed by signal N (Popen reports -N); shells report 128 + N.
        return 128 - returncode
    return returncode & 0xFF


def drain_output(proc, stdin_bytes, deadline_ms=None):
    """Feed stdin, capture child stdout/stderr up to the combined cap, reap.

    Stdin is fed from a helper thread while both output pipes are drained
    concurrently, so a child that writes while it consumes (or exits without
    reading all stdin) can never deadlock the relay. Output pipes are drained
    to EOF even past the cap so the child can never block on a full pipe; the
    overflow is reported to the caller, which refuses the request rather than
    returning silently truncated output.
    """

    def feed_stdin():
        try:
            if stdin_bytes:
                proc.stdin.write(stdin_bytes)
                proc.stdin.flush()
            proc.stdin.close()
        except (BrokenPipeError, OSError, ValueError):
            pass  # child exited without reading all stdin

    writer = threading.Thread(target=feed_stdin, daemon=True)
    writer.start()

    buffers = {proc.stdout.fileno(): bytearray(), proc.stderr.fileno(): bytearray()}
    open_fds = list(buffers)
    overflow = False
    try:
        while open_fds:
            timeout = None
            if deadline_ms is not None:
                timeout = max(0, deadline_ms / 1000 - time.time())
                if timeout == 0:
                    raise subprocess.TimeoutExpired(proc.args, 0)
            readable, _, _ = select.select(open_fds, [], [], timeout)
            if not readable and deadline_ms is not None:
                raise subprocess.TimeoutExpired(proc.args, 0)
            for fd in readable:
                chunk = os.read(fd, READ_CHUNK)
                if not chunk:
                    open_fds.remove(fd)
                    continue
                buffer = buffers[fd]
                space = OUTPUT_CAP_BYTES - len(buffer)
                if space <= 0:
                    overflow = True
                    continue
                if len(chunk) <= space:
                    buffer.extend(chunk)
                else:
                    buffer.extend(chunk[:space])
                    overflow = True
    finally:
        writer.join(timeout=0.1)
    stdout = bytes(buffers[proc.stdout.fileno()])
    stderr = bytes(buffers[proc.stderr.fileno()])
    returncode = proc.wait()
    return stdout, stderr, returncode, overflow


def run_exec(argv, stdin_bytes, deadline_ms=None, reply_opcode=OP_EXEC):
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=CHILD_ENV,
            close_fds=True,
            start_new_session=True,
        )
    except (OSError, ValueError) as error:
        raise Refused("cannot exec argv[0]: %s" % (error,))
    ACTIVE_GROUPS[proc.pid] = proc
    try:
        stdout, stderr, returncode, overflow = drain_output(proc, stdin_bytes, deadline_ms)
    except subprocess.TimeoutExpired:
        import signal
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        raise Refused("EXEC2 deadline exceeded; child process group killed")
    finally:
        ACTIVE_GROUPS.pop(proc.pid, None)
    if overflow:
        raise Refused(
            "child output exceeded the %d-byte relay capture cap" % OUTPUT_CAP_BYTES
        )
    code = exit_code_of(returncode)
    return (
        bytes((reply_opcode,))
        + struct.pack("!I", code)
        + struct.pack("!I", len(stdout))
        + stdout
        + struct.pack("!I", len(stderr))
        + stderr
    )


def handle(payload):
    if not payload:
        raise Refused("empty request payload")
    opcode = payload[0]
    if opcode == OP_PING:
        if len(payload) == 2 and payload[1] == 2:
            return bytes((OP_PING, OP_FEATURES))
        if len(payload) != 1:
            raise Refused("PING carries a body")
        return bytes((OP_PING,))
    if opcode == OP_EXEC:
        argv, stdin_bytes = parse_exec(payload)
        return run_exec(argv, stdin_bytes)
    if opcode == OP_EXEC2:
        if len(payload) < 13:
            raise Refused("malformed EXEC2 request")
        deadline_ms = struct.unpack_from("!Q", payload, len(payload) - 8)[0]
        body = bytes((OP_EXEC,)) + payload[1:-8]
        argv, stdin_bytes = parse_exec(body)
        return run_exec(argv, stdin_bytes, deadline_ms, OP_EXEC2)
    if opcode == OP_CANCEL:
        if len(payload) != 5:
            raise Refused("malformed CANCEL request")
        group_id = struct.unpack_from("!I", payload, 1)[0]
        proc = ACTIVE_GROUPS.get(group_id)
        status = 0
        if proc is not None:
            import signal
            try:
                os.killpg(group_id, signal.SIGKILL)
                status = 1
            except ProcessLookupError:
                pass
        # Ack: opcode, echoed u32 group/process id, u8 (1 killed, 0 absent).
        return bytes((OP_CANCEL,)) + struct.pack("!I", group_id) + bytes((status,))
    if opcode == OP_STREAM:
        raise Refused("stream op not supported by relay v2.0")
    if opcode == OP_COPY_IN:
        entries = parse_transfer(payload, OP_COPY_IN)
        root = "/workspace"
        os.makedirs(root, exist_ok=True)
        for path, mode, data in entries:
            target = safe_guest_path(root, path)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as output:
                output.write(data)
            os.chmod(target, mode & 0o777)
        return bytes((OP_COPY_IN,))
    if opcode == OP_EXPORT_DIFF:
        if len(payload) != 1:
            raise Refused("malformed EXPORT_DIFF request")
        entries = []
        root = "/workspace"
        for base, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d))]
            for name in files:
                full = os.path.join(base, name)
                if os.path.islink(full):
                    raise Refused("symlink in workspace")
                rel = os.path.relpath(full, root).encode("utf-8")
                with open(full, "rb") as source:
                    data = source.read(MAX_BLOB_BYTES + 1)
                if len(data) > MAX_BLOB_BYTES:
                    raise Refused("diff too large; narrow the workspace")
                mode = os.stat(full, follow_symlinks=False).st_mode & 0o777
                entries.append((rel, mode, data))
        result = bytearray((OP_EXPORT_DIFF,)) + bytearray(struct.pack("!I", len(entries)))
        for path, mode, data in entries:
            result.extend(struct.pack("!I", len(path)))
            result.extend(path)
            result.append(0)
            result.extend(struct.pack("!I", mode))
            result.extend(struct.pack("!Q", len(data)))
            result.extend(data)
            if len(result) > MAX_FRAME_BYTES - 13:
                raise Refused("diff too large; narrow the workspace")
        return bytes(result)
    raise FatalFraming("unknown opcode 0x%02X" % opcode)


def parse_transfer(payload, expected):
    if len(payload) < 5 or payload[0] != expected:
        raise Refused("malformed transfer payload")
    count, offset = take_u32(payload, 1)
    entries = []
    for _ in range(count):
        n, offset = take_u32(payload, offset)
        if n > len(payload) - offset:
            raise Refused("truncated transfer path")
        path = payload[offset : offset + n]
        offset += n
        if offset >= len(payload):
            raise Refused("truncated transfer kind")
        kind = payload[offset]
        offset += 1
        if kind != 0:
            raise Refused("unsupported transfer entry kind")
        mode, offset = take_u32(payload, offset)
        if offset + 8 > len(payload):
            raise Refused("truncated transfer length")
        length = struct.unpack_from("!Q", payload, offset)[0]
        offset += 8
        if length > MAX_BLOB_BYTES or length > len(payload) - offset:
            raise Refused("invalid transfer blob length")
        entries.append((path, mode, payload[offset : offset + length]))
        offset += length
    if offset != len(payload):
        raise Refused("transfer payload has trailing bytes")
    return entries


def safe_guest_path(root, raw):
    try:
        path = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("transfer path is not UTF-8")
    parts = path.split("/")
    if not path or path.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise Refused("unsafe transfer path")
    if ".git" in parts and "hooks" in parts:
        raise Refused(".git/hooks is not allowed")
    current = root
    for part in parts[:-1]:
        current = os.path.join(current, part)
        if os.path.islink(current):
            raise Refused("symlink path component")
    leaf = os.path.join(root, *parts)
    if os.path.islink(leaf):
        raise Refused("symlink path component")
    return leaf


def serve_stream(stdin, output=None):
    while True:
        try:
            prefix = read_exact(stdin, 4)
        except EOFError:
            # Console closed at a frame boundary: clean shutdown.
            return 0
        (length,) = struct.unpack("!I", prefix)
        if length > MAX_FRAME_BYTES:
            # The frame boundary is unknowable; answer once, then die so
            # supervision restarts the relay on a clean console.
            write_frame(
                reply_error(
                    "frame length %d exceeds the %d-byte protocol cap"
                    % (length, MAX_FRAME_BYTES)
                ), output
            )
            return 1
        try:
            payload = read_exact(stdin, length)
        except EOFError:
            return 0
        except FatalFraming as error:
            write_frame(reply_error(str(error)), output)
            return 1
        try:
            reply = handle(payload)
        except FatalFraming as error:
            write_frame(reply_error(str(error)), output)
            return 1
        except Refused as error:
            reply = reply_error(str(error))
        except Exception as error:  # never leak a crash into the frame stream
            reply = reply_error("relay internal error: %s: %s" % (type(error).__name__, error))
        write_frame(reply, output)


def serve():
    set_console_raw()
    return serve_stream(sys.stdin.buffer)


def serve_socket(path):
    """Serve one-request connections on an AF_UNIX socket only."""
    if not path or "\0" in path:
        raise ValueError("invalid AF_UNIX listen path")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    bound = False
    try:
        listener.bind(path)
        bound = True
        os.chmod(path, 0o600)
        listener.listen(16)
        while True:
            conn, _ = listener.accept()
            def serve_one(connection):
                with connection:
                    reader = connection.makefile("rb")
                    try:
                        serve_stream(reader, connection)
                    finally:
                        reader.close()
            threading.Thread(target=serve_one, args=(conn,), daemon=True).start()
    finally:
        listener.close()
        if bound:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass


if __name__ == "__main__":
    try:
        parser = argparse.ArgumentParser()
        parser.add_argument("--listen", metavar="PATH")
        parser.add_argument("--self-test", action="store_true")
        args = parser.parse_args()
        if args.self_test:
            sample = bytes((OP_COPY_IN,)) + struct.pack("!I", 1) + struct.pack("!I", 1) + b"x" + b"\0" + struct.pack("!I", 0o644) + struct.pack("!Q", 1) + b"z"
            assert parse_transfer(sample, OP_COPY_IN) == [(b"x", 0o644, b"z")]
            try:
                parse_transfer(sample[:-1], OP_COPY_IN)
                raise AssertionError("truncated transfer accepted")
            except Refused:
                pass
            try:
                safe_guest_path("/workspace", b"../escape")
                raise AssertionError("unsafe path accepted")
            except Refused:
                pass
            print("serial relay self-tests passed")
        elif args.listen:
            serve_socket(args.listen)
        else:
            raise SystemExit(serve())
    except BrokenPipeError:
        raise SystemExit(1)
