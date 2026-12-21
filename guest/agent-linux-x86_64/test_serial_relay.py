"""Socket-free smoke tests for serial_relay.py's v2 request handling."""
import importlib.util
from pathlib import Path
import struct
import socket
import subprocess
import sys
import tempfile
import time
import unittest

MODULE_PATH = Path(__file__).with_name("serial_relay.py")
SPEC = importlib.util.spec_from_file_location("serial_relay", MODULE_PATH)
relay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(relay)


class RelayV2Tests(unittest.TestCase):
    def test_ping_compatibility_and_features(self):
        self.assertEqual(relay.handle(b"\x50"), b"\x50")
        self.assertEqual(relay.handle(b"\x50\x02"), b"\x50\x0d")

    def test_cancel_ack(self):
        request = b"\x58" + struct.pack("!I", 42)
        self.assertEqual(relay.handle(request), request + b"\x00")

    def test_stream_fails_closed(self):
        with self.assertRaisesRegex(relay.Refused, "stream op not supported by relay v2.0"):
            relay.handle(b"\x53" + b"\x00" * 8)

    def test_error_reply_has_opcode_then_big_endian_length_then_message(self):
        argv = [b"/bin/sleep", b"1"]
        body = bytearray((relay.OP_EXEC2,)) + bytearray(struct.pack("!I", len(argv)))
        for arg in argv:
            body.extend(struct.pack("!I", len(arg)))
            body.extend(arg)
        body.extend(struct.pack("!I", 0))  # empty stdin
        body.extend(struct.pack("!Q", 0))  # expired absolute deadline
        with self.assertRaisesRegex(relay.Refused, "EXEC2 deadline exceeded") as refused:
            relay.handle(bytes(body))
        encoded = relay.reply_error(str(refused.exception))
        self.assertEqual(encoded[0], relay.OP_ERROR)
        length = struct.unpack_from("!I", encoded, 1)[0]
        self.assertEqual(length, len(str(refused.exception).encode("utf-8")))
        self.assertEqual(encoded[5:], str(refused.exception).encode("utf-8"))

    def test_unix_listen_mode_serves_versioned_ping(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "relay.sock")
            process = subprocess.Popen([sys.executable, str(MODULE_PATH), "--listen", path],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"})
            try:
                for _ in range(100):
                    if Path(path).exists():
                        break
                    time.sleep(0.01)
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                for _ in range(100):
                    try:
                        client.connect(path)
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        time.sleep(0.01)
                else:
                    self.fail("relay did not accept unix socket connections")
                client.sendall(struct.pack("!I", 2) + b"\x50\x02")
                prefix = client.recv(4)
                length = struct.unpack("!I", prefix)[0]
                self.assertEqual(client.recv(length), b"\x50\x0d")
                client.close()
            finally:
                process.terminate()
                process.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
