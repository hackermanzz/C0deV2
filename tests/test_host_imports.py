"""Host helpers run under Windows Python, which lacks Unix socket servers."""

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOST_MODULES = ("connect_claude", "connect_codex", "connect_confirm", "confirm_environment", "confirm_sandbox",
                "confirm_plugin", "confirm_harness", "confirm_oracles", "confirm_protocol")
PROBE = """
import socket, socketserver, sys
for name in ("ThreadingUnixStreamServer", "UnixStreamServer", "ThreadingUnixDatagramServer", "UnixDatagramServer"):
    if hasattr(socketserver, name):
        delattr(socketserver, name)
if hasattr(socket, "AF_UNIX"):
    del socket.AF_UNIX
sys.path.insert(0, sys.argv[1])
for module in sys.argv[2:]:
    __import__(module)
"""


class HostImportTests(unittest.TestCase):
    def test_host_modules_import_without_unix_sockets(self):
        result = subprocess.run([sys.executable, "-B", "-c", PROBE, str(ROOT), *HOST_MODULES],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()
