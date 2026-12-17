"""Private Linux socket for Studio's Connect buttons, relayed to the workstation connector.

The host connector runs this module through `docker exec -i` in the review broker. Studio's
requests (connect or disconnect one account) queue here, and the host answers each exchange
with the state of every account. Nothing here can name a program, path or credential.
"""

from collections import deque
import errno
import json
import select
import socket
import sys
import threading
import time
from socketserver import StreamRequestHandler, ThreadingUnixStreamServer

from connector_protocol import MAX_MESSAGE, validate_command, validate_report, validate_status


# Abstract Unix sockets are local to this container's network namespace.
ADDRESS = "\0codevisor-connector"
POLL_SECONDS = 2
EXCHANGE_TIMEOUT = 10
REPORT_TTL = 15


def read_message(stream, limit=MAX_MESSAGE):
    line = stream.readline(limit + 1)
    if len(line) > limit or not line.endswith(b"\n"):
        raise ValueError("Invalid or disconnected connector stream")
    return json.loads(line)


def send_request(payload, timeout=1, address=ADDRESS):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(address)
        client.sendall(json.dumps(payload, separators=(",", ":")).encode() + b"\n")
        with client.makefile("rb") as stream:
            return read_message(stream)


class LinkHandler(StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(2)
        try:
            request = read_message(self.rfile)
            result = None
            if request == "status":
                result = self.server.snapshot()
            elif validate_command(request):
                result = {"accepted": self.server.submit(request)}
            self.wfile.write(json.dumps(result, separators=(",", ":")).encode() + b"\n")
        except (OSError, ValueError, RecursionError):
            pass


class ConnectorLink(ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, address=ADDRESS, reader=None, writer=None):
        self.reader = reader or sys.stdin.buffer
        self.writer = writer or sys.stdout.buffer
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.disconnected = threading.Event()
        self.commands = deque(maxlen=8)
        self.report = None
        self.updated = 0.0
        super().__init__(address, LinkHandler)

    def snapshot(self):
        with self.lock:
            fresh = (self.report is not None and not self.disconnected.is_set()
                     and time.monotonic() - self.updated < REPORT_TTL)
            return validate_status({"connector": True, "accounts": self.report} if fresh else None)

    def submit(self, command):
        if self.disconnected.is_set():
            return False
        with self.lock:
            self.commands.append(command)
        self.wake.set()
        return True

    def exchange(self, command):
        self.writer.write(json.dumps(command, separators=(",", ":")).encode() + b"\n")
        self.writer.flush()
        if not select.select([self.reader], [], [], EXCHANGE_TIMEOUT)[0]:
            raise ValueError("Host timed out")
        report = validate_report(read_message(self.reader))
        with self.lock:
            self.report, self.updated = report, time.monotonic()

    def run(self):
        """Send queued commands, or a status poll every few seconds, until the host goes away."""
        while not self.disconnected.is_set():
            self.wake.clear()
            with self.lock:
                command = self.commands.popleft() if self.commands else "status"
                pending = bool(self.commands)
            try:
                self.exchange(command)
            except (OSError, ValueError, RecursionError):
                self.disconnected.set()
                break
            if not pending:
                self.wake.wait(POLL_SECONDS)


def main():
    try:
        with ConnectorLink() as link:
            threading.Thread(target=link.serve_forever, daemon=True).start()
            try:
                link.run()
            finally:
                link.shutdown()
    except OSError as exc:
        sys.exit(3 if exc.errno == errno.EADDRINUSE else 1)


if __name__ == "__main__":
    main()
