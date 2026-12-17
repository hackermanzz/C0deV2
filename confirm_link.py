"""Private Linux socket to the host's dynamic confirmation helper (runs via `docker exec -i`)."""

import errno
import json
import select
import socket
import sys
import threading
from socketserver import StreamRequestHandler, ThreadingUnixStreamServer

from confirm_protocol import (CONFIRM_MAX_REQUEST, CONFIRM_MAX_RESPONSE, CONFIRM_TIMEOUT, validate_result,
                              validate_run_request)

# Abstract Unix sockets are local to this container's network namespace.
ADDRESS = "\0codevisor-confirm"
ENVELOPE = 4096
STATUS_LIMIT = 1024
POLL_SECONDS = 10
HELPER = {"helper": "connect_confirm", "version": 1}
BUSY = {"busy": True}


def send_request(payload, timeout=0.35, address=ADDRESS):
    """Ask the link: "status" or {"kind": "run", "request": ...}; the answer is bounded by the kind."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(address)
        client.sendall(json.dumps(payload, separators=(",", ":")).encode() + b"\n")
        with client.makefile("rb") as stream:
            limit = CONFIRM_MAX_RESPONSE if isinstance(payload, dict) else STATUS_LIMIT
            return read_message(stream, limit)


def read_message(stream, limit):
    line = stream.readline(limit + 1)
    if len(line) > limit or not line.endswith(b"\n"):
        raise ValueError("Invalid or disconnected confirmation stream")
    return json.loads(line)


class LinkHandler(StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        try:
            request = read_message(self.rfile, CONFIRM_MAX_REQUEST + ENVELOPE)
            server = self.server
            result = None
            if request == "status":
                result = server.helper
            elif isinstance(request, dict) and request.keys() == {"kind", "request"} and request["kind"] == "run" \
                    and validate_run_request(request["request"]) is None:
                run = request["request"]
                if not server.running.acquire(blocking=False):
                    result = BUSY
                else:
                    try:
                        result = server.exchange({"kind": "run", "request": run}, CONFIRM_TIMEOUT + 10,
                                                 CONFIRM_MAX_RESPONSE)
                        validate_result(result, run["run_id"])
                    finally:
                        server.running.release()
            self.wfile.write(json.dumps(result, separators=(",", ":")).encode() + b"\n")
        except (OSError, ValueError, RecursionError):
            pass


class ConfirmLink(ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, address=ADDRESS):
        self.helper = None
        self.lock = threading.Lock()
        self.running = threading.Lock()
        self.disconnected = threading.Event()
        super().__init__(address, LinkHandler)

    def exchange(self, request, timeout=20, limit=STATUS_LIMIT):
        with self.lock:
            if self.disconnected.is_set():
                raise ValueError("Host disconnected")
            try:
                print(json.dumps(request, separators=(",", ":")), flush=True)
                if not select.select([sys.stdin.buffer], [], [], timeout)[0]:
                    raise ValueError("Host timed out")
                return read_message(sys.stdin.buffer, limit)
            except (OSError, ValueError, RecursionError):
                self.disconnected.set()
                raise


def main():
    try:
        with ConfirmLink() as link:
            threading.Thread(target=link.serve_forever, daemon=True).start()
            try:
                while True:
                    reply = link.exchange("status")
                    if reply != HELPER:
                        break
                    link.helper = reply
                    if link.disconnected.wait(POLL_SECONDS):
                        break
            finally:
                link.helper = None
                link.shutdown()
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            sys.exit(3)
        sys.exit(1)
    except (ValueError, RecursionError):
        sys.exit(1)


if __name__ == "__main__":
    main()
