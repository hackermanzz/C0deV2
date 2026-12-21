"""Private Linux socket to the signed-in host's Docker exec stream."""

import errno
import json
import select
import socket
import sys
import threading
from socketserver import StreamRequestHandler, ThreadingUnixStreamServer

from codevisor.review.review_protocol import MAX_BYTES, CODEX_TIMEOUT, parse_reviews, validate_facts


# Abstract Unix sockets are local to this container's network namespace.
ADDRESS = "\0codevisor-chatgpt"


def send_request(payload, timeout=0.35, address=ADDRESS):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(address)
        client.sendall(json.dumps(payload).encode() + b"\n")
        with client.makefile("rb") as stream:
            return read_message(stream)


def read_message(stream):
    line = stream.readline(MAX_BYTES + 1)
    if len(line) > MAX_BYTES or not line.endswith(b"\n"):
        raise ValueError("Invalid or disconnected Codex stream")
    return json.loads(line)


class LinkHandler(StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(2)
        try:
            request = read_message(self.rfile)
            result = None
            if request == "status":
                result = self.server.model
            elif (isinstance(request, dict) and request.keys() == {"facts", "model"}
                  and request["model"] == self.server.model and validate_facts(request["facts"])):
                result = self.server.exchange(request["facts"])
                parse_reviews(result, request["facts"])
            self.wfile.write(json.dumps(result).encode() + b"\n")
        except (OSError, ValueError, RecursionError):
            pass


class CodexLink(ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, model, address=ADDRESS):
        self.model = model
        self.lock = threading.Lock()
        self.disconnected = threading.Event()
        super().__init__(address, LinkHandler)

    def exchange(self, request):
        with self.lock:
            if self.disconnected.is_set():
                raise ValueError("Host disconnected")
            try:
                print(json.dumps(request, separators=(",", ":")), flush=True)
                if not select.select([sys.stdin.buffer], [], [], CODEX_TIMEOUT - 2)[0]:
                    raise ValueError("Host timed out")
                return read_message(sys.stdin.buffer)
            except (OSError, ValueError, RecursionError):
                self.disconnected.set()
                raise


def main():
    try:
        with CodexLink(sys.argv[1]) as link:
            threading.Thread(target=link.serve_forever, daemon=True).start()
            try:
                while link.exchange("status") == link.model:
                    if link.disconnected.wait(10):
                        break
            finally:
                link.shutdown()
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            sys.exit(3)
        sys.exit(1)
    except (ValueError, RecursionError):
        sys.exit(1)


if __name__ == "__main__":
    main()
