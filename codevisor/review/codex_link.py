"""Private Linux socket between the broker and the accounts service's Codex models."""

import json
import socket
from socketserver import StreamRequestHandler

from codevisor.review.review_protocol import MAX_BYTES, parse_reviews, validate_facts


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
                result = self.server.models
            elif (isinstance(request, dict) and request.keys() == {"facts", "model"}
                  and request["model"] in [item["id"] for item in self.server.models] and validate_facts(request["facts"])):
                result = self.server.exchange(request)
                parse_reviews(result, request["facts"])
            self.wfile.write(json.dumps(result).encode() + b"\n")
        except (OSError, ValueError, RecursionError):
            pass
