"""Private Linux socket to the signed-in host's Claude Code Docker exec stream."""

import errno
import json
import select
import socket
import sys
import threading
from socketserver import StreamRequestHandler, ThreadingUnixStreamServer

from codevisor.sandbox.confirm_protocol import SPEC_MAX_RESPONSE, SPEC_TIMEOUT, parse_spec_result, validate_spec_request
from codevisor.review.review_protocol import CLAUDE_CODE_TIMEOUT, MAX_BYTES, parse_reviews, validate_facts
from codevisor.review.summary_protocol import SUMMARY_MAX_RESPONSE, SUMMARY_TIMEOUT, parse_summary_result, validate_summary_input
from codevisor.review.triage_protocol import (TRIAGE_MAX_REQUEST, TRIAGE_MAX_RESPONSE, TRIAGE_TIMEOUT,
                             parse_triage_result, validate_bundle)
from codevisor.review.validator_protocol import (VALIDATOR_MAX_REQUEST, VALIDATOR_MAX_RESPONSE, VALIDATOR_TIMEOUT,
                                parse_validator_result, validate_validator_bundle)


# Abstract Unix sockets are local to this container's network namespace.
ADDRESS = "\0codevisor-claude"
ADDRESSES = {"claude_code": ADDRESS, "claude_code_opus": "\0codevisor-claude-opus"}
ENVELOPE = 4096
FACTS_LIMITS = (MAX_BYTES + ENVELOPE, MAX_BYTES)
TRIAGE_LIMITS = (TRIAGE_MAX_REQUEST + ENVELOPE, TRIAGE_MAX_RESPONSE)
STATUS_LIMIT = 1024


def send_request(payload, timeout=0.35, address=ADDRESS, limit=TRIAGE_MAX_REQUEST + ENVELOPE):
    """Ask the link; the answer is bounded by the request kind (status, facts, triage, ...)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(address)
        client.sendall(json.dumps(payload, separators=(",", ":")).encode() + b"\n")
        with client.makefile("rb") as stream:
            reply_limit = {"triage": TRIAGE_LIMITS[1], "facts": MAX_BYTES,
                           "summary": SUMMARY_MAX_RESPONSE, "spec": SPEC_MAX_RESPONSE,
                           "validator": VALIDATOR_MAX_RESPONSE}.get(_kind(payload), STATUS_LIMIT)
            return read_message(stream, reply_limit)


def _kind(payload):
    return payload.get("kind") if isinstance(payload, dict) else payload


def read_message(stream, limit):
    line = stream.readline(limit + 1)
    if len(line) > limit or not line.endswith(b"\n"):
        raise ValueError("Invalid or disconnected Claude stream")
    return json.loads(line)


class LinkHandler(StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        try:
            request = read_message(self.rfile, max(TRIAGE_MAX_REQUEST, VALIDATOR_MAX_REQUEST) + ENVELOPE)
            result = None
            server = self.server
            if request == "status":
                result = server.model
            elif isinstance(request, dict) and request.get("model") == server.model:
                if request.keys() == {"kind", "facts", "model"} and request["kind"] == "facts" \
                        and validate_facts(request["facts"]):
                    result = server.exchange({"kind": "facts", "facts": request["facts"]},
                                             CLAUDE_CODE_TIMEOUT - 2, MAX_BYTES)
                    parse_reviews(result, request["facts"])
                elif request.keys() == {"kind", "bundle", "model"} and request["kind"] == "triage" \
                        and validate_bundle(request["bundle"]):
                    bundle = request["bundle"]
                    result = server.exchange({"kind": "triage", "model": server.model, "bundle": bundle},
                                             TRIAGE_TIMEOUT + 10, TRIAGE_MAX_RESPONSE)
                    result = parse_triage_result(bundle, result)
                    if result["model"] != server.model:
                        raise ValueError("Unexpected model")
                elif request.keys() == {"kind", "bundle", "model"} and request["kind"] == "validator" \
                        and validate_validator_bundle(request["bundle"]):
                    bundle = request["bundle"]
                    result = server.exchange({"kind": "validator", "model": server.model, "bundle": bundle},
                                             VALIDATOR_TIMEOUT + 10, VALIDATOR_MAX_RESPONSE)
                    result = parse_validator_result(bundle, result)
                    if result["model"] != server.model:
                        raise ValueError("Unexpected model")
                elif request.keys() == {"kind", "input", "model"} and request["kind"] == "summary" \
                        and validate_summary_input(request["input"]):
                    digest = request["input"]
                    result = server.exchange({"kind": "summary", "model": server.model, "input": digest},
                                             SUMMARY_TIMEOUT + 10, SUMMARY_MAX_RESPONSE)
                    result = parse_summary_result(digest, result)
                    if result["model"] != server.model:
                        raise ValueError("Unexpected model")
                elif request.keys() == {"kind", "request", "model"} and request["kind"] == "spec" \
                        and validate_spec_request(request["request"]):
                    spec = request["request"]
                    result = server.exchange({"kind": "spec", "model": server.model, "request": spec},
                                             SPEC_TIMEOUT + 10, SPEC_MAX_RESPONSE)
                    result = parse_spec_result(spec, result)
                    if result["model"] != server.model:
                        raise ValueError("Unexpected model")
            self.wfile.write(json.dumps(result, separators=(",", ":")).encode() + b"\n")
        except (OSError, ValueError, RecursionError):
            pass


class ClaudeLink(ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, model, address=ADDRESS):
        self.model = model
        self.lock = threading.Lock()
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
    provider = sys.argv[2] if len(sys.argv) > 2 else "claude_code"
    if provider not in ADDRESSES:
        sys.exit(2)
    try:
        with ClaudeLink(sys.argv[1], ADDRESSES[provider]) as link:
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
