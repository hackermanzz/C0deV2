"""Private Linux socket between the broker and the accounts service's Claude Code models."""

import json
import socket
from socketserver import StreamRequestHandler

from codevisor.sandbox.confirm_protocol import SPEC_MAX_RESPONSE, SPEC_TIMEOUT, parse_spec_result, validate_spec_request
from codevisor.review.review_protocol import CLAUDE_CODE_TIMEOUT, MAX_BYTES, parse_reviews, validate_facts
from codevisor.review.summary_protocol import SUMMARY_MAX_RESPONSE, SUMMARY_TIMEOUT, parse_summary_result, validate_summary_input
from codevisor.review.triage_protocol import (TRIAGE_MAX_REQUEST, TRIAGE_MAX_RESPONSE, TRIAGE_TIMEOUT,
                             parse_triage_result, validate_bundle)
from codevisor.review.validator_protocol import (VALIDATOR_MAX_REQUEST, VALIDATOR_MAX_RESPONSE, VALIDATOR_TIMEOUT,
                                parse_validator_result, validate_validator_bundle)


# Abstract Unix sockets are local to this container's network namespace.
ADDRESS = "\0codevisor-claude"
ENVELOPE = 4096
FACTS_LIMITS = (MAX_BYTES + ENVELOPE, MAX_BYTES)
TRIAGE_LIMITS = (TRIAGE_MAX_REQUEST + ENVELOPE, TRIAGE_MAX_RESPONSE)


def send_request(payload, timeout=0.35, address=ADDRESS, limit=TRIAGE_MAX_REQUEST + ENVELOPE):
    """Ask the link; the answer is bounded by the request kind (status, facts, triage, ...)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(address)
        client.sendall(json.dumps(payload, separators=(",", ":")).encode() + b"\n")
        with client.makefile("rb") as stream:
            reply_limit = {"triage": TRIAGE_LIMITS[1], "facts": MAX_BYTES,
                           "summary": SUMMARY_MAX_RESPONSE, "spec": SPEC_MAX_RESPONSE,
                           "validator": VALIDATOR_MAX_RESPONSE}.get(_kind(payload), MAX_BYTES)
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
                result = server.models
            elif isinstance(request, dict) and request.get("model") in [item["id"] for item in server.models]:
                model = request["model"]
                if request.keys() == {"kind", "facts", "model"} and request["kind"] == "facts" \
                        and validate_facts(request["facts"]):
                    result = server.exchange({"kind": "facts", "model": model, "facts": request["facts"]},
                                             CLAUDE_CODE_TIMEOUT - 2, MAX_BYTES)
                    parse_reviews(result, request["facts"])
                elif request.keys() == {"kind", "bundle", "model"} and request["kind"] == "triage" \
                        and validate_bundle(request["bundle"]):
                    bundle = request["bundle"]
                    result = server.exchange({"kind": "triage", "model": model, "bundle": bundle},
                                             TRIAGE_TIMEOUT + 10, TRIAGE_MAX_RESPONSE)
                    result = parse_triage_result(bundle, result)
                    if result["model"] != model:
                        raise ValueError("Unexpected model")
                elif request.keys() == {"kind", "bundle", "model"} and request["kind"] == "validator" \
                        and validate_validator_bundle(request["bundle"]):
                    bundle = request["bundle"]
                    result = server.exchange({"kind": "validator", "model": model, "bundle": bundle},
                                             VALIDATOR_TIMEOUT + 10, VALIDATOR_MAX_RESPONSE)
                    result = parse_validator_result(bundle, result)
                    if result["model"] != model:
                        raise ValueError("Unexpected model")
                elif request.keys() == {"kind", "input", "model"} and request["kind"] == "summary" \
                        and validate_summary_input(request["input"]):
                    digest = request["input"]
                    result = server.exchange({"kind": "summary", "model": model, "input": digest},
                                             SUMMARY_TIMEOUT + 10, SUMMARY_MAX_RESPONSE)
                    result = parse_summary_result(digest, result)
                    if result["model"] != model:
                        raise ValueError("Unexpected model")
                elif request.keys() == {"kind", "request", "model"} and request["kind"] == "spec" \
                        and validate_spec_request(request["request"]):
                    spec = request["request"]
                    result = server.exchange({"kind": "spec", "model": model, "request": spec},
                                             SPEC_TIMEOUT + 10, SPEC_MAX_RESPONSE)
                    result = parse_spec_result(spec, result)
                    if result["model"] != model:
                        raise ValueError("Unexpected model")
            self.wfile.write(json.dumps(result, separators=(",", ":")).encode() + b"\n")
        except (OSError, ValueError, RecursionError):
            pass
