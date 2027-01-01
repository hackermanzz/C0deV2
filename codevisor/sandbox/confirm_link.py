"""Private Unix socket between the review broker and the Docker sandbox service (connect_confirm.py).

The sandbox service owns the socket on a volume that only it and the broker mount. Each connection carries one
JSON line: "status", {"kind": "run", "request": ...}, {"kind": "start", "request": ...} (start a standalone
application), {"kind": "poc", "request": ...} (run a PoC, generated or edited by the operator, in a kept sandbox), {"kind": "close", "run_id":
...}, {"kind": "query_log", "run_id": ..., "search": ...} or {"kind": "state", "run_id": ...} (do the containers of a
kept sandbox run), and one JSON line back.
"""

import json
import socket
import subprocess
import threading
from socketserver import StreamRequestHandler, ThreadingUnixStreamServer

from codevisor.sandbox.confirm_protocol import (CONFIRM_MAX_REQUEST, CONFIRM_MAX_RESPONSE, QUERY_SEARCH_LIMIT, RUN_ID,
                                                START_MAX_REQUEST, validate_result, validate_save_database, validate_saved_answer,
                              validate_run_request, validate_start_request, validate_start_result)
from codevisor.sandbox.poc_plan import POC_MAX_REQUEST, validate_poc_request, validate_poc_result

ADDRESS = "/run/codevisor-confirm/confirm.sock"
ENVELOPE = 4096
STATUS_LIMIT = 1024
HELPER = {"helper": "connect_confirm", "version": 1}
BUSY = {"busy": True}


def send_request(payload, timeout=0.35, address=ADDRESS):
    """Ask the sandbox service: "status", or a "run", "start", "poc", "save_database", "close", "query_log" or "state" request (see the
    module docstring). The answer is bounded by the kind."""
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
            request = read_message(self.rfile, START_MAX_REQUEST + ENVELOPE)
            # Only a start and a run can carry the application's SQL statements. Their validation limits the size.
            # Only a PoC run can carry the operator's script.
            kind = request.get("kind") if isinstance(request, dict) else None
            limit = POC_MAX_REQUEST if kind == "poc" else CONFIRM_MAX_REQUEST
            if kind not in ("start", "run") and len(json.dumps(request, separators=(",", ":"))) > limit + ENVELOPE:
                raise ValueError("The request is too large")
            server = self.server
            result = None
            if request == "status":
                result = HELPER
            elif isinstance(request, dict) and request.keys() == {"kind", "request"} and request["kind"] == "run" \
                    and validate_run_request(request["request"]) is None:
                run = request["request"]
                if not server.running.acquire(blocking=False):
                    result = BUSY
                else:
                    try:
                        result = server.helper.handle(run)
                        validate_result(result, run["run_id"])
                    finally:
                        server.running.release()
            elif isinstance(request, dict) and request.keys() == {"kind", "request"} and request["kind"] == "start" \
                    and validate_start_request(request["request"]) is None:
                start = request["request"]
                if not server.running.acquire(blocking=False):
                    result = BUSY
                else:
                    try:
                        result = server.helper.start(start)
                        validate_start_result(result, start["run_id"])
                    finally:
                        server.running.release()
            elif isinstance(request, dict) and request.keys() == {"kind", "request"} and request["kind"] == "poc" \
                    and validate_poc_request(request["request"]) is None:
                poc = request["request"]
                if not server.running.acquire(blocking=False):
                    result = BUSY
                else:
                    try:
                        result = server.helper.poc(poc)
                        validate_poc_result(result, poc["run_id"])
                    finally:
                        server.running.release()
            elif isinstance(request, dict) and request.keys() == {"kind", "run_id"} and request["kind"] == "close" \
                    and isinstance(request["run_id"], str) and RUN_ID.fullmatch(request["run_id"]):
                # One sandbox operation at a time: while a test runs, End answers busy instead of waiting.
                if not server.running.acquire(blocking=False):
                    result = BUSY
                else:
                    try:
                        result = {"closed": True, "removed": server.helper.close(request["run_id"])}
                    except (OSError, ValueError, subprocess.SubprocessError):
                        result = {"closed": False, "removed": 0}
                    finally:
                        server.running.release()
            elif isinstance(request, dict) and request.keys() == {"kind", "request"} \
                    and request["kind"] == "save_database" and validate_save_database(request["request"]) is None:
                if not server.running.acquire(blocking=False):
                    result = BUSY
                else:
                    try:
                        result = validate_saved_answer(server.helper.save_database(request["request"]))
                    finally:
                        server.running.release()
            elif isinstance(request, dict) and request.keys() == {"kind", "run_id", "search"} \
                    and request["kind"] == "query_log" and isinstance(request["run_id"], str) \
                    and RUN_ID.fullmatch(request["run_id"]) and isinstance(request["search"], str) \
                    and len(request["search"]) <= QUERY_SEARCH_LIMIT:
                # Read-only, so it does not wait for a running test.
                try:
                    found = server.helper.query_log(request["run_id"], request["search"])
                except (OSError, ValueError, subprocess.SubprocessError):
                    found = None
                result = dict(found, found=True) if found else {"found": False, "log": "", "matched": 0, "shown": 0}
            elif isinstance(request, dict) and request.keys() == {"kind", "run_id"} and request["kind"] == "state" \
                    and isinstance(request["run_id"], str) and RUN_ID.fullmatch(request["run_id"]):
                # Read-only, so it does not wait for a running test. null: Docker did not answer.
                try:
                    result = {"running": server.helper.running(request["run_id"])}
                except (OSError, ValueError, subprocess.SubprocessError):
                    result = {"running": None}
            self.wfile.write(json.dumps(result, separators=(",", ":")).encode() + b"\n")
        except (OSError, ValueError, RecursionError):
            pass


class ConfirmLink(ThreadingUnixStreamServer):
    """Serves the broker's requests with `helper` (connect_confirm.Helper: handle(request), start(request),
    poc(request), save_database(request), close(run_id), query_log(run_id, search), running(run_id))."""

    daemon_threads = True

    def __init__(self, helper, address=ADDRESS):
        self.helper = helper
        self.running = threading.Lock()
        super().__init__(address, LinkHandler)
