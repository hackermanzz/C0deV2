"""Broker for a workstation Codex session and optional Claude integration."""

from http.client import HTTPSConnection, HTTPException
from http.server import BaseHTTPRequestHandler
from functools import partial
import json
import os
from pathlib import Path
from socketserver import ThreadingMixIn, UnixStreamServer
from threading import BoundedSemaphore

from codevisor.review.claude_link import (parse_spec_result, send_request as send_claude_request,
                         validate_spec_request)
from codevisor.sandbox.confirm_link import HELPER as CONFIRM_HELPER, send_request as send_confirm_request
from codevisor.sandbox.confirm_protocol import (CONFIRM_MAX_REQUEST, CONFIRM_TIMEOUT, QUERY_SEARCH_LIMIT, RUN_ID, SPEC_TIMEOUT,
                              START_MAX_REQUEST,
                              validate_result, validate_run_request, validate_save_database, validate_saved_answer,
                              validate_start_request, validate_start_result)
from codevisor.sandbox.poc_plan import POC_MAX_REQUEST, validate_poc_request, validate_poc_result
from codevisor.review.codex_link import send_request
from codevisor.review.review_protocol import (CLAUDE_CODE_OPUS_PROVIDER, CLAUDE_CODE_PROVIDER, CLAUDE_CODE_TIMEOUT, CODEX_TIMEOUT, MAX_BYTES,
                             MODEL_TIMEOUT, SYSTEM, parse_reviews, response_schema, valid_models, validate_facts)
from codevisor.review.summary_protocol import (SUMMARY_MAX_REQUEST, SUMMARY_TIMEOUT, parse_summary_result,
                              validate_summary_input)
from codevisor.review.triage_protocol import MODEL_ID, TRIAGE_MAX_REQUEST, TRIAGE_TIMEOUT, parse_triage_result, validate_bundle
from codevisor.review.validator_protocol import (VALIDATOR_MAX_REQUEST, VALIDATOR_TIMEOUT, parse_validator_result,
                                validate_validator_bundle)


SOCKET_PATH = "/run/codevisor-cloud/review.sock"
# Compose routes model requests to the bundled CLIs. Never switch accounts on an outage.
if models_dir := os.environ.get("CODEVISOR_ACCOUNT_MODELS"):
    send_request = partial(send_request, address=os.path.join(models_dir, "codex.sock"))
    send_claude_request = partial(send_claude_request, address=os.path.join(models_dir, CLAUDE_CODE_PROVIDER + ".sock"))

CONFIG = {
    "claude": ("ANTHROPIC_API_KEY", "CODEVISOR_CLAUDE_MODEL"),
}


def configured_providers():
    """Connected providers: {provider: (API key or None, [{"id", "label"}])}."""
    available = {}
    for provider, ask in (("codex", send_request), (CLAUDE_CODE_PROVIDER, send_claude_request)):
        try:
            models = ask("status")
            if valid_models(models):
                available[provider] = None, models
        except (OSError, ValueError, RecursionError):
            pass
    for provider, (key_var, model_var) in CONFIG.items():
        key = os.getenv(key_var, "").strip()
        model = os.getenv(model_var, "").strip()
        if key and key.isascii() and all(32 < ord(char) < 127 for char in key) and MODEL_ID.fullmatch(model):
            available[provider] = key, [{"id": model, "label": model}]
    return available


def current_provider(name):
    return CLAUDE_CODE_PROVIDER if name == CLAUDE_CODE_OPUS_PROVIDER else name


def requested_model(expected, models):
    """The model a request names, the default if it names none, or None if the account does not offer it."""
    if expected is None:
        return models[0]["id"]
    return expected if any(item["id"] == expected for item in models) else None


def _post(host, path, payload, headers):
    connection = HTTPSConnection(host, timeout=MODEL_TIMEOUT)
    try:
        connection.request("POST", path, json.dumps(payload), {"Content-Type": "application/json", **headers})
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError("Provider request failed")
            raw = response.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Provider response exceeded limit")
        return json.loads(raw)
    finally:
        connection.close()


def ask_provider(provider, key, model, facts):
    if provider == "codex":
        parsed = send_request({"model": model, "facts": facts}, timeout=CODEX_TIMEOUT - 1)
        parse_reviews(parsed, facts)
        return parsed
    if provider == CLAUDE_CODE_PROVIDER:
        parsed = send_claude_request({"kind": "facts", "model": model, "facts": facts},
                                     timeout=CLAUDE_CODE_TIMEOUT - 1)
        parse_reviews(parsed, facts)
        return parsed
    prompt = json.dumps(facts, separators=(",", ":"))
    schema = response_schema(facts)
    if provider == "claude":
        result = _post("api.anthropic.com", "/v1/messages", {
            "model": model, "system": SYSTEM, "max_tokens": 1200,
            "messages": [{"role": "user", "content": prompt}],
            "output_config": {"format": {"type": "json_schema", "schema": schema}},
        }, {"x-api-key": key, "anthropic-version": "2023-06-01"})
        parts = [block["text"] for block in result["content"] if block["type"] == "text"]
    else:
        raise ValueError("Unknown provider")
    parsed = json.loads("".join(parts))
    parse_reviews(parsed, facts)
    return parsed


def ask_triage(model, bundle):
    result = send_claude_request({"kind": "triage", "model": model, "bundle": bundle},
                                 timeout=TRIAGE_TIMEOUT + 15)
    return parse_triage_result(bundle, result)


def ask_summary(model, data):
    result = send_claude_request({"kind": "summary", "model": model, "input": data},
                                 timeout=SUMMARY_TIMEOUT + 15)
    return parse_summary_result(data, result)


def ask_spec(model, request):
    result = send_claude_request({"kind": "spec", "model": model, "request": request},
                                 timeout=SPEC_TIMEOUT + 15)
    return parse_spec_result(request, result)


def ask_validator(model, bundle):
    result = send_claude_request({"kind": "validator", "model": model, "bundle": bundle},
                                 timeout=VALIDATOR_TIMEOUT + 15)
    return parse_validator_result(bundle, result)


def confirm_connected():
    try:
        return send_confirm_request("status", timeout=1) == CONFIRM_HELPER
    except (OSError, ValueError, RecursionError):
        return False


class ReviewHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(2)
        super().setup()

    def log_message(self, *args):
        pass

    def reply(self, status, data):
        body = json.dumps(data).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self):
        if self.path == "/providers":
            self.reply(200, {key: models for key, (_, models) in configured_providers().items()})
        elif self.path == "/confirm/status":
            self.reply(200, {"connected": confirm_connected()})
        else:
            self.reply(404, {})

    def do_model(self, prefix, key, valid, limit, timeout, slot, ask):
        """One bounded request to a Claude Code model: ``{key: value}`` in, the validated model result out."""
        provider = current_provider(self.path.removeprefix(prefix))
        options = configured_providers()
        if provider != CLAUDE_CODE_PROVIDER or provider not in options:
            self.reply(404, {})
            return
        model = requested_model(self.headers.get("X-Codevisor-Model"), options[provider][1])
        if model is None:
            self.reply(409, {})
            return
        try:
            # The helper may spend `timeout` on one request; allow the whole round trip for this route.
            self.request.settimeout(timeout + 30)
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= limit:
                raise ValueError("Invalid request size")
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict) or body.keys() != {key} or not valid(body[key]):
                raise ValueError("Invalid request body")
        except (OSError, ValueError, RecursionError):
            self.reply(400, {})
            return
        if not slot.acquire(blocking=False):
            self.reply(503, {})
            return
        try:
            result = ask(model, body[key])
        except (OSError, HTTPException, ValueError, KeyError, IndexError, TypeError, RecursionError):
            self.reply(502, {})
            return
        finally:
            slot.release()
        self.reply(200, result)

    def do_confirm(self, kind, validate_request, validate_reply, max_request=CONFIRM_MAX_REQUEST):
        """One sandbox test ("run"), application start ("start") or PoC run ("poc"): validated request in,
        validated result out."""
        try:
            self.request.settimeout(CONFIRM_TIMEOUT + 30)
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= max_request:
                raise ValueError("Invalid request size")
            body = json.loads(self.rfile.read(size))
            if validate_request(body) is not None:
                raise ValueError("Invalid sandbox request")
        except (OSError, ValueError, RecursionError):
            self.reply(400, {})
            return
        if not confirm_connected():
            self.reply(404, {})
            return
        if not self.server.confirm.acquire(blocking=False):
            self.reply(503, {})
            return
        try:
            result = send_confirm_request({"kind": kind, "request": body}, timeout=CONFIRM_TIMEOUT + 15)
            if isinstance(result, dict) and result.get("busy") is True and len(result) == 1:
                self.reply(503, {})
                return
            validate_reply(result, body["run_id"])
        except (OSError, HTTPException, ValueError, KeyError, IndexError, TypeError, RecursionError):
            self.reply(502, {})
            return
        finally:
            self.server.confirm.release()
        self.reply(200, result)

    def do_confirm_close(self):
        """End a kept sandbox: 200 {"closed","removed"}, 503 while a test runs, 404 with no helper."""
        try:
            self.request.settimeout(240)
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= 256:
                raise ValueError("Invalid request size")
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict) or body.keys() != {"run_id"} or not isinstance(body["run_id"], str) \
                    or not RUN_ID.fullmatch(body["run_id"]):
                raise ValueError("Invalid close request")
        except (OSError, ValueError, RecursionError):
            self.reply(400, {})
            return
        if not confirm_connected():
            self.reply(404, {})
            return
        if not self.server.confirm.acquire(blocking=False):
            self.reply(503, {})
            return
        try:
            result = send_confirm_request({"kind": "close", "run_id": body["run_id"]}, timeout=200)
            if isinstance(result, dict) and result.get("busy") is True and len(result) == 1:
                self.reply(503, {})
                return
            if not (isinstance(result, dict) and result.keys() == {"closed", "removed"}
                    and isinstance(result["closed"], bool) and isinstance(result["removed"], int)):
                raise ValueError("Malformed close reply")
        except (OSError, HTTPException, ValueError, KeyError, TypeError, RecursionError):
            self.reply(502, {})
            return
        finally:
            self.server.confirm.release()
        self.reply(200, result)

    def do_confirm_save_database(self):
        """Keep the database of an open application: 200 {"saved", "detail"}, 503 while a test runs, 404 with no helper."""
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= 4096:
                raise ValueError("Invalid request size")
            body = json.loads(self.rfile.read(size))
            if validate_save_database(body) is not None:
                raise ValueError("Invalid request")
        except (OSError, ValueError, RecursionError):
            self.reply(400, {})
            return
        if not confirm_connected():
            self.reply(404, {})
            return
        if not self.server.confirm.acquire(blocking=False):
            self.reply(503, {})
            return
        try:
            result = send_confirm_request({"kind": "save_database", "request": body}, timeout=75)
            if isinstance(result, dict) and result.get("busy") is True and len(result) == 1:
                self.reply(503, {})
                return
            self.reply(200, validate_saved_answer(result))
        except (OSError, HTTPException, ValueError, KeyError, TypeError, RecursionError):
            self.reply(502, {})
        finally:
            self.server.confirm.release()

    def do_confirm_query_log(self):
        """A kept sandbox's query log: 200 {"found","log","matched","shown"}; 404 with no helper. Read-only, so it
        does not wait for a running test."""
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= 1024:
                raise ValueError("Invalid request size")
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict) or body.keys() != {"run_id", "search"} \
                    or not isinstance(body["run_id"], str) or not RUN_ID.fullmatch(body["run_id"]) \
                    or not isinstance(body["search"], str) or len(body["search"]) > QUERY_SEARCH_LIMIT:
                raise ValueError("Invalid query log request")
        except (OSError, ValueError, RecursionError):
            self.reply(400, {})
            return
        if not confirm_connected():
            self.reply(404, {})
            return
        try:
            result = send_confirm_request({"kind": "query_log", **body}, timeout=90)
            if not (isinstance(result, dict) and result.keys() == {"found", "log", "matched", "shown"}
                    and isinstance(result["found"], bool) and isinstance(result["log"], str)
                    and isinstance(result["matched"], int) and isinstance(result["shown"], int)):
                raise ValueError("Malformed query log reply")
        except (OSError, HTTPException, ValueError, KeyError, TypeError, RecursionError):
            self.reply(502, {})
            return
        self.reply(200, result)

    def do_confirm_state(self):
        """Whether a kept sandbox's containers run: 200 {"running": true|false|null}; 404 with no helper.
        Read-only, so it does not wait for a running test."""
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= 256:
                raise ValueError("Invalid request size")
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict) or body.keys() != {"run_id"} or not isinstance(body["run_id"], str) \
                    or not RUN_ID.fullmatch(body["run_id"]):
                raise ValueError("Invalid state request")
        except (OSError, ValueError, RecursionError):
            self.reply(400, {})
            return
        if not confirm_connected():
            self.reply(404, {})
            return
        try:
            result = send_confirm_request({"kind": "state", "run_id": body["run_id"]}, timeout=10)
            if not (isinstance(result, dict) and result.keys() == {"running"}
                    and (result["running"] is None or isinstance(result["running"], bool))):
                raise ValueError("Malformed state reply")
        except (OSError, HTTPException, ValueError, KeyError, TypeError, RecursionError):
            self.reply(502, {})
            return
        self.reply(200, result)

    def do_POST(self):
        if self.path == "/confirm/run":
            self.do_confirm("run", validate_run_request, validate_result, START_MAX_REQUEST)
            return
        if self.path == "/confirm/start":
            self.do_confirm("start", validate_start_request, validate_start_result, START_MAX_REQUEST)
            return
        if self.path == "/confirm/poc":
            self.do_confirm("poc", validate_poc_request, validate_poc_result, POC_MAX_REQUEST)
            return
        if self.path == "/confirm/close":
            self.do_confirm_close()
            return
        if self.path == "/confirm/save-database":
            self.do_confirm_save_database()
            return
        if self.path == "/confirm/query-log":
            self.do_confirm_query_log()
            return
        if self.path == "/confirm/state":
            self.do_confirm_state()
            return
        if self.path.startswith("/spec/"):
            self.do_model("/spec/", "request", validate_spec_request, TRIAGE_MAX_REQUEST, SPEC_TIMEOUT,
                          self.server.spec, ask_spec)
            return
        if self.path.startswith("/summary/"):
            self.do_model("/summary/", "input", validate_summary_input, SUMMARY_MAX_REQUEST, SUMMARY_TIMEOUT,
                          self.server.summary, ask_summary)
            return
        if self.path.startswith("/triage/"):
            self.do_model("/triage/", "bundle", validate_bundle, TRIAGE_MAX_REQUEST, TRIAGE_TIMEOUT,
                          self.server.triage, ask_triage)
            return
        if self.path.startswith("/validator/"):
            self.do_model("/validator/", "bundle", validate_validator_bundle, VALIDATOR_MAX_REQUEST,
                          VALIDATOR_TIMEOUT, self.server.validator, ask_validator)
            return
        provider = current_provider(self.path.removeprefix("/review/"))
        options = configured_providers()
        if not self.path.startswith("/review/") or provider not in options:
            self.reply(404, {})
            return
        key, models = options[provider]
        model = requested_model(self.headers.get("X-Codevisor-Model"), models)
        if model is None:
            self.reply(409, {})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= MAX_BYTES:
                raise ValueError("Invalid request size")
            facts = json.loads(self.rfile.read(size))
            if not validate_facts(facts):
                raise ValueError("Invalid review facts")
        except (OSError, ValueError, RecursionError):
            self.reply(400, {})
            return
        if not self.server.inference.acquire(blocking=False):
            self.reply(503, {})
            return
        try:
            result = ask_provider(provider, key, model, facts)
        except (OSError, HTTPException, ValueError, KeyError, IndexError, TypeError, RecursionError):
            self.reply(502, {})
            return
        finally:
            self.server.inference.release()
        self.reply(200, result)


class ReviewBroker(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True

    def __init__(self, path, handler=ReviewHandler):
        self.inference = BoundedSemaphore(1)
        self.triage = BoundedSemaphore(1)
        self.summary = BoundedSemaphore(1)
        self.spec = BoundedSemaphore(1)
        self.validator = BoundedSemaphore(1)
        self.confirm = BoundedSemaphore(1)
        super().__init__(path, handler)


def main():
    os.umask(0o077)
    Path(SOCKET_PATH).unlink(missing_ok=True)
    with ReviewBroker(SOCKET_PATH) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
