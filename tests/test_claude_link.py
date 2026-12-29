"""Claude Code link and broker routes, through real Unix sockets with a fake accounts service."""

from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
from socketserver import ThreadingUnixStreamServer
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch

from codevisor.review import claude_link
from codevisor.sandbox.confirm_protocol import SPEC_MAX_RESPONSE
from codevisor.review.claude_link import LinkHandler, send_request
from codevisor.review.review_broker import ReviewBroker, configured_providers
from codevisor.review.summary_protocol import SUMMARY_MAX_RESPONSE, build_summary_input
from codevisor.review.triage_protocol import TRIAGE_MAX_REQUEST, TRIAGE_MAX_RESPONSE

FACTS = [{"id": 1, "kind": "input", "category": "headers", "rule": "server_header"},
         {"id": 2, "kind": "control", "shape": "project_return", "operation": "escape"}]
REVIEWS = {"record_1": {"focus": "entry_boundary", "check": "syntax"},
           "record_2": {"focus": "custom", "check": "encoding"}}
MODEL = "claude-fixture"
FID = "F" + "cd" * 8
BUNDLE = {"schema": 1, "finding": {"id": FID},
          "files": {"a.php": {"sha256": "0" * 64, "text": "<?php\necho $_GET['a'];\n", "lines": 2,
                              "partial": False, "windows": []}},
          "functions": [], "calls": [], "guards": [], "entries": [], "limitations": [], "truncated": False}
VERDICT = {"finding_id": FID, "verdict": "likely_true_positive", "confidence": "high", "summary": "Reflected.",
           "reasons": ["No escaping."], "evidence": [{"path": "a.php", "start_line": 2, "end_line": 2, "note": "sink"}],
           "check_first": "Open the page.", "fp_cause": None}
RESULT = {"verdict": VERDICT, "model": MODEL, "duration_ms": 900, "tool_calls": 3}
DIGEST = build_summary_input({"findings": [
    {"id": FID, "severity": "high", "confidence": "high", "class": "xss", "cwe": "CWE-79", "title": "Reflected XSS",
     "priority": 5, "sink": {"path": "a.php", "span": {"start_line": 2}}, "reachability": {"exposure": "unknown"}}]})
SUMMARY = {"overview": "One high risk issue.", "next_step": "Escape the output.",
           "issues": [{"title": "Reflected XSS", "severity": "high", "finding_ids": [FID], "explanation": "Echoed."}]}
SUMMARY_RESULT = {"summary": SUMMARY, "model": MODEL, "duration_ms": 700}

CFINDING = {"id": FID, "class": "sqli", "rule": "sqli.wpdb", "title": "SQL injection",
            "entries": [{"id": "E1", "kind": "wp_ajax_nopriv", "hook": "wp_ajax_nopriv_x", "route": None,
                         "methods": None, "unauthenticated": True}],
            "sink": {"path": "a.php", "line": 2, "name": "get_results"}}
CSPEC = {"template": "wp_ajax", "entry_id": "E1", "role": "anonymous", "action": "x", "route": None,
         "method": "GET", "shortcode": None, "nonce": None,
         "params": [{"name": "t", "value": "{{MARKER_SQL}}", "location": "query"}], "fixtures": [],
         "oracle": {"kind": "query_log", "compare_role": None, "observe": None},
         "rationale": "Send the marker into the query.",
         "manual": {"setup": [], "steps": ["Open {{SITE_URL}}.", "Send the request."], "vulnerable_if": "The marker appears.", "safe_if": "It does not."}, "screenshots": []}
SPEC_REQUEST = {"finding": CFINDING, "bundle": BUNDLE, "rejections": []}
SPEC_RESULT = {"spec": CSPEC, "model": MODEL, "duration_ms": 800}

VID = "V" + "ef" * 8
VBUNDLE = {"schema": 1, "function": {"id": VID, "name": "clean", "path": "a.php",
                                     "span": {"start_line": 1, "end_line": 2}, "parameters": ["v"],
                                     "call_sites": []},
           "files": BUNDLE["files"], "functions": [], "calls": [], "guards": [], "entries": [], "limitations": [],
           "truncated": False}
REVIEW = {"function_id": VID, "kind": "returns_clean", "parameter": 0, "classes": ["xss"], "confidence": "high",
          "gaps": [], "reasons": ["Encoded."],
          "evidence": [{"path": "a.php", "start_line": 2, "end_line": 2, "note": "return"}]}
VRESULT = {"review": REVIEW, "model": MODEL, "duration_ms": 600, "tool_calls": 2}


class UnixHTTP(HTTPConnection):
    def __init__(self, path, timeout=30):
        super().__init__("localhost", timeout=timeout)
        self.path_ = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path_)


class ModelServer(ThreadingUnixStreamServer):
    """Stands for the accounts service; tests replace `exchange`."""

    daemon_threads = True

    def __init__(self, address):
        self.models = [{"id": MODEL, "label": "Test model"}]
        super().__init__(address, LinkHandler)

    def exchange(self, request, timeout, limit):
        raise ValueError("Not replaced by the test")


class Environment:
    """A broker plus a Claude link whose account side is replaced by `link.exchange` patches."""

    def __init__(self, test):
        folder = TemporaryDirectory()
        test.addCleanup(folder.cleanup)
        self.path = str(Path(folder.name) / "review.sock")
        self.address = str(Path(folder.name) / "claude.sock")
        self.link = ModelServer(self.address)
        self.broker = ReviewBroker(self.path)
        def relay(payload, **kw):
            return send_request(payload, address=self.address, **kw)
        patcher = patch("codevisor.review.review_broker.send_claude_request", relay)
        patcher.start()
        no_codex = patch("codevisor.review.review_broker.send_request", side_effect=ConnectionRefusedError)
        no_codex.start()
        self.threads = [Thread(target=self.link.serve_forever, daemon=True),
                        Thread(target=self.broker.serve_forever, daemon=True)]
        for thread in self.threads:
            thread.start()

        def stop():
            patcher.stop()
            no_codex.stop()
            self.link.shutdown()
            self.broker.shutdown()
            self.link.server_close()
            self.broker.server_close()
        test.addCleanup(stop)

    def request(self, method, path, body=None, headers=None, raw=None):
        connection = UnixHTTP(self.path)
        try:
            data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
            connection.request(method, path, data, headers or {})
            response = connection.getresponse()
            payload = response.read()
            return response.status, (json.loads(payload) if payload else None)
        finally:
            connection.close()


class LinkTests(unittest.TestCase):
    def setUp(self):
        self.env = Environment(self)

    def ask(self, payload, **kwargs):
        return send_request(payload, address=self.env.address, timeout=5, **kwargs)

    def test_status_and_facts_relay(self):
        self.assertEqual(self.ask("status"), [{"id": MODEL, "label": "Test model"}])
        with patch.object(self.env.link, "exchange", return_value=REVIEWS) as exchange:
            self.assertEqual(self.ask({"kind": "facts", "model": MODEL, "facts": FACTS}), REVIEWS)
            self.assertEqual(exchange.call_args.args[0], {"kind": "facts", "model": MODEL, "facts": FACTS})
            self.assertLessEqual(exchange.call_args.args[1], claude_link.CLAUDE_CODE_TIMEOUT)
            self.assertIsNone(self.ask({"kind": "facts", "model": "other", "facts": FACTS}))
            self.assertIsNone(self.ask({"kind": "facts", "model": MODEL, "facts": [{**FACTS[0], "path": "x"}]}))
            self.assertIsNone(self.ask({"kind": "facts", "model": MODEL, "facts": FACTS, "extra": 1}))
            self.assertIsNone(self.ask({"model": MODEL, "facts": FACTS}))
            self.assertEqual(exchange.call_count, 1)
            exchange.return_value = {"record_9": {}}
            with self.assertRaises(ValueError):
                self.ask({"kind": "facts", "model": MODEL, "facts": FACTS})

    def test_triage_relay_validates_both_directions(self):
        request = {"kind": "triage", "model": MODEL, "bundle": BUNDLE}
        with patch.object(self.env.link, "exchange", return_value=RESULT) as exchange:
            self.assertEqual(self.ask(request), RESULT)
            sent = exchange.call_args.args[0]
            self.assertEqual(sent, {"kind": "triage", "model": MODEL, "bundle": BUNDLE})
            self.assertGreaterEqual(exchange.call_args.args[1], 240)
            self.assertEqual(exchange.call_args.args[2], TRIAGE_MAX_RESPONSE)
            self.assertIsNone(self.ask({**request, "model": "other"}))
            self.assertIsNone(self.ask({**request, "bundle": {**BUNDLE, "schema": 2}}))
            self.assertIsNone(self.ask({**request, "extra": 1}))
            self.assertEqual(exchange.call_count, 1)
            for bad in ({**RESULT, "verdict": {**VERDICT, "finding_id": "F" + "1" * 16}},
                        {**RESULT, "model": "different"},
                        {**RESULT, "verdict": {**VERDICT, "evidence": [
                            {"path": "../etc/passwd", "start_line": 1, "end_line": 1, "note": ""}]}},
                        {"verdict": VERDICT}, None):
                exchange.return_value = bad
                with self.assertRaises(ValueError):
                    self.ask(request)

    def test_summary_relay_validates_both_directions(self):
        request = {"kind": "summary", "model": MODEL, "input": DIGEST}
        with patch.object(self.env.link, "exchange", return_value=SUMMARY_RESULT) as exchange:
            self.assertEqual(self.ask(request), SUMMARY_RESULT)
            self.assertEqual(exchange.call_args.args[0], {"kind": "summary", "model": MODEL, "input": DIGEST})
            self.assertEqual(exchange.call_args.args[2], SUMMARY_MAX_RESPONSE)
            self.assertIsNone(self.ask({**request, "model": "other"}))
            self.assertIsNone(self.ask({**request, "input": {**DIGEST, "schema": 2}}))
            self.assertIsNone(self.ask({**request, "extra": 1}))
            self.assertEqual(exchange.call_count, 1)
            ghost = {**SUMMARY, "issues": [{**SUMMARY["issues"][0], "finding_ids": ["F" + "9" * 16]}]}
            for bad in ({**SUMMARY_RESULT, "summary": ghost}, {**SUMMARY_RESULT, "model": "different"},
                        {"summary": SUMMARY}, None):
                exchange.return_value = bad
                with self.assertRaises(ValueError):
                    self.ask(request)

    def test_spec_relay_validates_both_directions(self):
        request = {"kind": "spec", "model": MODEL, "request": SPEC_REQUEST}
        with patch.object(self.env.link, "exchange", return_value=SPEC_RESULT) as exchange:
            self.assertEqual(self.ask(request), SPEC_RESULT)
            self.assertEqual(exchange.call_args.args[0], request)
            self.assertGreaterEqual(exchange.call_args.args[1], 240)
            self.assertEqual(exchange.call_args.args[2], SPEC_MAX_RESPONSE)
            self.assertIsNone(self.ask({**request, "model": "other"}))
            self.assertIsNone(self.ask({**request, "extra": 1}))
            for bad in ({**SPEC_REQUEST, "bundle": {**BUNDLE, "schema": 2}}, {**SPEC_REQUEST, "extra": 1},
                        {**SPEC_REQUEST, "finding": {**CFINDING, "id": "F" + "9" * 16}},
                        {**SPEC_REQUEST, "finding": {**CFINDING, "class": "nothing"}},
                        {**SPEC_REQUEST, "rejections": [1]}):
                self.assertIsNone(self.ask({**request, "request": bad}))
            self.assertEqual(exchange.call_count, 1)
            rejection = {"spec": None, "model": MODEL, "duration_ms": 5, "rejection": "route must be null."}
            exchange.return_value = rejection
            self.assertEqual(self.ask(request), rejection)
            for bad in ({**SPEC_RESULT, "spec": {**CSPEC, "action": "wrong"}}, {**SPEC_RESULT, "model": "different"},
                        {**SPEC_RESULT, "rejection": "x"}, {"spec": None, "model": MODEL, "duration_ms": 1},
                        {"spec": CSPEC}, None):
                exchange.return_value = bad
                with self.assertRaises(ValueError):
                    self.ask(request)

    def test_validator_relay_validates_both_directions(self):
        request = {"kind": "validator", "model": MODEL, "bundle": VBUNDLE}
        with patch.object(self.env.link, "exchange", return_value=VRESULT) as exchange:
            self.assertEqual(self.ask(request), VRESULT)
            self.assertEqual(exchange.call_args.args[0], request)
            self.assertGreaterEqual(exchange.call_args.args[1], 240)
            self.assertEqual(exchange.call_args.args[2], TRIAGE_MAX_RESPONSE)
            for bad in ({**request, "model": "other"}, {**request, "extra": 1}, {**request, "bundle": BUNDLE},
                        {**request, "kind": "triage"}):
                self.assertIsNone(self.ask(bad))
            self.assertEqual(exchange.call_count, 1)
            for bad in ({**VRESULT, "review": {**REVIEW, "function_id": "V" + "1" * 16}},
                        {**VRESULT, "model": "different"}, {"review": REVIEW}, None):
                exchange.return_value = bad
                with self.assertRaises(ValueError):
                    self.ask(request)

    def test_oversize_bundles_are_refused_before_the_host_sees_them(self):
        big = {**BUNDLE, "files": {"a.php": {"text": "x" * (4 * 1024 * 1024)}}}
        with patch.object(self.env.link, "exchange", return_value=RESULT) as exchange:
            self.assertIsNone(self.ask({"kind": "triage", "model": MODEL, "bundle": big}))
            exchange.assert_not_called()
            absurd = {"kind": "triage", "model": MODEL, "bundle": {"pad": "x" * (5 * 1024 * 1024)}}
            with self.assertRaises((ValueError, OSError)):
                self.ask(absurd)
            exchange.assert_not_called()
            nearly = {**BUNDLE, "files": {"a.php": {"text": "x" * (4 * 1024 * 1024 - 2048), "lines": 2}}}
            self.assertEqual(self.ask({"kind": "triage", "model": MODEL, "bundle": nearly}), RESULT)
            exchange.assert_called_once()

    def test_limits_are_separate_per_kind(self):
        self.assertGreater(TRIAGE_MAX_REQUEST, 4 * 1024 * 1024)
        self.assertEqual(claude_link.FACTS_LIMITS[1], 24_576)
        self.assertEqual(claude_link.TRIAGE_LIMITS[1], 32 * 1024)
        self.assertEqual(claude_link.ADDRESS, "\0codevisor-claude")


class SeveralModelsTests(unittest.TestCase):
    """One account serves every model of its list; each request names the model."""

    OTHER = "claude-opus-test[1m]"

    def setUp(self):
        self.env = Environment(self)
        self.env.link.models = [{"id": MODEL, "label": "First"}, {"id": self.OTHER, "label": "Second"}]

    def test_every_listed_model_is_offered_and_served(self):
        self.assertEqual(self.env.request("GET", "/providers"), (200, {"claude_code": self.env.link.models}))
        with patch.object(self.env.link, "exchange") as exchange:
            for headers, model in (({"X-Codevisor-Model": self.OTHER}, self.OTHER), ({"X-Codevisor-Model": MODEL}, MODEL),
                                   ({}, MODEL)):
                exchange.return_value = {**RESULT, "model": model}
                self.assertEqual(self.env.request("POST", "/triage/claude_code", {"bundle": BUNDLE}, headers),
                                 (200, exchange.return_value))
                self.assertEqual(exchange.call_args.args[0]["model"], model)
            exchange.return_value = REVIEWS
            self.assertEqual(self.env.request("POST", "/review/claude_code", FACTS, {"X-Codevisor-Model": self.OTHER})[0], 200)
            self.assertEqual(exchange.call_args.args[0]["model"], self.OTHER)
            exchange.return_value = {**RESULT, "model": MODEL}  # an answer from another model than the chosen one
            self.assertEqual(self.env.request("POST", "/triage/claude_code", {"bundle": BUNDLE},
                                              {"X-Codevisor-Model": self.OTHER})[0], 502)

    def test_every_request_kind_accepts_a_long_context_name(self):
        for path, body, result in (("/summary/", {"input": DIGEST}, SUMMARY_RESULT), ("/spec/", {"request": SPEC_REQUEST}, SPEC_RESULT),
                                   ("/validator/", {"bundle": VBUNDLE}, VRESULT)):
            with patch.object(self.env.link, "exchange", return_value={**result, "model": self.OTHER}):
                self.assertEqual(self.env.request("POST", path + "claude_code", body, {"X-Codevisor-Model": self.OTHER})[0],
                                 200, path)

    def test_jobs_of_older_revisions_use_the_same_account(self):
        with patch.object(self.env.link, "exchange", return_value={**RESULT, "model": self.OTHER}):
            self.assertEqual(self.env.request("POST", "/triage/claude_code_opus", {"bundle": BUNDLE},
                                              {"X-Codevisor-Model": self.OTHER})[0], 200)
            self.assertEqual(self.env.request("POST", "/triage/claude_code_opus", {"bundle": BUNDLE},
                                              {"X-Codevisor-Model": "gone"})[0], 409)

    def test_a_malformed_model_list_is_not_offered(self):
        good = {"id": MODEL, "label": "First"}
        for bad in ([], MODEL, None, [good, good], [{"id": "--flag", "label": "x"}], [{"id": MODEL, "label": ""}],
                    [{"id": MODEL, "label": "a\nb"}], [{"id": MODEL}], [{**good, "id": f"m{n}"} for n in range(41)]):
            self.env.link.models = bad
            with patch("codevisor.review.review_broker.send_claude_request", return_value=bad):
                self.assertNotIn("claude_code", configured_providers(), bad)


class BrokerRouteTests(unittest.TestCase):
    def setUp(self):
        self.env = Environment(self)

    def triage(self, body=None, headers=None, **kwargs):
        body = {"bundle": BUNDLE} if body is None and "raw" not in kwargs else body
        return self.env.request("POST", "/triage/claude_code", body, headers, **kwargs)

    def test_providers_lists_claude_code_when_the_link_reports_a_model(self):
        status, providers = self.env.request("GET", "/providers")
        self.assertEqual((status, providers), (200, {"claude_code": self.env.link.models}))
        self.assertEqual(configured_providers()["claude_code"], (None, self.env.link.models))
        self.env.link.shutdown()
        self.env.link.server_close()
        with patch("codevisor.review.review_broker.send_claude_request", side_effect=ConnectionRefusedError):
            self.assertNotIn("claude_code", configured_providers())

    def test_never_falls_back_to_an_api_key(self):
        with patch("codevisor.review.review_broker.send_claude_request", side_effect=ConnectionRefusedError), \
                patch.dict(os.environ, {"ANTHROPIC_API_KEY": "unused", "CODEVISOR_CLAUDE_MODEL": "claude-x"}):
            self.assertNotIn("claude_code", configured_providers())
            status, _ = self.env.request("POST", "/review/claude_code", FACTS)
            self.assertEqual(status, 404)

    def test_facts_use_the_existing_review_route(self):
        with patch.object(self.env.link, "exchange", return_value=REVIEWS) as exchange:
            status, body = self.env.request("POST", "/review/claude_code", FACTS,
                                            {"X-Codevisor-Model": MODEL})
            self.assertEqual((status, body), (200, REVIEWS))
            self.assertEqual(exchange.call_args.args[0]["kind"], "facts")
            self.assertEqual(self.env.request("POST", "/review/claude_code", FACTS,
                                              {"X-Codevisor-Model": "x"})[0], 409)
            self.assertEqual(self.env.request("POST", "/review/claude_code",
                                              [{**FACTS[0], "path": "private.php"}])[0], 400)
            exchange.return_value = {"record_9": {}}
            self.assertEqual(self.env.request("POST", "/review/claude_code", FACTS)[0], 502)

    def test_triage_success_and_model_header(self):
        with patch.object(self.env.link, "exchange", return_value=RESULT) as exchange:
            status, body = self.triage(headers={"X-Codevisor-Model": MODEL})
            self.assertEqual((status, body), (200, RESULT))
            self.assertEqual(self.triage()[0], 200)
            self.assertEqual(exchange.call_count, 2)
            self.assertEqual(self.triage(headers={"X-Codevisor-Model": "other"})[0], 409)
            self.assertEqual(exchange.call_count, 2)

    def test_summary_route(self):
        body = {"input": DIGEST}
        with patch.object(self.env.link, "exchange", return_value=SUMMARY_RESULT) as exchange:
            self.assertEqual(self.env.request("POST", "/summary/claude_code", body, {"X-Codevisor-Model": MODEL}),
                             (200, SUMMARY_RESULT))
            self.assertEqual(self.env.request("POST", "/summary/claude_code", body, {"X-Codevisor-Model": "x"})[0], 409)
            self.assertEqual(self.env.request("POST", "/summary/claude_code", {"input": {**DIGEST, "schema": 2}})[0], 400)
            self.assertEqual(self.env.request("POST", "/summary/claude_code", {"input": DIGEST, "x": 1})[0], 400)
            for path in ("/summary/codex", "/summary/claude", "/summary/"):
                self.assertEqual(self.env.request("POST", path, body)[0], 404, path)
            exchange.return_value = {**SUMMARY_RESULT, "model": "different"}
            self.assertEqual(self.env.request("POST", "/summary/claude_code", body)[0], 502)

    def test_spec_route(self):
        body = {"request": SPEC_REQUEST}
        with patch.object(self.env.link, "exchange", return_value=SPEC_RESULT) as exchange:
            self.assertEqual(self.env.request("POST", "/spec/claude_code", body, {"X-Codevisor-Model": MODEL}),
                             (200, SPEC_RESULT))
            self.assertEqual(self.env.request("POST", "/spec/claude_code", body)[0], 200)
            self.assertEqual(self.env.request("POST", "/spec/claude_code", body, {"X-Codevisor-Model": "x"})[0], 409)
            self.assertEqual(exchange.call_count, 2)
            for bad in ({}, {"request": {**SPEC_REQUEST, "bundle": {**BUNDLE, "schema": 2}}}, {"request": SPEC_REQUEST,
                                                                                                "x": 1}):
                self.assertEqual(self.env.request("POST", "/spec/claude_code", bad)[0], 400)
            for path in ("/spec/codex", "/spec/claude", "/spec/"):
                self.assertEqual(self.env.request("POST", path, body)[0], 404, path)
            exchange.return_value = {**SPEC_RESULT, "model": "different"}
            self.assertEqual(self.env.request("POST", "/spec/claude_code", body)[0], 502)
            self.assertTrue(self.env.broker.spec.acquire(blocking=False))
            try:
                self.assertEqual(self.env.request("POST", "/spec/claude_code", body)[0], 503)
            finally:
                self.env.broker.spec.release()

    def test_validator_route(self):
        body = {"bundle": VBUNDLE}

        def post(payload=body, path="/validator/claude_code", headers=None):
            return self.env.request("POST", path, payload, headers)

        with patch.object(self.env.link, "exchange", return_value=VRESULT) as exchange:
            self.assertEqual(post(headers={"X-Codevisor-Model": MODEL}), (200, VRESULT))
            self.assertEqual(post(headers={"X-Codevisor-Model": "x"})[0], 409)
            for bad in ({}, {"bundle": BUNDLE}, {**body, "x": 1}, VBUNDLE):
                self.assertEqual(post(bad)[0], 400, str(bad)[:60])
            for path in ("/validator/codex", "/validator/claude", "/validator/"):
                self.assertEqual(post(path=path)[0], 404, path)
            self.assertEqual(exchange.call_count, 1)
            self.assertTrue(self.env.broker.validator.acquire(blocking=False))
            try:
                self.assertEqual(post()[0], 503)
                with patch.object(self.env.link, "exchange", return_value=RESULT):
                    self.assertEqual(self.triage()[0], 200)  # a separate slot
            finally:
                self.env.broker.validator.release()
            exchange.return_value = {**VRESULT, "model": "different"}
            self.assertEqual(post()[0], 502)
            exchange.return_value = VRESULT
            self.assertEqual(post()[0], 200)

    def test_unknown_routes_and_providers_are_404(self):
        for path in ("/triage/codex", "/triage/claude", "/triage/", "/triage/claude_code/extra", "/triage/local"):
            self.assertEqual(self.env.request("POST", path, {"bundle": BUNDLE})[0], 404, path)
        self.assertEqual(self.env.request("GET", "/triage/claude_code")[0], 404)

    def test_invalid_requests_are_400(self):
        with patch.object(self.env.link, "exchange", return_value=RESULT) as exchange:
            for body in ({}, {"bundle": {**BUNDLE, "schema": 2}}, {"bundle": BUNDLE, "extra": 1}, {"bundle": []},
                         BUNDLE, [1]):
                self.assertEqual(self.triage(body)[0], 400, str(body)[:60])
            self.assertEqual(self.triage(raw=b"not json")[0], 400)
            self.assertEqual(self.triage(raw=b"")[0], 400)
            exchange.assert_not_called()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
                raw.settimeout(5)
                raw.connect(self.env.path)
                raw.sendall(b"POST /triage/claude_code HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n"
                            % (TRIAGE_MAX_REQUEST + 1))
                self.assertTrue(raw.recv(64).startswith(b"HTTP/1.0 400"))
            exchange.assert_not_called()

    def test_busy_returns_503_and_releases_afterwards(self):
        with patch.object(self.env.link, "exchange", return_value=RESULT):
            self.assertTrue(self.env.broker.triage.acquire(blocking=False))
            try:
                self.assertEqual(self.triage()[0], 503)
            finally:
                self.env.broker.triage.release()
            self.assertEqual(self.triage()[0], 200)

    def test_provider_failures_are_502(self):
        with patch.object(self.env.link, "exchange", side_effect=ValueError("Host timed out")):
            self.assertEqual(self.triage()[0], 502)
        with patch.object(self.env.link, "exchange", return_value={**RESULT, "verdict": {**VERDICT, "verdict": "x"}}):
            self.assertEqual(self.triage()[0], 502)
        with patch.object(self.env.link, "exchange", return_value=RESULT):
            self.assertEqual(self.triage()[0], 200)

    def test_handler_allows_the_triage_wait_on_this_route_only(self):
        seen = []
        original = socket.socket.settimeout

        def spy(sock, value):
            seen.append(value)
            return original(sock, value)

        with patch.object(self.env.link, "exchange", return_value=RESULT), \
                patch.object(socket.socket, "settimeout", spy):
            self.triage()
            self.assertTrue(any(value is not None and value >= 240 + 30 for value in seen))
            seen.clear()
            self.env.request("GET", "/providers")
            self.assertFalse(any(value is not None and value >= 240 for value in seen))


    def test_spec_route_allows_the_spec_wait(self):
        seen = []
        original = socket.socket.settimeout

        def spy(sock, value):
            seen.append(value)
            return original(sock, value)

        with patch.object(self.env.link, "exchange", return_value=SPEC_RESULT), \
                patch.object(socket.socket, "settimeout", spy):
            self.env.request("POST", "/spec/claude_code", {"request": SPEC_REQUEST})
        self.assertTrue(any(value is not None and value >= 240 + 30 for value in seen))


if __name__ == "__main__":
    unittest.main()
