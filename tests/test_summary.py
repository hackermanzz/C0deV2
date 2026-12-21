"""Findings summary: digest, strict reply validation and the worker job against a fake broker."""

import json
import logging
import os
import shutil
import socketserver
import tempfile
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from codevisor.pipeline import backend
from codevisor.review import finding_summary
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from codevisor.review.finding_summary import SUMMARY_NAME, read_summary, summarize_findings
from codevisor.review.summary_protocol import (MAX_ISSUES, SUMMARY_MAX_FINDINGS, build_summary_input, parse_summary,
                              parse_summary_result, summary_schema, validate_summary_input)

PLUGIN = """<?php
add_action('wp_ajax_nopriv_cv_a', 'cv_a');
add_action('wp_ajax_nopriv_cv_b', 'cv_b');
add_action('wp_ajax_cv_c', 'cv_c');
function cv_a() { global $wpdb; $t = $_GET['t']; $wpdb->get_results("SELECT * FROM x WHERE a = '$t'"); }
function cv_b() { echo $_GET['name']; }
function cv_c() { global $wpdb; $t = $_POST['t']; $wpdb->query("DELETE FROM x WHERE a = '$t'"); }
"""
SECRET_TEXT = "SECRET-SUMMARY-TEXT"
HEX = "0123456789abcdef"


def fid(number):
    return "F" + format(number, "016x")


def fake_finding(number, severity="medium", **extra):
    return {"id": fid(number), "severity": severity, "confidence": "high", "class": "sqli", "cwe": "CWE-89",
            "title": "SQL injection %d" % number, "priority": number,
            "sink": {"path": "a.php", "span": {"start_line": number}}, "reachability": {"exposure": "unknown"},
            **extra}


def good_summary(digest, text=SECRET_TEXT):
    ids = [item["id"] for item in digest["findings"]]
    return {"overview": text, "issues": [{"title": "Injection", "severity": "high", "finding_ids": ids[:2],
                                           "explanation": "Values reach queries."}],
            "next_step": "Fix the first."}


class DigestTests(TestCase):
    def test_counts_order_and_cap(self):
        report = {"findings": [fake_finding(1, "low"), fake_finding(2, "high"), fake_finding(3, "medium"),
                               fake_finding(4, "high", priority=99)]}
        digest = build_summary_input(report)
        self.assertEqual((digest["total"], digest["counts"]), (4, {"high": 2, "medium": 1, "low": 1}))
        self.assertEqual([item["severity"] for item in digest["findings"]], ["high", "high", "medium", "low"])
        self.assertEqual(digest["findings"][0]["id"], fid(4))
        self.assertEqual(digest["findings"][0]["location"], "a.php:4")
        self.assertTrue(validate_summary_input(digest))
        big = {"findings": [fake_finding(n) for n in range(1, 200)]}
        digest = build_summary_input(big)
        self.assertEqual((digest["total"], digest["listed"], len(digest["findings"])), (199, SUMMARY_MAX_FINDINGS, SUMMARY_MAX_FINDINGS))
        self.assertEqual(sum(digest["counts"].values()), 199)

    def test_digest_validation(self):
        digest = build_summary_input({"findings": [fake_finding(1)]})
        self.assertTrue(validate_summary_input(digest))
        for bad in (None, {}, {**digest, "schema": 2}, {**digest, "counts": {"high": 1}},
                    {**digest, "counts": {"high": -1, "medium": 0, "low": 0}},
                    {**digest, "findings": [{"id": "../x"}]},
                    {**digest, "findings": [fake_finding(n) for n in range(1, 100)]},
                    {**digest, "total": "1"}):
            self.assertFalse(validate_summary_input(bad), bad)

    def test_schema_matches_parser_limits(self):
        schema = summary_schema()
        self.assertEqual(schema["properties"]["issues"]["maxItems"], MAX_ISSUES)
        self.assertFalse(schema["additionalProperties"])


class ParseTests(TestCase):
    def setUp(self):
        self.digest = build_summary_input({"findings": [fake_finding(n) for n in range(1, 5)]})

    def test_accepts_a_grounded_summary(self):
        parsed = parse_summary(self.digest, good_summary(self.digest))
        self.assertEqual(parsed["issues"][0]["finding_ids"], [item["id"] for item in self.digest["findings"][:2]])

    def test_rejects_ungrounded_or_malformed_summaries(self):
        good = good_summary(self.digest)
        issue = good["issues"][0]
        for bad in (
                {**good, "extra": 1}, {**good, "overview": ""}, {**good, "overview": "x" * 600},
                {**good, "issues": [{**issue, "finding_ids": [fid(999)]}]},
                {**good, "issues": [{**issue, "finding_ids": [issue["finding_ids"][0]] * 2}]},
                {**good, "issues": [{**issue, "finding_ids": []}]},
                {**good, "issues": [{**issue, "severity": "critical"}]},
                {**good, "issues": [{**issue, "extra": 1}]},
                {**good, "issues": [issue] * (MAX_ISSUES + 1)},
                {**good, "issues": "none"}, {**good, "next_step": 5}, [], None):
            with self.assertRaises(ValueError, msg=bad):
                parse_summary(self.digest, bad)

    def test_strips_control_characters(self):
        parsed = parse_summary(self.digest, {**good_summary(self.digest), "overview": "a\x1b[31mb\x00c"})
        self.assertEqual(parsed["overview"], "a[31mbc")

    def test_envelope(self):
        summary = good_summary(self.digest)
        ok = parse_summary_result(self.digest, {"summary": summary, "model": "claude-test", "duration_ms": 5})
        self.assertEqual(ok["model"], "claude-test")
        for bad in ({"summary": summary, "model": "claude-test"}, {"summary": summary, "model": "bad model!", "duration_ms": 1},
                    {"summary": summary, "model": "m", "duration_ms": -1}, None):
            with self.assertRaises(ValueError):
                parse_summary_result(self.digest, bad)


class Broker(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path, script):
        self.script = script
        self.requests = []
        super().__init__(path, Handler)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        raw_body = self.rfile.read(int(self.headers["Content-Length"]))
        body = json.loads(raw_body)
        self.server.requests.append((self.path, self.headers.get("X-Codevisor-Model"), raw_body))
        status, data = self.server.script(body["input"], len(self.server.requests))
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def ok(digest, **kwargs):
    return 200, {"summary": good_summary(digest, **kwargs), "model": "claude-test", "duration_ms": 900}


class SummaryJobTests(TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.owner = "summary-owner"
        self.folder = self.upload("wp", PLUGIN)
        self.report = json.loads((self.folder / FINDINGS_NAME).read_bytes())
        self.assertGreaterEqual(len(self.report["findings"]), 3)
        self.dir = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.sock = os.path.join(self.dir, "b.sock")
        patcher = patch.object(finding_summary, "RETRY_DELAY", 0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def upload(self, name, source):
        folder = self.root / name
        folder.mkdir()
        archive = folder / "plugin.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("plugin.php", source)
        backend.resubmit_file(str(archive), owner=self.owner, review_provider="off", render_mode="studio")
        return folder

    def broker(self, script):
        server = Broker(self.sock, script)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        return server

    def run_job(self, provider="claude_code", **kwargs):
        return summarize_findings(self.folder, self.owner, provider, "claude-test", socket_path=self.sock, **kwargs)

    def saved(self):
        return json.loads((self.folder / SUMMARY_NAME).read_bytes())

    def test_summary_is_saved_with_scanner_counts(self):
        server = self.broker(lambda digest, n: ok(digest))
        self.assertEqual(self.run_job(), "done")
        path, model, raw = server.requests[0]
        self.assertEqual((path, model, len(server.requests)), ("/summary/claude_code", "claude-test", 1))
        self.assertNotIn(b"function cv_a", raw)
        self.assertNotIn(b"SELECT * FROM", raw)
        document = self.saved()
        counts = self.report["counts"]["by_severity"]
        self.assertEqual(document["state"], "done")
        self.assertEqual(document["total"], len(self.report["findings"]))
        self.assertEqual(document["counts"], {level: counts.get(level, 0) for level in ("high", "medium", "low")})
        self.assertEqual(document["summary"]["overview"], SECRET_TEXT)
        self.assertEqual(document["model"], "claude-test")
        report_bytes = (self.folder / FINDINGS_NAME).read_bytes()
        self.assertEqual(read_summary(self.folder, report_bytes)["state"], "done")
        self.assertIsNone(read_summary(self.folder, report_bytes + b" "))

    def test_opus_provider_uses_its_own_broker_route(self):
        server = self.broker(lambda digest, n: ok(digest))
        self.assertEqual(self.run_job("claude_code_opus"), "done")
        self.assertEqual(server.requests[0][0], "/summary/claude_code_opus")
        self.assertEqual(summarize_findings(self.folder, self.owner, "codex", "m", socket_path=self.sock), "unsupported")

    def test_failures_are_recorded_without_a_summary(self):
        cases = ((lambda d, n: (502, {}), "provider_error"), (lambda d, n: (404, {}), "unavailable"),
                 (lambda d, n: (400, {}), "rejected"), (lambda d, n: (409, {}), "model_changed"),
                 (lambda d, n: (503, {}), "busy"),
                 (lambda d, n: (200, {"summary": {**good_summary(d), "issues": [
                     {"title": "x", "severity": "high", "finding_ids": [fid(9999)], "explanation": "y"}]},
                     "model": "claude-test", "duration_ms": 1}), "invalid_summary"),
                 (lambda d, n: (200, {"nonsense": True}), "invalid_summary"))
        for index, (script, code) in enumerate(cases):
            with self.subTest(code=code):
                server = Broker(self.sock + str(index), script)
                path = self.sock
                self.sock = self.sock + str(index)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    with patch.object(finding_summary, "SUMMARY_TIMEOUT", 0.05), \
                            patch.object(finding_summary, "RETRY_DELAY", 0.01):
                        self.assertEqual(self.run_job(), "failed")
                finally:
                    server.shutdown()
                    server.server_close()
                    self.sock = path
                document = self.saved()
                self.assertEqual((document["state"], document["error_code"]), ("failed", code))
                self.assertNotIn("summary", document)

    def test_busy_is_retried_until_the_broker_frees_up(self):
        server = self.broker(lambda digest, n: (503, {}) if n <= 3 else ok(digest))
        self.assertEqual(self.run_job(), "done")
        self.assertEqual(len(server.requests), 4)

    def test_missing_socket_and_unreachable_broker(self):
        self.assertEqual(summarize_findings(self.folder, self.owner, "claude_code", "m", socket_path=None), "failed")
        self.assertEqual(self.saved()["error_code"], "unavailable")
        self.assertEqual(self.run_job(), "failed")
        self.assertEqual(self.saved()["error_code"], "unreachable")

    def test_clean_scan_needs_no_model(self):
        self.folder = self.upload("clean", "<?php\nfunction hello() { return 'hi'; }\n")
        server = self.broker(lambda digest, n: ok(digest))
        self.assertEqual(self.run_job(), "done")
        self.assertEqual(server.requests, [])
        document = self.saved()
        self.assertEqual((document["total"], document["summary"]["issues"]), (0, []))
        self.assertIsNone(document["model"])

    def test_other_owner_and_changed_report_are_stale(self):
        self.broker(lambda digest, n: ok(digest))
        self.assertEqual(summarize_findings(self.folder, "someone-else", "claude_code", "m", socket_path=self.sock), "stale")
        self.assertFalse((self.folder / SUMMARY_NAME).exists())

    def test_nothing_from_the_summary_or_digest_is_logged(self):
        self.broker(lambda digest, n: ok(digest))
        with self.assertLogs(level="DEBUG") as logs:
            logging.getLogger("test").debug("anchor")
            self.run_job()
        text = "\n".join(logs.output)
        self.assertNotIn(SECRET_TEXT, text)
        self.assertNotIn("SQL injection", text)
