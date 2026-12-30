"""Worker validator review against a fake broker on a Unix socket, with the real second scan."""

import json
import logging
import os
import shutil
import socketserver
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from codevisor.analysis.vuln_scan import all_findings
from codevisor.pipeline import backend, explorer_artifacts
from codevisor.pipeline import finding_evidence as evidence
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from codevisor.pipeline.revision_store import RevisionStore
from codevisor.review import validator_review
from codevisor.review.finding_triage import TRIAGE_NAME, read_triage, triage_findings
from codevisor.review.validator_protocol import VALIDATORS_NAME, read_validators
from codevisor.review.validator_review import (enqueue_validator_review, reject_reviews, review_validators,
                                               validators_job_id)
from codevisor.sandbox.finding_confirm import confirm_findings, read_confirmation

PLUGIN = """<?php
add_action('wp_ajax_nopriv_cv_a', 'cv_a');
add_action('wp_ajax_nopriv_cv_b', 'cv_b');
add_action('wp_ajax_nopriv_cv_c', 'cv_c');
function cv_digits($v) { return str_replace(array("'", '<'), '', $v); }
function cv_letters($v) { $t = str_replace(array("'", '<'), '', $v); return $t; }
function cv_a() { global $wpdb; $n = cv_digits($_GET['n']); $wpdb->query("DELETE FROM x WHERE a = '$n'"); }
function cv_b() { echo cv_letters($_GET['name']); }
function cv_c() { echo $_GET['raw']; }
"""
SECRET = "SECRET-REASON-TEXT"


def envelope(bundle, **fields):
    function = bundle["function"]
    review = {"function_id": function["id"], "kind": "returns_clean", "parameter": 0, "classes": ["sqli", "xss"],
              "confidence": "high", "gaps": [], "reasons": [SECRET],
              "evidence": [{"path": function["path"], "start_line": function["span"]["start_line"],
                            "end_line": function["span"]["start_line"], "note": "note"}], **fields}
    return 200, {"review": review, "model": "claude-test", "duration_ms": 10, "tool_calls": 1}


class Broker(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path, script):
        self.script = script
        self.requests = []
        super().__init__(path, Handler)

    def handle_error(self, request, client_address):
        pass  # a client that timed out closed the connection


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        bundle = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["bundle"]
        self.server.requests.append((self.path, self.headers.get("X-Codevisor-Model"), bundle["function"]["name"]))
        status, data = self.server.script(bundle, len(self.server.requests))
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class ValidatorJobTests(TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.owner = "validator-owner"
        self.folder = self.root / ("wp-" + "b" * 32)
        self.folder.mkdir()
        self.archive = self.folder / "plugin.zip"
        with ZipFile(self.archive, "w") as bundle:
            bundle.writestr("plugin.php", PLUGIN)
        backend.resubmit_file(str(self.archive), owner=self.owner, review_provider="off", render_mode="studio")
        self.original = self.report()
        self.ids = {item["id"] for item in self.original["findings"]}
        self.assertGreaterEqual(len(self.ids), 3)
        self.functions = {item["name"]: item["id"] for item in self.original["validators"]["functions"]}
        self.order = [item["name"] for item in self.original["validators"]["functions"]]
        self.assertEqual(set(self.order), {"cv_digits", "cv_letters"})
        self.dir = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.sock = os.path.join(self.dir, "b.sock")
        patcher = patch.object(validator_review, "RETRY_DELAY", 0)
        patcher.start()
        self.addCleanup(patcher.stop)
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("CODEVISOR_CLOUD_SOCKET", None)

    def broker(self, script=lambda bundle, number: envelope(bundle)):
        server = Broker(self.sock, script)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        return server

    def run_job(self, **kwargs):
        kwargs.setdefault("socket_path", self.sock)
        return review_validators(self.folder, self.owner, "claude_code", "claude-test", **kwargs)

    def report(self):
        return json.loads((self.folder / FINDINGS_NAME).read_bytes())

    def record(self, name):
        return read_validators(self.folder)["reviews"][self.functions[name]]

    def reject(self, *names):
        reject_reviews(RevisionStore(self.root), self.folder.name, self.owner, [self.functions[n] for n in names])

    def assert_ids_kept(self, suppressed):
        report = self.report()
        self.assertEqual(len(report["suppressed"]), suppressed)
        self.assertEqual({item["id"] for item in all_findings(report)}, self.ids)
        self.assertEqual(len(all_findings(report)), len(self.ids))
        self.assertEqual(report["counts"]["by_class"].get("sqli", 0),
                         sum(item["class"] == "sqli" for item in report["findings"]))

    def test_progress_second_pass_reject_and_re_review(self):
        seen = []

        def script(bundle, number):
            document = read_validators(self.folder)
            seen.append((document["job"]["state"], sorted(v["state"] for v in document["reviews"].values())))
            return envelope(bundle)

        server = self.broker(script)
        self.assertEqual(self.run_job(), "done")
        self.assertEqual([item[2] for item in server.requests], self.order)
        self.assertEqual(server.requests[0][:2], ("/validator/claude_code", "claude-test"))
        self.assertEqual(seen, [("running", ["queued", "running"]), ("running", ["done", "running"])])
        job = read_validators(self.folder)["job"]
        self.assertEqual((job["state"], job["requested"], job["done"], job["failed"]), ("done", 2, 2, 0))
        record = self.record("cv_digits")
        digest = next(f["digest"] for f in self.original["validators"]["functions"] if f["name"] == "cv_digits")
        self.assertEqual((record["state"], record["name"], record["digest"], record["rejected"], record["model"]),
                         ("done", "cv_digits", digest, False, "claude-test"))
        self.assert_ids_kept(2)
        self.assertEqual(self.report()["sources"], self.original["sources"])

        self.reject("cv_digits")
        self.assertTrue(self.record("cv_digits")["rejected"])
        self.assertEqual(self.run_job(function_ids=[]), "done")
        self.assert_ids_kept(1)
        server.requests.clear()
        self.assertEqual(self.run_job(), "done")  # a rejected review is not asked for again automatically
        self.assertEqual(server.requests, [])
        server.script = lambda bundle, number: envelope(bundle)
        self.assertEqual(self.run_job(function_ids=[self.functions["cv_digits"]]), "done")
        self.assertFalse(self.record("cv_digits")["rejected"])
        self.assert_ids_kept(2)
        # Rejecting both clears the applied reviews although no usable review is left.
        self.reject("cv_digits", "cv_letters")
        self.assertEqual(self.run_job(function_ids=[]), "done")
        self.assert_ids_kept(0)

    def test_review_with_gaps_or_medium_confidence_changes_nothing(self):
        before = (self.folder / FINDINGS_NAME).read_bytes()
        self.broker(lambda bundle, number: envelope(bundle, gaps=["a newline"]) if number == 1
                    else envelope(bundle, confidence="medium"))
        self.assertEqual(self.run_job(), "done")
        self.assertEqual((self.folder / FINDINGS_NAME).read_bytes(), before)
        self.assertEqual(read_validators(self.folder)["job"]["done"], 2)

    def test_changed_digest_is_ignored_and_reviewed_again(self):
        server = self.broker()
        self.assertEqual(self.run_job(), "done")
        document = read_validators(self.folder)
        document["reviews"][self.functions["cv_digits"]]["digest"] = "0" * 64
        (self.folder / VALIDATORS_NAME).write_text(json.dumps(document))
        self.assertEqual(self.run_job(function_ids=[]), "done")
        self.assert_ids_kept(1)
        server.requests.clear()
        self.assertEqual(self.run_job(), "done")
        self.assertEqual([item[2] for item in server.requests], ["cv_digits"])
        self.assert_ids_kept(2)

    def test_failures_fail_one_function_and_continue(self):
        for first, code in (((502, {}), "provider_error"), ((200, {"review": {}}), "invalid_review")):
            with self.subTest(code=code):
                (self.folder / VALIDATORS_NAME).unlink(missing_ok=True)
                self.sock = os.path.join(self.dir, code)
                self.broker(lambda bundle, number: first if number == 1 else envelope(bundle))
                self.assertEqual(self.run_job(), "done")
                failed, done = (self.record(name) for name in self.order)
                self.assertEqual((failed["state"], failed["error_code"], done["state"]), ("failed", code, "done"))
                self.assertNotIn("review", failed)
                job = read_validators(self.folder)["job"]
                self.assertEqual((job["done"], job["failed"]), (1, 1))

    def test_timeout_and_busy(self):
        def script(bundle, number):
            if number == 1:
                time.sleep(1)
            return (503, {}) if number == 2 else envelope(bundle)

        server = self.broker(script)
        with patch.object(validator_review, "SOCKET_TIMEOUT", 0.3):
            self.assertEqual(self.run_job(), "done")
        self.assertEqual(self.record(self.order[0])["error_code"], "timeout")
        self.assertEqual(self.record(self.order[1])["state"], "done")
        self.assertEqual(len(server.requests), 3)

    def test_failed_re_review_keeps_the_earlier_review(self):
        server = self.broker()
        self.assertEqual(self.run_job(), "done")
        earlier = self.record("cv_digits")["review"]
        server.script = lambda bundle, number: (502, {})
        self.assertEqual(self.run_job(function_ids=[self.functions["cv_digits"]]), "done")
        record = self.record("cv_digits")
        self.assertEqual((record["state"], record["review"]), ("failed", earlier))
        server.script = lambda bundle, number: envelope(bundle)
        self.assertEqual(self.run_job(function_ids=[self.functions["cv_digits"]]), "done")
        self.assertNotIn("error_code", self.record("cv_digits"))

    def test_missing_socket_and_unknown_function(self):
        unknown = "V" + "0" * 16
        self.assertEqual(self.run_job(socket_path=None, function_ids=[unknown, self.functions["cv_digits"], "../x"]),
                         "done")
        document = read_validators(self.folder)
        self.assertEqual({key: value["error_code"] for key, value in document["reviews"].items()},
                         {unknown: "unknown_function", self.functions["cv_digits"]: "unavailable"})
        self.assertEqual((document["job"]["requested"], document["job"]["failed"]), (2, 2))
        self.assert_ids_kept(0)

    def test_model_change_still_applies_finished_reviews(self):
        server = self.broker(lambda bundle, number: envelope(bundle) if number == 1 else (409, {}))
        self.assertEqual(self.run_job(), "model_changed")
        self.assertEqual(len(server.requests), 2)
        self.assertEqual(read_validators(self.folder)["job"]["state"], "model_changed")
        self.assertEqual([self.record(name)["state"] for name in self.order], ["done", "skipped"])
        self.assert_ids_kept(1)

    def test_automatic_limit_and_order(self):
        server = self.broker()
        with patch.object(validator_review, "AUTO_LIMIT", 1):
            self.assertEqual(self.run_job(), "done")
            self.assertEqual(self.run_job(), "done")
        self.assertEqual([item[2] for item in server.requests], self.order)

    def test_findings_replaced_during_the_job_is_stale(self):
        replaced = (self.folder / FINDINGS_NAME).read_bytes() + b" "

        def script(bundle, number):
            (self.folder / FINDINGS_NAME).write_bytes(replaced)
            return envelope(bundle)

        server = self.broker(script)
        self.assertEqual(self.run_job(), "stale")
        self.assertEqual(len(server.requests), 1)
        self.assertEqual((self.folder / FINDINGS_NAME).read_bytes(), replaced)

    def test_reject_saved_during_the_job_is_kept(self):
        def script(bundle, number):
            if number == 2:
                self.reject(self.order[0])
            return envelope(bundle)

        self.broker(script)
        self.assertEqual(self.run_job(), "done")
        self.assertTrue(self.record(self.order[0])["rejected"])
        self.assert_ids_kept(1)

    def test_reject_saved_during_the_second_scan_is_not_ignored(self):
        self.broker()
        scans = []

        def scan(*args, **kwargs):
            report = explorer_artifacts.write_findings(*args, **kwargs)
            if not scans:
                self.reject("cv_digits")
            scans.append(report)
            return report

        with patch.object(validator_review, "write_findings", scan):
            self.assertEqual(self.run_job(), "done")
        self.assertEqual(len(scans), 2)
        self.assert_ids_kept(1)

    def test_scan_failure_keeps_the_findings(self):
        before = (self.folder / FINDINGS_NAME).read_bytes()
        self.broker()
        with patch.object(explorer_artifacts, "run_scan", side_effect=RecursionError):
            self.assertEqual(self.run_job(), "scan_failed")
        self.assertEqual((self.folder / FINDINGS_NAME).read_bytes(), before)
        document = read_validators(self.folder)
        self.assertEqual((document["job"]["state"], document["job"]["done"]), ("scan_failed", 2))
        # The next rescan applies the saved reviews.
        self.assertEqual(self.run_job(function_ids=[]), "done")
        self.assert_ids_kept(2)

    def test_full_review_of_the_explorer_honours_the_reviews(self):
        self.broker()
        self.assertEqual(self.run_job(), "done")
        explorer_artifacts.prepare_explorer(str(self.folder), self.owner, refresh_review=True)
        self.assert_ids_kept(2)

    def test_deleted_revision_and_other_owner(self):
        def script(bundle, number):
            (self.folder / ".owner").unlink()
            return envelope(bundle)

        server = self.broker(script)
        self.assertEqual(review_validators(self.folder, "someone-else", "claude_code", "m", socket_path=self.sock),
                         "stale")
        self.assertEqual(review_validators(self.folder, self.owner, "codex", "m"), "unsupported")
        self.assertFalse((self.folder / VALIDATORS_NAME).exists())
        with patch.object(validator_review, "enqueue_summary") as summary, \
                patch.object(validator_review, "enqueue_triage") as triage:
            self.assertEqual(self.run_job(chain=True), "stale")
        self.assertEqual(len(server.requests), 1)
        summary.assert_not_called()
        triage.assert_not_called()

    def test_chain_starts_summary_then_triage_once(self):
        def replace(bundle, number):
            (self.folder / FINDINGS_NAME).write_bytes((self.folder / FINDINGS_NAME).read_bytes() + b" ")
            return envelope(bundle)

        server = self.broker()
        for label, script, patches, state in (
                ("success", lambda bundle, number: envelope(bundle), {}, "done"),
                ("failure", None, {"function_bundle_factory": RuntimeError}, "done"),
                ("stale", replace, {}, "stale")):
            with self.subTest(label=label):
                (self.folder / VALIDATORS_NAME).unlink(missing_ok=True)
                server.script = script
                calls = []
                with patch.object(validator_review, "enqueue_summary", lambda *a: calls.append(("summary", a))), \
                        patch.object(validator_review, "enqueue_triage", lambda *a: calls.append(("triage", a))), \
                        patch.object(validator_review, "function_bundle_factory",
                                     side_effect=patches.get("function_bundle_factory"),
                                     wraps=None if patches else validator_review.function_bundle_factory):
                    self.assertEqual(self.run_job(chain=True), state)
                self.assertEqual([name for name, _ in calls], ["summary", "triage"])
                self.assertEqual(calls[0][1], (self.folder, self.owner, "claude_code", "claude-test"))
                if label == "failure":
                    self.assertEqual({r["error_code"] for r in read_validators(self.folder)["reviews"].values()},
                                     {"internal"})

    def test_logs_never_contain_source_or_review_text(self):
        records = []

        class Collect(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        handler = Collect(level=logging.DEBUG)
        logger = logging.getLogger()
        old = logger.level
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        self.addCleanup(lambda: (logger.removeHandler(handler), logger.setLevel(old)))
        self.broker(lambda bundle, number: (502, {}) if number == 1 else envelope(bundle, kind="bad"))
        self.run_job()
        for fragment in (SECRET, "preg_replace", "cv_digits"):
            self.assertNotIn(fragment, "\n".join(records))

    def test_enqueue_refuses_while_another_job_is_active(self):
        calls = []
        queue = type("Queue", (), {"connection": object(), "enqueue_call": lambda self, *a, **k: calls.append(k)})()
        names = ("validators_active", "triage_active", "summary_active", "confirmation_active")

        def enqueue(active=None, **kwargs):
            patches = [patch.object(validator_review, name, return_value=name == active) for name in names]
            for item in patches:
                item.start()
            try:
                return enqueue_validator_review(self.folder, self.owner, "claude_code", "m", queue=queue, **kwargs)
            finally:
                patch.stopall()

        for name in names:
            self.assertFalse(enqueue(name), name)
        self.assertEqual(calls, [])
        self.assertTrue(enqueue(chain=True))
        self.assertEqual(calls[0]["job_id"], validators_job_id(self.folder.name))
        self.assertEqual(calls[0]["args"], (str(self.folder), self.owner, "claude_code", "m", None, True))
        self.assertGreaterEqual(calls[0]["timeout"], 20 * 270)

    def test_upload_queues_the_review_first_and_falls_back(self):
        for provider, model, queued, expected in (
                ("claude_code", "claude-test", True, ["review"]),
                ("claude_code", "claude-test", False, ["review", "summary", "triage"]),
                ("off", None, True, [])):
            with self.subTest(provider=provider, queued=queued):
                calls = []

                def review(*args, **kwargs):
                    calls.append("review")
                    self.assertEqual(kwargs, {"chain": True})
                    return queued

                data = self.archive.read_bytes()
                revision, source = RevisionStore(self.root).submit(
                    "plugin.zip", self.owner, len(data), lambda path: path.write_bytes(data),
                    lambda revision, source: (revision, source))
                with patch.object(backend, "enqueue_validator_review", review), \
                        patch.object(backend, "enqueue_summary", lambda *a: calls.append("summary")), \
                        patch.object(backend, "enqueue_triage", lambda *a: calls.append("triage")), \
                        patch.object(backend, "stage_model_review", return_value=None):
                    backend.resubmit_file(str(source), owner=self.owner, revision_id=revision,
                                          review_provider=provider, render_mode="studio", review_model=model)
                self.assertEqual(calls, expected)

    def test_triage_test_and_qa_evidence_survive_suppression_and_undo(self):
        ident = next(item["id"] for item in self.original["findings"] if item["class"] == "sqli")
        other = next(item["id"] for item in self.original["findings"] if item["sink"]["span"]["start_line"] == 9)
        finding = next(item for item in self.original["findings"] if item["id"] == ident)
        key = evidence.finding_key(self.folder.name, evidence.source_key(self.original), finding)
        (self.folder / TRIAGE_NAME).write_text(json.dumps({"schema": 1, "findings": {
            ident: {"state": "done", "verdict": {"verdict": "likely_true_positive"}}}}))
        confirm_findings(self.folder, self.owner, "claude_code", "m", [ident], "manual")
        tested = read_confirmation(self.folder)["findings"][ident]

        def save_again():
            triage_findings(self.folder, self.owner, "claude_code", "m", [other])
            confirm_findings(self.folder, self.owner, "claude_code", "m", [other], "manual")
            self.assertEqual(read_triage(self.folder)["findings"][ident]["verdict"]["verdict"], "likely_true_positive")
            self.assertEqual(read_confirmation(self.folder)["findings"][ident], tested)

        self.broker()
        self.assertEqual(self.run_job(), "done")
        report = self.report()
        hidden = next(item for item in report["suppressed"] if item["id"] == ident)
        self.assertEqual(evidence.finding_key(self.folder.name, evidence.source_key(report), hidden), key)
        save_again()
        self.reject("cv_digits", "cv_letters")
        self.assertEqual(self.run_job(function_ids=[]), "done")
        self.assertIn(ident, {item["id"] for item in self.report()["findings"]})
        save_again()
