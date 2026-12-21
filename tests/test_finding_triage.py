"""Worker triage job against a fake broker on a Unix socket."""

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
from codevisor.review import finding_triage
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from codevisor.review.finding_triage import TRIAGE_NAME, read_triage, select_findings, triage_findings
from codevisor.pipeline.revision_store import StorageLimitExceeded

PLUGIN = """<?php
add_action('wp_ajax_nopriv_cv_a', 'cv_a');
add_action('wp_ajax_nopriv_cv_b', 'cv_b');
add_action('wp_ajax_cv_c', 'cv_c');
add_action('wp_ajax_nopriv_cv_d', 'cv_d');
function cv_a() { global $wpdb; $t = $_GET['t']; $wpdb->get_results("SELECT * FROM x WHERE a = '$t'"); }
function cv_b() { echo $_GET['name']; }
function cv_c() { global $wpdb; $t = $_POST['t']; $wpdb->query("DELETE FROM x WHERE a = '$t'"); }
function cv_d() { include $_GET['page']; }
"""
SECRET_SUMMARY = "SECRET-SUMMARY-TEXT"


def verdict(bundle, kind="likely_true_positive", path=None, summary=SECRET_SUMMARY):
    path = path or sorted(bundle["files"])[0]
    return {"finding_id": bundle["finding"]["id"], "verdict": kind, "confidence": "high", "summary": summary,
            "reasons": ["reason one"], "evidence": [{"path": path, "start_line": 1, "end_line": 1, "note": "note"}],
            "check_first": "look at the sink",
            "fp_cause": "sanitized" if kind == "likely_false_positive" else None}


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
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        bundle = body["bundle"]
        self.server.requests.append((self.path, self.headers.get("X-Codevisor-Model"), bundle["finding"]["id"]))
        status, data = self.server.script(bundle, len(self.server.requests))
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def ok(bundle, **kwargs):
    return 200, {"verdict": verdict(bundle, **kwargs), "model": "claude-test", "duration_ms": 1200, "tool_calls": 4}


class TriageJobTests(TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.owner = "triage-owner"
        folder = self.root / "wp"
        folder.mkdir()
        archive = folder / "plugin.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("plugin.php", PLUGIN)
        backend.resubmit_file(str(archive), owner=self.owner, review_provider="off", render_mode="studio")
        self.folder = folder
        self.report = json.loads((folder / FINDINGS_NAME).read_bytes())
        self.ids = [item["id"] for item in sorted(self.report["findings"], key=lambda f: (-f["priority"], f["id"]))]
        self.assertGreaterEqual(len(self.ids), 4)
        self.dir = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.sock = os.path.join(self.dir, "b.sock")
        patcher = patch.object(finding_triage, "RETRY_DELAY", 0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def broker(self, script):
        server = Broker(self.sock, script)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        return server

    def run_job(self, **kwargs):
        return triage_findings(self.folder, self.owner, "claude_code", "claude-test", socket_path=self.sock, **kwargs)

    def saved(self):
        return json.loads((self.folder / TRIAGE_NAME).read_bytes())

    def test_top_selection_progressive_persistence_and_rerun(self):
        seen = []

        def script(bundle, number):
            document = read_triage(self.folder)
            seen.append((document["job"]["state"], {k: v["state"] for k, v in document["findings"].items()}))
            return ok(bundle)

        server = self.broker(script)
        self.assertEqual(self.run_job(limit=3), "done")
        self.assertEqual([item[2] for item in server.requests], self.ids[:3])
        self.assertTrue(all(item[:2] == ("/triage/claude_code", "claude-test") for item in server.requests))
        # While finding 2 was in flight, finding 1 was already saved and 2 was running.
        self.assertEqual(seen[1][0], "running")
        self.assertEqual(seen[1][1][self.ids[0]], "done")
        self.assertEqual(seen[1][1][self.ids[1]], "running")
        self.assertEqual(seen[1][1][self.ids[2]], "queued")
        document = self.saved()
        self.assertEqual((document["job"]["state"], document["job"]["requested"], document["job"]["done"],
                          document["job"]["failed"]), ("done", 3, 3, 0))
        record = document["findings"][self.ids[0]]
        self.assertEqual((record["state"], record["model"], record["duration_ms"], record["tool_calls"]),
                         ("done", "claude-test", 1200, 4))
        self.assertEqual(record["verdict"]["finding_id"], self.ids[0])
        # The next top run skips findings that have a verdict.
        server.requests.clear()
        self.assertEqual(self.run_job(limit=3), "done")
        self.assertEqual([item[2] for item in server.requests], self.ids[3:6])
        self.assertEqual(self.saved()["findings"][self.ids[0]]["state"], "done")
        # Re-run one finding.
        server.requests.clear()
        server.script = lambda bundle, number: ok(bundle, kind="likely_false_positive", summary="new")
        self.assertEqual(self.run_job(finding_ids=[self.ids[0]], limit=1), "done")
        self.assertEqual([item[2] for item in server.requests], [self.ids[0]])
        self.assertEqual(self.saved()["findings"][self.ids[0]]["verdict"]["verdict"], "likely_false_positive")
        self.assertEqual(self.saved()["findings"][self.ids[1]]["verdict"]["summary"], SECRET_SUMMARY)
        done = {key for key, value in self.saved()["findings"].items() if value["state"] == "done"}
        self.assertEqual(select_findings(self.report, self.saved(), None, 100),
                         [ident for ident in self.ids if ident not in done])

    def test_stale_report_stops_the_job(self):
        def script(bundle, number):
            (self.folder / FINDINGS_NAME).write_bytes((self.folder / FINDINGS_NAME).read_bytes() + b" ")
            return ok(bundle)

        server = self.broker(script)
        self.assertEqual(self.run_job(limit=3), "stale")
        self.assertEqual(len(server.requests), 1)

    def test_model_change_stops_with_state(self):
        server = self.broker(lambda bundle, number: ok(bundle) if number == 1 else (409, {}))
        self.assertEqual(self.run_job(limit=4), "model_changed")
        self.assertEqual(len(server.requests), 2)
        document = self.saved()
        self.assertEqual(document["job"]["state"], "model_changed")
        self.assertEqual(document["findings"][self.ids[0]]["state"], "done")
        self.assertEqual(document["findings"][self.ids[1]]["state"], "skipped")
        self.assertEqual(document["findings"][self.ids[3]]["state"], "skipped")

    def test_provider_errors_fail_one_finding_and_continue(self):
        def script(bundle, number):
            return {1: (502, {}), 2: (404, {}), 3: (400, {})}.get(number) or ok(bundle)

        self.broker(script)
        self.assertEqual(self.run_job(limit=4), "done")
        states = [self.saved()["findings"][ident] for ident in self.ids[:4]]
        self.assertEqual([item["state"] for item in states], ["failed", "failed", "failed", "done"])
        self.assertEqual([item.get("error_code") for item in states[:3]], ["provider_error", "unavailable", "rejected"])
        self.assertEqual((self.saved()["job"]["done"], self.saved()["job"]["failed"]), (1, 3))

    def test_busy_is_retried_until_the_broker_frees_up(self):
        server = self.broker(lambda bundle, number: (503, {}) if number <= 3 else ok(bundle))
        self.assertEqual(self.run_job(limit=1), "done")
        self.assertEqual(len(server.requests), 4)
        self.assertEqual(self.saved()["findings"][self.ids[0]]["state"], "done")

    def test_persistent_busy_marks_failed_after_the_deadline(self):
        server = self.broker(lambda bundle, number: (503, {}))
        with patch.object(finding_triage, "TRIAGE_TIMEOUT", 0.05), patch.object(finding_triage, "RETRY_DELAY", 0.01):
            self.assertEqual(self.run_job(limit=2), "done")
        self.assertGreater(len(server.requests), 2)
        self.assertEqual(self.saved()["findings"][self.ids[0]]["error_code"], "busy")

    def test_verdict_revalidation_rejects_bad_evidence_and_wrong_finding(self):
        def script(bundle, number):
            if number == 1:
                return ok(bundle, path="../outside.php")
            if number == 2:
                data = verdict(bundle)
                data["finding_id"] = "F" + "0" * 16
                return 200, {"verdict": data, "model": "claude-test", "duration_ms": 1, "tool_calls": 1}
            return 200, {"verdict": verdict(bundle), "model": "claude-test", "duration_ms": 1}

        self.broker(script)
        self.assertEqual(self.run_job(limit=3), "done")
        records = [self.saved()["findings"][ident] for ident in self.ids[:3]]
        self.assertEqual([item["state"] for item in records], ["failed"] * 3)
        self.assertEqual({item["error_code"] for item in records}, {"invalid_verdict"})
        self.assertTrue(all("verdict" not in item for item in records))

    def test_other_owner_and_missing_socket(self):
        server = self.broker(lambda bundle, number: ok(bundle))
        self.assertEqual(triage_findings(self.folder, "someone-else", "claude_code", "m", socket_path=self.sock), "stale")
        self.assertEqual(server.requests, [])
        self.assertFalse((self.folder / TRIAGE_NAME).exists())
        self.assertEqual(triage_findings(self.folder, self.owner, "codex", "m", socket_path=self.sock), "unsupported")
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CODEVISOR_CLOUD_SOCKET", None)
            self.assertEqual(triage_findings(self.folder, self.owner, "claude_code", "m", limit=2), "done")
        self.assertEqual(self.saved()["findings"][self.ids[0]]["error_code"], "unavailable")

    def test_quota_failure_stops_without_writing(self):
        server = self.broker(lambda bundle, number: ok(bundle))
        with patch("codevisor.pipeline.revision_store.RevisionStore._check_quota", side_effect=StorageLimitExceeded("full")):
            self.assertEqual(self.run_job(limit=2), "stale")
        self.assertEqual(server.requests, [])
        self.assertFalse((self.folder / TRIAGE_NAME).exists())

    def test_deleted_revision_stops(self):
        def script(bundle, number):
            (self.folder / ".owner").unlink()
            return ok(bundle)

        server = self.broker(script)
        self.assertEqual(self.run_job(limit=3), "stale")
        self.assertEqual(len(server.requests), 1)

    def test_logs_never_contain_source_or_verdict_text(self):
        records = []

        class Collect(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        handler = Collect(level=logging.DEBUG)
        logging.getLogger().addHandler(handler)
        old = logging.getLogger().level
        logging.getLogger().setLevel(logging.DEBUG)
        self.addCleanup(lambda: (logging.getLogger().removeHandler(handler), logging.getLogger().setLevel(old)))
        self.broker(lambda bundle, number: (502, {}) if number == 1 else (
            ok(bundle, path="../x") if number == 2 else ok(bundle)))
        self.run_job(limit=3)
        text = "\n".join(records)
        for fragment in (SECRET_SUMMARY, "wpdb", "SELECT", "$_GET", "look at the sink"):
            self.assertNotIn(fragment, text)

    def test_enqueue_refuses_a_second_job(self):
        queue = type("Queue", (), {"connection": object(), "enqueue_call": lambda self, *a, **k: calls.append(k)})()
        calls = []
        with patch.object(finding_triage, "triage_active", return_value=False):
            self.assertTrue(finding_triage.enqueue_triage(self.folder, self.owner, "claude_code", "m", queue=queue))
        self.assertEqual(calls[0]["job_id"], finding_triage.triage_job_id(self.folder.name))
        self.assertGreaterEqual(calls[0]["timeout"], 20 * 270)
        with patch.object(finding_triage, "triage_active", return_value=True):
            self.assertFalse(finding_triage.enqueue_triage(self.folder, self.owner, "claude_code", "m", queue=queue))
        self.assertEqual(len(calls), 1)
