"""Worker confirmation job against a fake broker on a Unix socket."""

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
from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox import finding_confirm
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from codevisor.sandbox.finding_confirm import (confirm_findings, enqueue_confirmation, helper_connected, read_confirmation,
                             select_candidates)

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
SECRET = "SECRET-DETAIL-TEXT"
ORACLES = {"sqli": "query_log", "xss": "html_marker", "file_inclusion": "file_read",
           "missing_authorization": "differential_content", "csrf": "state_change"}


def spec_for(finding):
    entry = cp.testable_entries(finding)[0]
    kind = finding["class"]
    return {"template": "wp_ajax", "entry_id": entry["id"],
            "role": "anonymous" if entry["kind"].endswith("nopriv") else "subscriber",
            "action": cp.action_for(entry), "route": None, "method": "GET", "shortcode": None, "nonce": None,
            "params": [{"name": "t", "value": "{{MARKER}}", "location": "query"}], "fixtures": [],
            "oracle": {"kind": ORACLES[kind], "compare_role": "administrator" if kind == "missing_authorization"
                       else None,
                       "observe": {"type": "option", "name": "cv_opt", "key": None, "expect": "changed"}
                       if kind == "csrf" else None},
            "rationale": "Send the marker through the handler.",
         "manual": {"setup": [], "steps": ["Open {{SITE_URL}}.", "Send the request."], "vulnerable_if": "The marker appears.", "safe_if": "It does not."}, "screenshots": []}


def result_for(run_id, result="confirmed", reason="oracle_observed", detail=""):
    return cp.make_result(run_id, result, reason, detail, environment={"wordpress": "6.9", "php": "8.3"},
                          observations=[{"label": "oracle", "text": "marker seen"}],
                          evidence_path="confirmations/rev/F1/20260101T000000Z-abcd1234", duration_ms=1500)


class Broker(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path, report):
        self.report = report
        self.connected = True
        self.spec_script = None
        self.run_script = None
        self.spec_calls = []
        self.run_calls = []
        super().__init__(path, Handler)

    def finding(self, ident):
        return next(item for item in self.report["findings"] if item["id"] == ident)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, status, data):
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.send_json(200, {"connected": self.server.connected})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        server = self.server
        if self.path.startswith("/spec/"):
            request = body["request"]
            server.spec_calls.append((self.path, self.headers.get("X-Codevisor-Model"), request))
            finding = server.finding(request["finding"]["id"])
            status, data = server.spec_script(request, finding, len(server.spec_calls))
        else:
            server.run_calls.append(body)
            status, data = server.run_script(body, len(server.run_calls))
        self.send_json(status, data)


def good_spec(request, finding, number):
    return 200, {"spec": spec_for(finding), "model": "claude-test", "duration_ms": 900}


def good_run(body, number):
    return 200, result_for(body["run_id"])


def start_broker(test):
    test.dir = tempfile.mkdtemp(dir="/tmp")
    test.addCleanup(shutil.rmtree, test.dir, True)
    test.sock = os.path.join(test.dir, "b.sock")
    test.server = Broker(test.sock, test.report)
    test.server.spec_script, test.server.run_script = good_spec, good_run
    threading.Thread(target=test.server.serve_forever, daemon=True).start()
    test.addCleanup(lambda: (test.server.shutdown(), test.server.server_close()))
    for name in ("RETRY_DELAY", "HELPER_WAIT"):
        patcher = patch.object(finding_confirm, name, 0)
        patcher.start()
        test.addCleanup(patcher.stop)


class ConfirmJobTests(TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.owner = "confirm-owner"
        folder = self.root / ("wp-" + "a" * 32)
        folder.mkdir()
        archive = folder / "plugin.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("plugin.php", PLUGIN)
        backend.resubmit_file(str(archive), owner=self.owner, review_provider="off", render_mode="studio")
        self.folder = folder
        self.report = json.loads((folder / FINDINGS_NAME).read_bytes())
        self.ids = [item["id"] for item in sorted(self.report["findings"], key=lambda f: (-f["priority"], f["id"]))]
        self.assertGreaterEqual(len(self.ids), 6)
        start_broker(self)

    def run_job(self, ids=None, trigger="manual"):
        ids = self.ids[:2] if ids is None else ids
        return confirm_findings(self.folder, self.owner, "claude_code", "claude-test", ids, trigger,
                                socket_path=self.sock)

    def saved(self):
        return json.loads((self.folder / cp.CONFIRM_NAME).read_bytes())

    def test_upload_record_written_at_intake(self):
        record = json.loads((self.folder / cp.UPLOAD_NAME).read_bytes())
        self.assertEqual(record["file"], "plugin.zip")
        self.assertEqual(record["bytes"], (self.folder / "plugin.zip").stat().st_size)
        self.assertTrue(cp.SHA256.fullmatch(record["sha256"]))

    def test_manual_run_persists_the_interface_document(self):
        seen = []
        original = good_run

        def run_script(body, number):
            document = read_confirmation(self.folder)
            seen.append((document["job"]["state"], {k: v["state"] for k, v in document["findings"].items()}))
            return original(body, number)

        self.server.run_script = run_script
        self.assertEqual(self.run_job(self.ids[:2]), "done")
        self.assertEqual(seen[0], ("running", {self.ids[0]: "running", self.ids[1]: "queued"}))
        self.assertEqual(seen[1][1], {self.ids[0]: "done", self.ids[1]: "running"})
        document = self.saved()
        self.assertEqual(document["schema"], 1)
        self.assertEqual(len(document["report_digest"]), 64)
        job = document["job"]
        self.assertEqual((job["state"], job["provider"], job["model"], job["requested"], job["done"], job["failed"],
                          job["trigger"]), ("done", "claude_code", "claude-test", 2, 2, 0, "manual"))
        self.assertIsNotNone(job["finished"])
        self.assertEqual(document["helper"], {"connected": True})
        record = document["findings"][self.ids[0]]
        self.assertEqual((record["state"], record["result"], record["reason"], record["attempts"], record["model"]),
                         ("done", "confirmed", "oracle_observed", 1, "claude-test"))
        self.assertEqual(record["rejections"], [])
        self.assertEqual(record["spec"], spec_for(self.server.finding(self.ids[0])))
        self.assertEqual(record["environment"], {"wordpress": "6.9", "php": "8.3"})
        self.assertEqual(record["evidence_path"], "confirmations/rev/F1/20260101T000000Z-abcd1234")
        self.assertTrue(cp.RUN_ID.fullmatch(record["run_id"]))
        self.assertEqual(record["duration_ms"], 1500)
        self.assertEqual(record["observations"], [{"label": "oracle", "text": "marker seen"}])
        # The run request carries the retained upload, the revision and the compact finding digest.
        body = self.server.run_calls[0]
        upload = json.loads((self.folder / cp.UPLOAD_NAME).read_bytes())
        self.assertEqual((body["revision"], body["archive"], body["archive_sha256"]),
                         (self.folder.name, "plugin.zip", upload["sha256"]))
        self.assertIsNone(cp.validate_run_request(body))
        self.assertEqual(self.server.spec_calls[0][:2], ("/spec/claude_code", "claude-test"))

    def test_auto_selection_uses_triage_priority_and_limit(self):
        findings = [{"id": "F%016x" % n, "priority": 100 - n, "class": "sqli",
                     "reachability": {"entries": [{"id": "E1", "kind": "wp_ajax", "hook": "wp_ajax_x"}]}}
                    for n in range(8)]
        findings.append({"id": "F" + "f" * 16, "priority": 100, "class": "sqli", "reachability": {"entries": []}})
        findings.append({"id": "F" + "e" * 16, "priority": 99, "class": "xss",
                         "reachability": {"entries": [{"id": "E1", "kind": "wp_ajax", "hook": "wp_ajax_x"}]}})
        report = {"findings": findings}

        def verdicts(kind, state="done"):
            return {"state": state, "verdict": {"verdict": kind}}

        triage = {"findings": {item["id"]: verdicts("likely_true_positive") for item in findings}}
        triage["findings"][findings[0]["id"]] = verdicts("likely_false_positive")
        triage["findings"][findings[1]["id"]] = verdicts("needs_human")
        triage["findings"][findings[2]["id"]] = {"state": "failed"}
        del triage["findings"][findings[3]["id"]]
        triage["findings"]["F" + "e" * 16] = verdicts("likely_true_positive")
        confirmation = {"findings": {findings[4]["id"]: {"state": "done"}, findings[5]["id"]: {"state": "failed"}}}
        chosen = select_candidates(report, triage, confirmation)
        # f-id has no entries (not testable); the priority tie at 99 breaks on id.
        self.assertEqual(chosen, [findings[1]["id"], "F" + "e" * 16, findings[5]["id"], findings[6]["id"],
                                  findings[7]["id"]])
        self.assertEqual(select_candidates(report, None, None), [])
        self.assertEqual(select_candidates(report, triage, None, [findings[0]["id"], "F" + "9" * 16, findings[9]["id"]]),
                         [findings[0]["id"], findings[9]["id"]])

    def test_manual_non_testable_findings_are_decided_locally(self):
        report = {"findings": [{"id": "F" + "1" * 16, "class": "sqli", "reachability": {"entries": []}},
                               {"id": "F" + "2" * 16, "class": "unknown_class",
                                "reachability": {"entries": [{"id": "E1", "kind": "wp_ajax", "hook": "wp_ajax_x"}]}}]}
        for item in report["findings"]:
            self.assertFalse(cp.is_testable(item))
        run = finding_confirm._Run(self.folder, self.owner, "claude_code", "m", "j", "manual")
        self.assertEqual(finding_confirm._local_reason(report["findings"][0])[0], "no_template")
        self.assertEqual(finding_confirm._local_reason(report["findings"][1])[0], "no_oracle")
        self.assertIsNone(finding_confirm._local_reason(self.server.finding(self.ids[0])))
        del run

    def test_spec_correction_loop_includes_helper_side_rejection(self):
        def spec_script(request, finding, number):
            if number == 1:
                broken = spec_for(finding)
                broken["action"] = "wrong"
                return 200, {"spec": broken, "model": "claude-test", "duration_ms": 1}
            if number == 2:
                return 200, {"spec": None, "model": "claude-test", "duration_ms": 1,
                             "rejection": "route must be null for this template."}
            return good_spec(request, finding, number)

        self.server.spec_script = spec_script
        self.assertEqual(self.run_job(self.ids[:1]), "done")
        self.assertEqual(len(self.server.run_calls), 1)
        self.assertEqual(self.server.spec_calls[0][2]["rejections"], [])
        self.assertEqual(self.server.spec_calls[1][2]["rejections"][0][:15], "action must be ")
        self.assertEqual(self.server.spec_calls[2][2]["rejections"][1], "route must be null for this template.")
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual((record["result"], record["attempts"], len(record["rejections"])), ("confirmed", 3, 2))

        # A helper-side not_testable/spec_rejected feeds its detail into the next attempt of the same budget.
        def run_script(body, number):
            if number == 1:
                return 200, result_for(body["run_id"], "not_testable", "spec_rejected", SECRET)
            return good_run(body, number)

        self.server.spec_script, self.server.run_script = good_spec, run_script
        self.server.spec_calls.clear()
        self.server.run_calls.clear()
        self.assertEqual(self.run_job(self.ids[:1]), "done")
        self.assertEqual(self.server.spec_calls[1][2]["rejections"], [SECRET])
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual((record["result"], record["attempts"], record["rejections"]), ("confirmed", 2, [SECRET]))
        self.assertNotEqual(self.server.run_calls[0]["run_id"], self.server.run_calls[1]["run_id"])

    def test_compare_silent_result_is_fed_back_for_another_spec(self):
        def run_script(body, number):
            if number == 1:
                return 200, result_for(body["run_id"], "not_reproduced", "compare_silent", SECRET)
            return good_run(body, number)

        self.server.spec_script, self.server.run_script = good_spec, run_script
        self.assertEqual(self.run_job(self.ids[:1]), "done")
        self.assertEqual(len(self.server.run_calls), 2)
        self.assertEqual(self.server.spec_calls[1][2]["rejections"], [SECRET])
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual((record["result"], record["attempts"]), ("confirmed", 2))

    def test_operator_php_goes_into_every_run_request_of_a_single_finding(self):
        self.assertEqual(confirm_findings(self.folder, self.owner, "claude_code", "claude-test", self.ids[:1],
                                          "manual", socket_path=self.sock, php="7.4"), "done")
        self.assertEqual(self.server.run_calls[0]["php"], "7.4")
        self.assertIsNone(cp.validate_run_request(self.server.run_calls[0]))
        # Several findings, an automatic run or an unknown version: the spec or the headers decide.
        for ids, trigger, php in ((self.ids[:2], "manual", "7.4"), (self.ids[2:3], "auto", "7.4"),
                                  (self.ids[3:4], "manual", "7.3")):
            self.server.run_calls.clear()
            confirm_findings(self.folder, self.owner, "claude_code", "claude-test", ids, trigger,
                             socket_path=self.sock, php=php)
            self.assertTrue(self.server.run_calls)
            self.assertFalse(any("php" in body for body in self.server.run_calls))

    def test_plugin_crash_is_fed_back_with_the_php_version(self):
        def run_script(body, number):
            if number == 1:
                return 200, result_for(body["run_id"], "not_testable", "plugin_crashed", "Undefined constant")
            return good_run(body, number)

        self.server.run_script = run_script
        self.assertEqual(self.run_job(self.ids[:1]), "done")
        self.assertEqual(len(self.server.run_calls), 2)
        self.assertEqual(self.server.spec_calls[1][2]["rejections"], ["On PHP 8.3: Undefined constant"])
        self.assertEqual(self.saved()["findings"][self.ids[0]]["result"], "confirmed")

    def test_plugin_crash_on_the_operators_php_is_not_retried(self):
        self.server.run_script = lambda body, number: (
            200, result_for(body["run_id"], "not_testable", "plugin_crashed", "Undefined constant"))
        confirm_findings(self.folder, self.owner, "claude_code", "claude-test", self.ids[:1], "manual",
                         socket_path=self.sock, php="8.3")
        self.assertEqual(len(self.server.run_calls), 1)
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual((record["result"], record["reason"]), ("not_testable", "plugin_crashed"))

    def test_compare_silent_on_last_attempt_is_kept(self):
        self.server.spec_script = good_spec
        self.server.run_script = lambda body, number: (
            200, result_for(body["run_id"], "not_reproduced", "compare_silent", "silent %d" % number))
        self.assertEqual(self.run_job(self.ids[:1]), "done")
        self.assertEqual(len(self.server.run_calls), cp.SPEC_ATTEMPTS)
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual((record["state"], record["result"], record["reason"]), ("done", "not_reproduced", "compare_silent"))

    def test_exhausted_spec_budget_is_spec_rejected(self):
        self.server.spec_script = lambda request, finding, number: (
            200, {"spec": None, "model": "claude-test", "duration_ms": 1, "rejection": "nope %d" % number})
        self.assertEqual(self.run_job(self.ids[:1]), "done")
        self.assertEqual(self.server.run_calls, [])
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual((record["state"], record["result"], record["reason"], record["attempts"]),
                         ("failed", "not_testable", "spec_rejected", cp.SPEC_ATTEMPTS))
        self.assertEqual(record["rejections"], ["nope %d" % number for number in range(1, cp.SPEC_ATTEMPTS + 1)])
        self.assertEqual(self.saved()["job"]["failed"], 1)

    def test_helper_keeps_rejecting_on_the_last_attempt(self):
        self.server.run_script = lambda body, number: (200, result_for(body["run_id"], "not_testable",
                                                                       "spec_rejected", "bad nonce"))
        self.run_job(self.ids[:1])
        self.assertEqual(len(self.server.spec_calls), cp.SPEC_ATTEMPTS)
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual((record["result"], record["reason"], record["attempts"]),
                         ("not_testable", "spec_rejected", cp.SPEC_ATTEMPTS))

    def test_provider_unavailable(self):
        self.server.spec_script = lambda request, finding, number: (502, {})
        self.run_job(self.ids[:1])
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual((record["result"], record["reason"]), ("not_testable", "provider_unavailable"))
        self.server.spec_script = lambda request, finding, number: (404, {})
        self.run_job(self.ids[:1])
        self.assertEqual(self.saved()["findings"][self.ids[0]]["reason"], "provider_unavailable")

    def test_busy_spec_is_retried_until_the_broker_frees_up(self):
        self.server.spec_script = lambda request, finding, number: (
            (503, {}) if number <= 3 else good_spec(request, finding, number))
        self.assertEqual(self.run_job(self.ids[:1]), "done")
        self.assertEqual(len(self.server.spec_calls), 4)
        self.assertEqual(self.saved()["findings"][self.ids[0]]["result"], "confirmed")

    def test_busy_run_is_retried_until_the_helper_frees_up(self):
        self.server.run_script = lambda body, number: (503, {}) if number <= 3 else good_run(body, number)
        self.assertEqual(self.run_job(self.ids[:1]), "done")
        self.assertEqual(len(self.server.run_calls), 4)
        self.assertEqual(self.saved()["findings"][self.ids[0]]["result"], "confirmed")

    def test_spec_busy_past_the_deadline_is_a_rerunnable_harness_error(self):
        self.server.spec_script = lambda request, finding, number: (503, {})
        with patch.object(finding_confirm, "SPEC_TIMEOUT", 0.05), patch.object(finding_confirm, "RETRY_DELAY", 0.01):
            self.run_job(self.ids[:1])
        self.assertGreater(len(self.server.spec_calls), 2)
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual((record["state"], record["result"], record["reason"]), ("failed", "harness_error", "busy"))
        self.assertIn("run the test again", record["detail"])

    def test_standalone_revision_runs_no_wordpress_test(self):
        record = {"schema": 1, "archive_sha256": "0" * 64, "detected": {"type": "standalone"}, "app": None,
                  "choice": "automatic", "settings": {}}
        path = self.folder / ".project.json"
        path.write_text(json.dumps(record), encoding="utf-8")
        self.assertEqual(self.run_job(self.ids[:2]), "done")
        self.assertEqual((self.server.spec_calls, self.server.run_calls), ([], []))
        for ident in self.ids[:2]:
            saved = self.saved()["findings"][ident]
            self.assertEqual((saved["result"], saved["reason"]), ("not_testable", "no_template"))
        path.write_text(json.dumps({**record, "choice": "wordpress_plugin"}), encoding="utf-8")
        self.run_job(self.ids[:1])
        self.assertEqual(self.saved()["findings"][self.ids[0]]["result"], "confirmed")

    def test_intake_records_the_project_type(self):
        archive = self.root / ("wp-" + "b" * 32)
        archive.mkdir()
        shutil.copy(self.folder / "plugin.zip", archive)
        with patch.object(backend, "record_project") as record:
            backend.resubmit_file(str(archive / "plugin.zip"), owner=self.owner, review_provider="off",
                                  render_mode="studio")
        record.assert_called_once_with(str(archive), str(archive / "plugin.zip"))

    def test_digest_mismatch_never_contacts_the_helper(self):
        (self.folder / "plugin.zip").write_bytes(b"tampered")
        self.assertEqual(self.run_job(self.ids[:2]), "done")
        self.assertEqual((self.server.spec_calls, self.server.run_calls), ([], []))
        for ident in self.ids[:2]:
            record = self.saved()["findings"][ident]
            self.assertEqual((record["result"], record["reason"]), ("not_testable", "digest_mismatch"))
        (self.folder / cp.UPLOAD_NAME).unlink()
        self.run_job(self.ids[:1])
        self.assertEqual(self.saved()["findings"][self.ids[0]]["reason"], "digest_mismatch")

    def test_helper_unavailable_records_all_and_stops(self):
        self.server.connected = False
        self.assertEqual(self.run_job(self.ids[:3], trigger="auto"), "done")
        self.assertEqual((self.server.spec_calls, self.server.run_calls), ([], []))
        document = self.saved()
        self.assertEqual(document["helper"], {"connected": False})
        for ident in self.ids[:3]:
            record = document["findings"][ident]
            self.assertEqual((record["state"], record["result"], record["reason"]),
                             ("failed", "harness_error", "helper_unavailable"))
        self.assertEqual(document["job"]["failed"], 3)

    def test_helper_that_links_while_waiting_is_used(self):
        answers = iter([False, False, True])
        with patch.object(finding_confirm, "helper_connected", side_effect=lambda path: next(answers, True)), \
                patch.object(finding_confirm, "HELPER_WAIT", 5), patch.object(finding_confirm, "HELPER_POLL", 0):
            self.assertEqual(self.run_job(self.ids[:1]), "done")
        self.assertEqual(len(self.server.run_calls), 1)
        self.assertEqual(self.saved()["findings"][self.ids[0]]["result"], "confirmed")

    def test_run_failures_map_to_reasons(self):
        outcomes = {404: "helper_unavailable", 503: "busy", 400: "invalid_response", 502: "sandbox_failed"}
        for status, reason in outcomes.items():
            self.server.run_script = lambda body, number, status=status: (status, {})
            with patch.object(finding_confirm, "CONFIRM_TIMEOUT", 0.05), \
                    patch.object(finding_confirm, "RETRY_DELAY", 0.01):
                self.run_job(self.ids[:1])
            record = self.saved()["findings"][self.ids[0]]
            self.assertEqual((record["state"], record["result"], record["reason"]),
                             ("failed", "harness_error", reason), status)
        for bad in (lambda body: {**result_for(body["run_id"]), "run_id": "0" * 32},
                    lambda body: {**result_for(body["run_id"]), "result": "confirmed", "reason": "busy"},
                    lambda body: {"result": "confirmed"}):
            self.server.run_script = lambda body, number, bad=bad: (200, bad(body))
            self.run_job(self.ids[:1])
            self.assertEqual(self.saved()["findings"][self.ids[0]]["reason"], "invalid_response")

    def test_not_reproduced_and_not_testable_results_are_done(self):
        self.server.run_script = lambda body, number: (200, result_for(body["run_id"], "not_reproduced",
                                                                       "control_matched"))
        self.run_job(self.ids[:1])
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual((record["state"], record["result"], record["reason"]), ("done", "not_reproduced",
                                                                              "control_matched"))
        self.assertEqual(self.saved()["job"]["done"], 1)

    def test_stale_revision_stops_the_job(self):
        def run_script(body, number):
            (self.folder / FINDINGS_NAME).write_bytes((self.folder / FINDINGS_NAME).read_bytes() + b" ")
            return good_run(body, number)

        self.server.run_script = run_script
        self.assertEqual(self.run_job(self.ids[:3]), "stale")
        self.assertEqual(len(self.server.run_calls), 1)

    def test_deleted_revision_and_other_owner_stop(self):
        self.assertEqual(confirm_findings(self.folder, "someone-else", "claude_code", "m", self.ids[:1], "manual",
                                          socket_path=self.sock), "stale")
        self.assertEqual(self.server.spec_calls, [])
        self.assertFalse((self.folder / cp.CONFIRM_NAME).exists())
        self.assertEqual(confirm_findings(self.folder, self.owner, "codex", "m", self.ids[:1], "manual",
                                          socket_path=self.sock), "unsupported")

    def test_model_change_stops_with_state(self):
        self.server.spec_script = lambda request, finding, number: (
            good_spec(request, finding, number) if number == 1 else (409, {}))
        self.assertEqual(self.run_job(self.ids[:4]), "model_changed")
        document = self.saved()
        self.assertEqual(document["job"]["state"], "model_changed")
        self.assertEqual(document["findings"][self.ids[0]]["state"], "done")
        self.assertEqual(document["findings"][self.ids[1]]["state"], "skipped")
        self.assertEqual(document["findings"][self.ids[3]]["state"], "skipped")

    def test_missing_socket_records_helper_unavailable(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CODEVISOR_CLOUD_SOCKET", None)
            confirm_findings(self.folder, self.owner, "claude_code", "m", self.ids[:1], "manual")
        self.assertEqual(self.saved()["findings"][self.ids[0]]["reason"], "helper_unavailable")

    def test_helper_connected_reads_the_broker(self):
        self.assertTrue(helper_connected(self.sock))
        self.server.connected = False
        self.assertFalse(helper_connected(self.sock))
        self.assertFalse(helper_connected(os.path.join(self.dir, "missing.sock")))
        self.assertFalse(helper_connected(None))

    def test_read_confirmation_drops_unknown_findings_and_symlinks(self):
        self.run_job(self.ids[:1])
        self.assertEqual(list(read_confirmation(self.folder, set(self.ids))["findings"]), [self.ids[0]])
        self.assertEqual(read_confirmation(self.folder, {self.ids[3]})["findings"], {})
        self.assertIsNone(read_confirmation(self.root / "missing"))

    def test_logs_never_contain_spec_or_result_text(self):
        records = []

        class Collect(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        handler = Collect(level=logging.DEBUG)
        logging.getLogger().addHandler(handler)
        old = logging.getLogger().level
        logging.getLogger().setLevel(logging.DEBUG)
        self.addCleanup(lambda: (logging.getLogger().removeHandler(handler), logging.getLogger().setLevel(old)))
        self.server.run_script = lambda body, number: (200, result_for(body["run_id"], "not_testable",
                                                                       "spec_rejected", SECRET))
        self.run_job(self.ids[:2])
        text = "\n".join(records)
        for fragment in (SECRET, "wpdb", "SELECT", "$_GET", "{{MARKER}}"):
            self.assertNotIn(fragment, text)

    def test_enqueue_refuses_when_nothing_qualifies_or_a_job_is_active(self):
        calls = []
        queue = type("Queue", (), {"connection": object(), "enqueue_call": lambda self, *a, **k: calls.append(k)})()
        with patch.object(finding_confirm, "confirmation_active", return_value=False):
            self.assertFalse(enqueue_confirmation(self.folder, self.owner, "claude_code", "m", queue=queue))
            self.assertFalse(enqueue_confirmation(self.folder, self.owner, "codex", "m", queue=queue,
                                                  finding_ids=self.ids[:1]))
            self.assertTrue(enqueue_confirmation(self.folder, self.owner, "claude_code", "m", queue=queue,
                                                 finding_ids=self.ids[:1], trigger="manual"))
        self.assertEqual(calls[0]["job_id"], finding_confirm.confirm_job_id(self.folder.name))
        self.assertEqual(calls[0]["args"][4:], (self.ids[:1], "manual"))
        self.assertIsNone(calls[0]["kwargs"])
        with patch.object(finding_confirm, "confirmation_active", return_value=False):
            self.assertTrue(enqueue_confirmation(self.folder, self.owner, "claude_code", "m", queue=queue,
                                                 finding_ids=self.ids[:1], trigger="manual", php="7.4"))
        self.assertEqual(calls.pop()["kwargs"], {"php": "7.4"})
        with patch.object(finding_confirm, "confirmation_active", return_value=True):
            self.assertFalse(enqueue_confirmation(self.folder, self.owner, "claude_code", "m", queue=queue,
                                                  finding_ids=self.ids[:1]))
        self.assertEqual(len(calls), 1)
        self.assertFalse(enqueue_confirmation(self.folder, self.owner, "claude_code", "m"))

    def test_triage_completion_queues_auto_confirmation(self):
        from codevisor.review import finding_triage
        with patch("codevisor.sandbox.finding_confirm.enqueue_confirmation") as enqueue:
            finding_triage._start_confirmation(self.folder, self.owner, "claude_code", "m")
            enqueue.assert_called_once_with(self.folder, self.owner, "claude_code", "m", trigger="auto")
        with patch("codevisor.sandbox.finding_confirm.enqueue_confirmation", side_effect=RuntimeError("boom")):
            finding_triage._start_confirmation(self.folder, self.owner, "claude_code", "m")


PAGES = Path(__file__).parent / "fixtures" / "standalone" / "page-tests"


STEP = {"method": "POST", "path": "login.php", "params": [{"name": "email", "value": "{{LOGIN_EMAIL}}"},
        {"name": "password", "value": "{{LOGIN_PASSWORD}}"}]}


def page_run(database="supplied", **over):
    schema = {"database": database, "guessed_type": False, "additions": [
        {"table": "wishes", "column": None, "at": [{"path": "page-tests/wish.php", "line": 4}]}] if database == "repaired" else []}

    def answer(body, number):
        return 200, cp.make_result(body["run_id"], "confirmed", "oracle_observed", "It works.",
                                   environment={"php": "8.2.1", "mariadb": "11.4.1"}, schema=schema, duration_ms=5,
                                   transcript={"schema": schema, "spec": body["spec"]}, **over)
    return answer


class PageJobTests(TestCase):
    """The owned fixture `page-tests` from the upload to the run request, with a fake sandbox service."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.owner = "confirm-owner"
        self.folder = Path(directory.name) / ("shop-" + "a" * 32)
        self.folder.mkdir()
        archive = self.folder / "pages.zip"
        with ZipFile(archive, "w") as bundle:
            for path in sorted(PAGES.rglob("*")):
                if path.is_file():
                    bundle.write(path, "page-tests/" + path.relative_to(PAGES).as_posix())
        backend.resubmit_file(str(archive), owner=self.owner, review_provider="off", render_mode="studio")
        self.report = json.loads((self.folder / FINDINGS_NAME).read_bytes())
        self.by_page = {}
        for item in self.report["findings"]:
            self.by_page.setdefault((item["sink"]["path"].removeprefix("source/page-tests/"), item["class"]), item["id"])
        start_broker(self)
        self.server.run_script = page_run()

    def run_job(self, *pages, trigger="manual", **options):
        ids = [self.by_page[page] for page in pages]
        self.assertEqual(confirm_findings(self.folder, self.owner, "", "", ids, trigger, socket_path=self.sock, **options),
                         "done")
        found = json.loads((self.folder / cp.CONFIRM_NAME).read_bytes())["findings"]
        return [found[ident] for ident in ids]

    def test_the_request_has_the_plan_and_the_statements_and_no_model_wrote_it(self):
        saved, = self.run_job(("profile.php", "sqli"))
        self.assertEqual(self.server.spec_calls, [])
        body, = self.server.run_calls
        self.assertIsNone(cp.validate_run_request(body))
        self.assertEqual({(item["location"], item["name"]): item["value"] for item in body["spec"]["params"]},
                         {("body", "city"): "{{MARKER_VALUE}}", ("body", "save"): "1", ("body", "code"): "999999937"})
        self.assertEqual(body["finding"]["entries"][0]["path"], "page-tests/profile.php")
        self.assertEqual((body["app"]["php"], body["app"]["database"]["name"]), ("8.2", "pages_db"))
        self.assertIs(body["schema_check"]["repair"], False)
        self.assertTrue(any("INTO wishes" in (item["sql"] or "") for item in body["schema_check"]["statements"]))
        self.assertEqual((saved["state"], saved["result"], saved["model"], saved["attempts"]), ("done", "confirmed", "", 1))
        self.assertEqual(saved["schema"], {"database": "supplied", "additions": [], "guessed_type": False})
        self.assertEqual(saved["spec"], body["spec"])
        transcripts = json.loads((self.folder / cp.TRANSCRIPT_NAME).read_bytes())
        self.assertIn(saved["run_id"], json.dumps(transcripts))

    def test_the_additions_are_saved(self):
        self.server.run_script = page_run("repaired")
        saved, = self.run_job(("wish.php", "sqli"))
        self.assertEqual(saved["schema"]["additions"][0]["table"], "wishes")
        self.assertEqual(cp.schema_label(saved["result"], saved["schema"]), "Confirmed after schema repair")

    def test_C1_page_in_a_subfolder(self):
        self.run_job(("sub folder/list items.php", "sqli"))
        body, = self.server.run_calls
        self.assertEqual(body["spec"]["params"], [{"name": "filter[label]", "value": "{{MARKER_VALUE}}", "location": "query"}])
        self.assertIn("sub%20folder/list%20items.php", body["spec"]["manual"]["steps"][0])

    def test_a_page_that_needs_a_login_is_not_sent_without_steps(self):
        saved, = self.run_job(("member.php", "sqli"))
        self.assertEqual((saved["result"], saved["reason"], self.server.run_calls), ("not_testable", "login_unknown", []))
        self.assertIsNone(saved["access"])

    def save_steps(self, steps):
        path = self.folder / ".project.json"
        record = json.loads(path.read_bytes())
        record["settings"]["login"] = steps
        path.write_text(json.dumps(record))

    def given_steps(self, page="search.php"):
        from codevisor.analysis import page_request
        seen = []
        original = page_request.PageRequests

        def build(sources, login_steps=None):
            seen.append(login_steps)
            return original(sources, login_steps=login_steps)

        with patch.object(page_request, "PageRequests", build):
            self.run_job((page, "sqli"))
        return seen

    def test_the_owners_steps_go_to_the_requests(self):
        self.assertEqual(self.given_steps(), [None])
        self.save_steps([STEP])
        self.assertEqual(self.given_steps(), [[STEP]])
        self.save_steps([{**STEP, "path": "http://evil.test/"}])
        self.assertEqual(self.given_steps(), [None])

    def test_the_owners_steps_log_the_test_in(self):
        self.save_steps([STEP])
        self.run_job(("member.php", "sqli"))
        body, = self.server.run_calls
        self.assertEqual(body["spec"]["login"]["plans"][0], {"source": "owner", "steps": [STEP]})
        self.assertNotIn("login", body["app"])

    def steps_in_folder(self, url_path, *paths):
        from codevisor.sandbox import site_sandbox
        real = site_sandbox.site_plan

        def plan(record, php=None):
            found, problems = real(record, php)
            return {**found, "url_path": url_path}, problems

        self.save_steps([{**STEP, "path": path} for path in paths])
        with patch.object(site_sandbox, "site_plan", plan):
            return self.given_steps()[0]

    def test_the_owners_steps_get_the_url_folder_one_time(self):
        for url_path, typed, sent in (("shop", "login.php", "shop/login.php"), ("shop", "shop/login.php", "shop/login.php"),
                                      ("shop", "shopping/login.php", "shop/shopping/login.php"),
                                      ("", "admin/index.php", "admin/index.php")):
            found = self.steps_in_folder(url_path, typed)
            self.assertEqual([step["path"] for step in found], [sent], (url_path, typed))

    def test_steps_that_do_not_fit_with_the_folder_are_not_used(self):
        long = "a" * 196 + ".php"
        self.assertIsNone(self.steps_in_folder("shop", long))
        self.assertEqual(self.steps_in_folder("", long)[0]["path"], long)
        with patch.object(finding_confirm, "_login_steps", return_value=(None, "Your login steps were not used.")):
            saved, = self.run_job(("member.php", "sqli"))
            other, = self.run_job(("search.php", "sqli"))
        self.assertEqual(saved["reason"], "login_unknown")
        self.assertTrue(saved["detail"].startswith("Your login steps were not used."))
        self.assertNotIn("login steps", other["detail"])

    def test_access_is_saved_from_the_result(self):
        access = {"without_login": "not_testable", "with_login": "confirmed", "source": "owner"}
        self.server.run_script = page_run(access=access)
        saved, = self.run_job(("search.php", "sqli"))
        self.assertEqual(saved["access"], access)
        self.server.run_script = page_run()
        saved, = self.run_job(("search.php", "sqli"))
        self.assertIsNone(saved["access"])
        self.server.run_script = page_run()
        with patch.object(finding_confirm, "_call", return_value=(503, None)):
            saved, = self.run_job(("search.php", "sqli"))
        self.assertEqual((saved["reason"], saved["access"]), ("busy", None))

    def test_a_record_without_access_stays_readable(self):
        self.run_job(("search.php", "sqli"))
        path = self.folder / cp.CONFIRM_NAME
        document = json.loads(path.read_bytes())
        for record in document["findings"].values():
            del record["access"]
        path.write_text(json.dumps(document))
        self.assertEqual(read_confirmation(self.folder), document)

    def test_C7_a_library_file_gets_only_a_manual_test(self):
        library, own = self.by_page[("plugins/gallery/view.php", "sqli")], self.by_page[("search.php", "sqli")]
        triage = {"findings": {ident: {"state": "done", "verdict": {"verdict": "likely_true_positive"}}
                               for ident in (library, own)}}
        self.assertEqual(select_candidates(self.report, triage, None, standalone=True), [own])
        self.assertEqual(select_candidates(self.report, triage, None), [])
        saved, = self.run_job(("plugins/gallery/view.php", "sqli"))
        self.assertEqual(saved["result"], "confirmed")

    def test_an_application_that_cannot_start(self):
        with patch("codevisor.sandbox.site_sandbox.site_plan", return_value=(None, ["Select the SQL file."])):
            saved, other = self.run_job(("search.php", "sqli"), ("hello.php", "xss"))
        self.assertEqual((saved["reason"], other["reason"], self.server.run_calls), ("site_not_ready", "site_not_ready", []))
        self.assertIn("Select the SQL file.", saved["detail"])

    def test_php_version_of_the_operator_and_keep(self):
        self.server.run_script = page_run(sandbox={"state": "open", "url": "http://cvm-aaaaaaaa.localhost:50123/",
                                                   "logins": [], "path": ""})
        saved, = self.run_job(("search.php", "sqli"), php="8.1")
        body, = self.server.run_calls
        self.assertEqual((body["app"]["php"], body["keep"], "php" in body), ("8.1", True, False))
        self.assertEqual(saved["sandbox"]["run_id"], saved["run_id"])
        with patch.object(finding_confirm, "close_sandbox", return_value="closed") as close:
            self.run_job(("search.php", "sqli"), ("number.php", "sqli"))  # more than one: no sandbox stays open
        self.assertNotIn("keep", self.server.run_calls[-1])
        self.assertEqual(close.call_args.args[1], saved["run_id"])

    def test_the_other_classes_have_no_page_test(self):
        for item in self.report["findings"]:
            if item["class"] not in cp.PAGE_ORACLES:
                self.assertFalse(cp.is_testable(item, True))

    def test_a_provider_is_needed_only_for_a_plugin(self):
        queue = type("Queue", (), {"calls": [], "connection": None,
                                 "enqueue_call": lambda self, *a, **k: self.calls.append(k)})()
        ident = self.by_page[("search.php", "sqli")]
        with patch.object(finding_confirm, "is_standalone", return_value=False):
            self.assertFalse(enqueue_confirmation(self.folder, self.owner, "", "", queue=queue, finding_ids=[ident]))
        self.assertEqual(queue.calls, [])
        with patch.object(finding_confirm, "confirmation_active", return_value=False):
            self.assertTrue(enqueue_confirmation(self.folder, self.owner, "", "", queue=queue, finding_ids=[ident]))
        self.assertEqual(len(queue.calls), 1)
