"""Owned PHP fixtures and model-selected checks against saved evidence."""

from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from lxml import html

from codevisor.pipeline import backend
from codevisor.web.app import app, completed_status
from codevisor.review.automatic_review import _input_batch
from codevisor.analysis.input_inventory import Parser, syntax_markers, verify_inputs
from codevisor.review.review_protocol import (CATEGORIES, CONTROL_OPERATIONS, CONTROL_SHAPES, HANDLING_CHECKS,
                             parse_reviews, validate_facts)
from tests.http_support import request_headers


SOURCE = b"""<?php
// $_POST in a comment
$message = '$_COOKIE in a string';
$_GET['write_only'] = 'test';
$header = $_SERVER['HTTP_X_DISPLAY'];
$headers = getallheaders();
$body = file_get_contents('php://input');
$data = filter_input(INPUT_POST, 'label');
$file = $_FILES['attachment'];
add_action('wp_ajax_nopriv_sample', 'sample');
register_rest_route('example/v1', '/label', []);
"""


def control_responses(facts):
    return {f"record_{fact['id']}": {
        "focus": next(key for key, value in CONTROL_SHAPES.items() if value == fact["shape"]),
        "check": next(key for key, value in CONTROL_OPERATIONS.items() if value == fact["operation"])}
        for fact in facts if fact["kind"] == "control"}


class InputMapTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        settings = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        settings.start()
        self.addCleanup(settings.stop)
        self.client = app.test_client()
        with self.client.session_transaction() as owner:
            owner["owner"] = "input-owner"

    def test_input_markers_ignore_comments_strings_and_writes(self):
        found = list(syntax_markers(SOURCE))
        self.assertEqual([(kind, span["start_line"]) for kind, _, span in found], [
            ("headers", 5), ("headers", 6), ("body", 7), ("form", 8),
            ("files", 9), ("framework", 10), ("framework", 11),
        ])
        span = found[0][2]
        self.assertEqual(SOURCE[span["start_byte"]:span["end_byte"]], b"$_SERVER['HTTP_X_DISPLAY']")

    def test_map_polls_only_pending_owner_reviews(self):
        folder = self.root / "labels"
        folder.mkdir()
        source = folder / "Card.php"
        source.write_bytes(b"<?php\n$title = $_GET['caption'];\n")
        backend.resubmit_file(str(source), owner="input-owner", review_provider="off", render_mode="studio")
        url = "/explore/labels/inputs?category=query"
        self.assertNotIn(b"data-review-status", self.client.get(url).data)
        with patch("codevisor.web.app.model_state", return_value={"state": "pending", "provider": "local"}):
            page = html.fromstring(self.client.get(url).data)
            [status] = page.xpath("//p[@role='status']/@data-review-status")
            self.assertEqual(self.client.get(status).get_json(), {"state": "pending"})
            self.assertEqual(app.test_client().get(status).status_code, 403)
        self.assertEqual(self.client.get(status).get_json(), {"state": "disabled"})

    def test_security_calls_and_model_handling_are_bound_to_source(self):
        folder = self.root / "handling"
        folder.mkdir()
        source = folder / "Form.php"
        data = br"""<?php
// filter_input(INPUT_POST, 'unused')
$text = 'htmlspecialchars($a)';
$a = \FiLtEr_InPuT(INPUT_GET, 'caption');
$b = filter_input(INPUT_GET, 'count', FILTER_VALIDATE_INT);
$c = filter_var($_POST['contact'], FILTER_SANITIZE_EMAIL);
$d = $_POST['title'];
$display = htmlspecialchars($d);
$e = $_POST['separate'];
$display = htmlspecialchars($d);
$f = filter_input(INPUT_POST, 'choice', $mode);
$g = $obj->sanitize_text_field($_GET['value']);
$callable = filter_var(...);
"""
        source.write_bytes(data)

        def review(_path, facts):
            self.assertTrue(validate_facts(facts))
            controls = control_responses(facts)
            self.assertEqual(len(controls), 4)
            facts = [fact for fact in facts if fact["kind"] == "input"]
            for fact in facts:
                self.assertEqual(set(fact), {"id", "kind", "category", "rule", "handling"})
            self.assertEqual({fact["handling"] for fact in facts}, set(HANDLING_CHECKS))
            return {f"record_{fact['id']}": {"focus": "entry_boundary", "check": "syntax",
                    "followup": HANDLING_CHECKS[fact["handling"]][0]} for fact in facts} | controls

        with patch.dict("os.environ", {"CODEVISOR_REVIEW_SOCKET": "review.sock"}), \
                patch("codevisor.review.automatic_review._request_model", side_effect=review):
            backend.resubmit_file(str(source), owner="input-owner", review_provider="local", render_mode="studio")
        report = json.loads((folder / ".review-leads.json").read_bytes())
        inventory = report["inputs"]
        self.assertEqual([m["handling"]["kind"] for m in inventory["items"]], [
            "default_raw", "validation", "sanitization", "encoding", "unseen", "unknown_filter", "unseen"])
        self.assertEqual(inventory["items"][3]["handling"]["span"]["start_line"], 8)
        self.assertEqual(inventory["items"][1]["model_review"]["followup"], "check_failure")
        calls = inventory["controls"]["items"]
        self.assertEqual(inventory["controls"]["counts"], {"filter_input": 3, "filter_var": 1, "htmlspecialchars": 2})
        self.assertEqual([c["span"]["start_line"] for c in calls], [4, 5, 6, 8, 10, 11])
        self.assertEqual(calls[0]["name"], r"\FiLtEr_InPuT")
        for call in calls:
            span = call["span"]
            self.assertEqual(call["name"].encode(), data[span["start_byte"]:span["end_byte"]])
        studio = "/studio/handling"
        security = html.fromstring(self.client.get(studio + "?view=security").data)
        links = security.xpath("//a[@class='control-row']/@href")
        self.assertEqual(len(links), 6)
        page = html.fromstring(self.client.get(links[0]).data)
        self.assertEqual(page.xpath("string(//mark)"), r"\FiLtEr_InPuT")
        self.assertEqual(page.xpath("string(//input[@name='anchor']/@value)"), "control:1")
        self.assertEqual(app.test_client().get(links[0]).status_code, 403)
        self.assertEqual(self.client.get(studio + "?control=999").status_code, 404)
        filtered = "/explore/handling/inputs?category=query&focus=flagged"
        page = html.fromstring(self.client.get(filtered).data)
        row = page.xpath("//li[@id='input-2']")[0]
        self.assertIn("rejected or missing", row.text_content())
        page = html.fromstring(self.client.get(row.xpath(".//a/@href")[0]).data)
        self.assertIn("FILTER_VALIDATE_INT", page.xpath("string(//div[@class='code'])"))
        self.assertIn("FILTER_SANITIZE_EMAIL", page.xpath("string(//div[@class='code'])"))
        self.assertEqual(page.xpath("string(//details[@class='more']//a[contains(.,'Back to input map')]/@href)"), filtered)
        source.write_bytes(data + b"\n")
        self.assertEqual(self.client.get(links[0]).status_code, 409)

    def test_unknown_handling_and_incompatible_model_advice_are_rejected(self):
        fact = {"id": 1, "kind": "input", "category": "query", "rule": "input_filter", "handling": "default_raw"}
        self.assertTrue(validate_facts([fact]))
        for value in ("custom", ["validation"], None):
            self.assertFalse(validate_facts([{**fact, "handling": value}]))
        for fields in ({}, {"followup": "check_failure"}, {"followup": "safe"}):
            with self.assertRaises(ValueError):
                parse_reviews({"record_1": {"focus": "entry_boundary", "check": "syntax", **fields}}, [fact])

    def test_security_inventory_limit_and_older_review(self):
        folder = self.root / "saved"
        folder.mkdir()
        source = folder / "Display.php"
        source.write_bytes(b"<?php\nhtmlentities('a');\nhtmlspecialchars('b');\n")
        with patch("codevisor.analysis.input_inventory.MAX_CONTROLS", 1):
            backend.resubmit_file(str(source), owner="input-owner", review_provider="off", render_mode="studio")
        url = "/studio/saved?view=security"
        self.assertIn(b"Showing links for the first 1", self.client.get(url).data)
        report = folder / ".review-leads.json"
        old = json.loads(report.read_bytes())
        old["review_version"] = 5
        del old["inputs"]["controls"]
        report.write_text(json.dumps(old))
        self.assertIn(b"predates the security function inventory", self.client.get(url).data)
        self.assertIn(b"Run review for this revision", self.client.get("/explore/saved").data)

    def test_header_keys_and_environment_are_distinct(self):
        data = b"""<?php
$a = filter_input(INPUT_SERVER, /* name */ 'HTTP_X_LABEL');
$b = getenv("CONTENT_TYPE");
$c = getenv('DISPLAY_THEME');
$d = getenv('HTTP_LOCAL', true);
$e = filter_input(INPUT_SERVER, $key);
$f = $_SERVER[/* meta */ 'CONTENT_LENGTH'];
$g = $example->getenv('HTTP_OTHER');
$h = getenv(...);
"""
        self.assertEqual([(category, data[span["start_byte"]:span["end_byte"]])
                          for category, _, span in syntax_markers(data)], [
            ("headers", b"'HTTP_X_LABEL'"), ("headers", b'"CONTENT_TYPE"'),
            ("process", b"getenv"), ("process", b"getenv"), ("server", b"filter_input"),
            ("headers", b"$_SERVER[/* meta */ 'CONTENT_LENGTH']"),
        ])

    def test_late_header_survives_marker_limit_and_stale_checks_fail_closed(self):
        folder = self.root / "late"
        folder.mkdir()
        source = folder / "late.php"
        source.write_bytes(b"<?php\n" + b"$a = $_POST['label'];\n" * 5
                           + b"$b = filter_input(INPUT_SERVER, 'HTTP_X_LATE');\n")
        with patch("codevisor.analysis.input_inventory.MAX_MARKERS", 3):
            backend.resubmit_file(str(source), owner="input-owner", review_provider="off")
        inventory = json.loads((folder / ".review-leads.json").read_bytes())["inputs"]
        self.assertEqual(inventory["counts"], {"form": 5, "headers": 1})
        self.assertTrue(inventory["truncated"])
        self.assertEqual(len(inventory["items"]), 3)
        entry = inventory["items"][-1]
        self.assertEqual(entry["category"], "headers")
        self.assertIn(b"late.php:7", self.client.get("/explore/late/inputs?category=headers").data)
        link = f"/explore/late/inputs/{entry['id']}"
        self.assertIn(b"HTTP_X_LATE", self.client.get(link).data)
        source.write_bytes(source.read_bytes() + b"\n")
        for check in ("anchor", "syntax"):
            entry["model_review"] = {"check": check}
            verify_inputs(folder, [entry])
            self.assertEqual(entry["model_review"]["result"], "unavailable")
        self.assertEqual(self.client.get(link).status_code, 409)

    def test_header_reaches_model_when_categories_exceed_the_sample(self):
        categories = [key for key in CATEGORIES if key != "headers"] + ["headers"]
        batch = _input_batch([{"id": i, "category": key} for i, key in enumerate(categories, 1)])
        self.assertEqual(len(batch), 8)
        self.assertIn("headers", [item["category"] for item in batch])
        for rule in ("filtered_header", "environment_header"):
            self.assertTrue(validate_facts([{"id": 1, "kind": "input", "category": "headers", "rule": rule}]))

    def test_compiled_match_requires_the_same_global_file_and_line(self):
        folder = self.root / "mismatch"
        folder.mkdir()
        source = folder / "read.php"
        source.write_bytes(b"<?php\n$a = $_SERVER['HTTP_X_LABEL'];\n")
        locations = {"$_SERVER": {("other.php", 2), ("read.php", 3)}, "$_GET": {("read.php", 2)}}
        with patch("codevisor.pipeline.explorer_artifacts.request_reference_locations", return_value=locations):
            backend.resubmit_file(str(source), owner="input-owner", review_provider="off")
        page = self.client.get("/explore/mismatch/inputs")
        self.assertIn(b"No matching compiled read", page.data)
        self.assertIn(b"read.php:2", page.data)
        self.assertNotIn(b"AI flagged", page.data)

    def test_zero_lead_triage_and_bounded_model_checks(self):
        folder = self.root / "triage"
        folder.mkdir()
        source = folder / "label.php"
        source.write_bytes(b"<?php\n" + b"$a = $_GET['label'];\n" * 9
                           + b"$b = getenv('HTTP_X_LABEL');\n$c = $_SERVER['HTTP_X_GROUP'];\n")

        def review(_path, facts):
            self.assertEqual(len(facts), 8)
            self.assertNotIn("HTTP_X", json.dumps(facts))
            return {f"record_{fact['id']}": {
                "focus": "entry_boundary" if fact["category"] == "headers" else "more_context",
                "check": "syntax", "followup": "trace_use"} for fact in facts}

        with (
            patch.dict("os.environ", {"CODEVISOR_REVIEW_SOCKET": "review.sock"}),
            patch("codevisor.review.automatic_review._request_model", side_effect=review),
            patch("codevisor.analysis.input_inventory.Parser", wraps=Parser) as parses,
        ):
            backend.resubmit_file(str(source), owner="input-owner", review_provider="local")
        self.assertEqual(parses.call_count, 2)  # Inventory plus one independent check for this file.
        with app.test_request_context():
            result, _ = completed_status("triage", 1)
        self.assertEqual((result["review_inputs"], result["review_leads"], result["ai_inputs_flagged"]), (11, 0, 1))
        base = "/explore/triage"
        self.assertIn(b"11 potential input markers", self.client.get(base).data)
        page = self.client.get(base + "/inputs")
        self.assertIn(b"reviewed 8 of 11", page.data)
        self.assertIn(b"Outside the model sample", page.data)
        self.assertIn(b"VLD recorded a read of", page.data)
        flagged = self.client.get(base + "/inputs?focus=flagged")
        self.assertIn(b"label.php:11", flagged.data)
        self.assertNotIn(b"label.php:12", flagged.data)
        self.assertIn(b"HTTP_X_LABEL", self.client.get(base + "/inputs/10").data)
        self.assertEqual(app.test_client().get(base + "/inputs?focus=flagged").status_code, 403)
        self.assertEqual(self.client.get(base + "/inputs?focus=invalid").status_code, 404)

    def test_model_reviews_input_without_flow_and_checks_a_verified_source(self):
        folder = self.root / "inventory"
        folder.mkdir()
        source = folder / "input.php"
        source.write_bytes(SOURCE)

        def review(_path, facts):
            self.assertEqual([fact["kind"] for fact in facts], ["input"] * 7 + ["control"])
            self.assertNotIn("HTTP_X_DISPLAY", json.dumps(facts))
            return {f"record_{fact['id']}": {"focus": "entry_boundary", "check": "syntax", "followup": "trace_use"}
                    for fact in facts if fact["kind"] == "input"} | control_responses(facts)

        with (
            patch.dict("os.environ", {"CODEVISOR_REVIEW_SOCKET": "review.sock"}),
            patch("codevisor.review.automatic_review._request_model", side_effect=review) as requested,
        ):
            backend.resubmit_file(str(source), owner="input-owner", review_provider="local")
        requested.assert_called_once()
        saved = json.loads((folder / ".review-leads.json").read_bytes())
        self.assertEqual(saved["items"], [])
        self.assertEqual(saved["model"]["input_reviewed"], 7)
        self.assertTrue(all(item["model_review"]["result"] == "verified" for item in saved["inputs"]["items"]))
        page = self.client.get("/explore/inventory/inputs?category=headers")
        self.assertIn(b"input.php:5", page.data)
        self.assertIn(b"Source syntax check", page.data)
        self.assertNotIn(b"input.php:7", page.data)
        anchor = "/explore/inventory/inputs/1"
        self.assertIn(b"HTTP_X_DISPLAY", self.client.get(anchor).data)
        self.assertEqual(app.test_client().get(anchor).status_code, 403)
        source.write_bytes(SOURCE + b"\n")
        self.assertEqual(self.client.get(anchor).status_code, 409)

    def test_upload_page_can_detect_a_late_codex_connection(self):
        with patch.dict("os.environ", {"CODEVISOR_CLOUD_SOCKET": "test.sock"}), \
                patch("codevisor.web.app.provider_options", side_effect=[
                    [{"id": "off", "model": "Static"}, {"id": "codex", "model": None}],
                    [{"id": "codex", "model": None}], [{"id": "codex:connected-model", "model": "connected-model"}],
                ]):
            self.assertIn(b'data-codex-status="/review-models/codex"', self.client.get("/").data)
            response = self.client.get("/review-models/codex")
            self.assertEqual(response.json, {"models": [], "retry": True})
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertEqual(self.client.get("/review-models/codex").json, {
                "models": [{"id": "codex:connected-model", "model": "connected-model"}], "retry": True})

    def test_upload_queues_the_selected_option_and_rejects_unavailable(self):
        options = [{"id": "off", "model": "Static"}, {"id": "codex", "model": None},
                   {"id": "claude_code:claude-a", "model": "claude-a"}, {"id": "claude_code:claude-b", "model": "claude-b"}]
        headers = request_headers(self.client)
        with patch("codevisor.web.app.provider_options", return_value=options), patch("codevisor.web.app.high.enqueue_call") as enqueue:
            enqueue.return_value.get_id.return_value = "queued"
            for provider, status in (("codex", 422), ("claude_code", 422), ("claude_code:other", 422), ("claude_code:claude-b", 202)):
                response = self.client.post("/upload", data={
                    "file": (BytesIO(SOURCE), "input.php"), "review_provider": provider,
                }, headers=headers)
                self.assertEqual(response.status_code, status)
            enqueue.assert_called_once()
            queued = enqueue.call_args.kwargs["kwargs"]
            self.assertEqual((queued["review_provider"], queued["review_model"]), ("claude_code", "claude-b"))
