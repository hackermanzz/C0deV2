"""Validate model IO, exact private endpoints, and graceful model outages."""

from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
from socketserver import UnixStreamServer
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from codevisor.pipeline import backend
from codevisor.web.app import app, completed_status
from codevisor.review.automatic_review import REVIEW_GUIDANCE
from codevisor.pipeline.explorer_artifacts import prepare_explorer
from tests.http_support import request_headers


ORIGIN = """<?php
function StartLabel() {
    $label = $_POST['label'];
    ReviewDisplay::label($label);
}
"""
SINK = """<?php
class ReviewDisplay {
    public static function label($label) { echo 'Label: ' . $label; }
}
"""


class ModelResponse(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers["Content-Length"])
        self.server.received.append((self.path, json.loads(self.rfile.read(size))))
        response = json.dumps({"choices": [{"message": {"content": json.dumps(self.server.answer)}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


class AutomaticReviewTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        config = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        self.client = app.test_client()
        with self.client.session_transaction() as private:
            private["owner"] = "automatic-review-owner"

    def publish(self, revision, socket_path, origin=ORIGIN):
        folder = self.root / revision
        folder.mkdir()
        source = folder / "example.zip"
        with ZipFile(source, "w") as archive:
            archive.writestr("Web/Input.php", origin)
            archive.writestr("View/Output.php", SINK)
        with patch.dict(os.environ, {"CODEVISOR_REVIEW_SOCKET": str(socket_path)}):
            backend.resubmit_file(str(source), owner="automatic-review-owner")
        return folder

    def test_structure_only_model_input_and_exact_cross_file_links(self):
        path = self.root / "model.sock"
        with UnixStreamServer(str(path), ModelResponse) as server:
            server.received = []
            server.answer = {
                "record_1": {"focus": "output_context", "check": "none"},
                "record_2": {"focus": "entry_boundary", "check": "syntax", "followup": "trace_use"},
            }
            model = Thread(target=server.serve_forever, daemon=True)
            model.start()
            try:
                self.publish("label", path)
            finally:
                server.shutdown()
                model.join()
        self.assertEqual(len(server.received), 1)
        route, payload = server.received[0]
        self.assertEqual(route, "/v1/chat/completions")
        self.assertNotIn("Input.php", json.dumps(payload))
        self.assertNotIn("StartLabel", json.dumps(payload))
        self.assertNotIn("$_POST", json.dumps(payload))
        self.assertTrue(json.loads(payload["messages"][1]["content"])[0]["cross_file"])
        records = payload["response_format"]["schema"]["properties"]
        self.assertEqual(records["record_1"]["properties"]["check"]["enum"], ["none"])
        self.assertEqual(records["record_2"]["properties"]["focus"]["enum"], ["entry_boundary", "more_context"])
        with app.test_request_context():
            result, code = completed_status("label", 1)
        self.assertEqual(code, 201)
        self.assertEqual(result["ai_reviewed"], 1)
        self.assertEqual(result["review_leads"], 1)
        page = self.client.get("/explore/label")
        self.assertIn(REVIEW_GUIDANCE["output_context"].encode(), page.data)
        self.assertIn(b"source/Web/Input.php:3", page.data)
        self.assertIn(b"source/View/Output.php:3", page.data)
        self.assertIn(b"resolved cross-file calls qualified for value tracing.", page.data)
        for key, expected in (("origin", b"$label = $_POST"), ("sink", b"echo")):
            item = result["review_preview"][key]
            url = f"/view_graph/label/{item['scope_id']}/source/instruction/{item['index']}"
            excerpt = self.client.get(url)
            self.assertEqual(excerpt.status_code, 200)
            self.assertIn(expected, excerpt.data)
            self.assertEqual(app.test_client().get(url).status_code, 403)

    def test_model_failure_preserves_leads_and_allows_owner_retry(self):
        folder = self.publish("offline", self.root / "missing.sock")
        leads = json.loads((folder / ".review-leads.json").read_bytes())
        self.assertEqual(leads["model"]["state"], "unavailable")
        self.assertEqual(len(leads["items"]), 1)
        page = self.client.get("/explore/offline")
        self.assertIn(b"The local AI review was unavailable", page.data)
        self.assertIn(b"Run review for this revision", page.data)
        headers = request_headers(self.client)
        with patch("codevisor.web.app.explorer_preparation_status", return_value=None), patch("codevisor.web.app.low.enqueue_call") as queue:
            self.assertEqual(self.client.post("/explore/offline/review").status_code, 403)
            self.assertEqual(self.client.post("/explore/offline/review", headers=headers).status_code, 303)
        self.assertEqual(queue.call_args.kwargs["args"][-1], True)

    def test_unknown_model_lead_cannot_be_published(self):
        with patch("codevisor.review.automatic_review._request_model", return_value={"record_47": {"focus": "output_context", "check": "none"}}):
            folder = self.publish("bad-id", self.root / "model.sock")
        leads = json.loads((folder / ".review-leads.json").read_bytes())
        self.assertEqual(leads["model"]["state"], "unavailable")
        self.assertNotIn("ai_guidance", leads["items"][0])

    def test_older_revision_recovers_call_shape_from_digest_matched_source(self):
        folder = self.publish("older", self.root / "missing.sock")
        model_path = folder / "instructions.json"
        model = json.loads(model_path.read_bytes())
        for call in model["calls"]:
            call["positional_arity"] = None
        model_path.write_text(json.dumps(model), encoding="utf-8")

        with patch.dict(os.environ, {"CODEVISOR_REVIEW_SOCKET": ""}):
            prepare_explorer(folder, "automatic-review-owner", refresh_review=True)
            review = json.loads((folder / ".review-leads.json").read_bytes())
            self.assertTrue(review["items"][0]["cross_file"])

            source = folder / "source" / "Web" / "Input.php"
            source.write_bytes(source.read_bytes() + b"\n")
            prepare_explorer(folder, "automatic-review-owner", refresh_review=True)
            review = json.loads((folder / ".review-leads.json").read_bytes())
            self.assertEqual(review["items"], [])

    def test_explorer_distinguishes_an_input_reference_from_zero_leads(self):
        self.publish("named", self.root / "missing.sock", ORIGIN.replace("label($label)", "label(label: $label)"))
        page = self.client.get("/explore/named")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Zero potential flow leads", page.data)
        self.assertIn(b"0 of 1", page.data)
        self.assertIn(b"<code>$_POST</code>", page.data)
