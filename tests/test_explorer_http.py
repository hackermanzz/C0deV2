"""Owner and source-integrity checks for the revision explorer."""

from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from lxml import html

from codevisor.pipeline import backend
from codevisor.web import app as flask_app
from codevisor.web.app import app
from codevisor.pipeline.explorer_artifacts import LEADS_NAME, prepare_explorer
from codevisor.analysis.explorer_index import INDEX_NAME, open_explorer_index
from tests.http_support import request_headers


INPUT = b"""<?php
function RenderGarden() {
    $name = $_GET['name'];
    $message = 'Garden: ' . $name;
    echo $message;
}
"""
ENTRY = b"""<?php
function DisplayGarden() {
    RenderGarden();
}
"""


class ExplorerHttpTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        self.owner = app.test_client()
        self.stranger = app.test_client()
        with self.owner.session_transaction() as session:
            session["owner"] = "explorer-test-owner"
        self.headers = request_headers(self.owner)
        self.stranger_headers = request_headers(self.stranger)
        self.folder = self.root / "garden"
        self.folder.mkdir()
        archive = self.folder / "garden.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("src/entry.php", ENTRY)
            bundle.writestr("lib/render.php", INPUT)
        backend.resubmit_file(str(archive), owner="explorer-test-owner")
        with open_explorer_index(self.folder) as index:
            self.entry = index.search("DisplayGarden")["items"][0]["id"]
            self.render = index.search("RenderGarden")["items"][0]["id"]
        self.address = "/explore/garden"

    def test_search_call_navigation_and_leads_use_exact_cross_file_locations(self):
        resume = self.owner.get("/view_files")
        self.assertIn(b'href="/explore/garden"', resume.data)
        with patch("codevisor.web.app.read_revision_model", wraps=flask_app.read_revision_model) as read:
            response = self.owner.get(f"{self.address}?q=rendergarden&scope={self.render}")
            call_source = self.owner.get(f"/view_graph/garden/{self.entry}/source/call/0")
        models = [call.args[1] for call in read.call_args_list]
        self.assertNotIn("instructions.json", models)
        self.assertNotIn("review.json", models)
        tree = html.fromstring(response.data)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(tree.xpath("count(//a[contains(@class, 'scope-choice')])"), 1)
        card = tree.xpath("//section[@aria-labelledby='incoming-title']//li")[0]
        self.assertIn("source/src/entry.php:3", card.text_content())
        self.assertIn("source/lib/render.php:2", card.text_content())
        self.assertIn(f"/view_graph/garden/{self.entry}/source/call/0", card.xpath(".//a/@href"))
        self.assertEqual(html.fromstring(call_source.data).xpath("string(//*[@id='source-excerpt'])"), "RenderGarden")
        leads = tree.xpath("//section[@id='explorer-review']")[0]
        self.assertIn("source/lib/render.php:3", leads.text_content())
        self.assertIn("source/lib/render.php:5", leads.text_content())
        self.assertIn("Comparisons and unsupported value operations stop propagation.", leads.text_content())
        self.assertEqual(self.stranger.get(self.address).status_code, 403)
        self.assertEqual(self.stranger.get(f"/view_graph/garden/{self.entry}/source/call/0").status_code, 403)

    def test_packet_and_model_suggestion_require_current_owner_and_source(self):
        address = f"{self.address}/{self.render}"
        packet_response = self.owner.get(address + "/packet")
        self.assertEqual(packet_response.status_code, 200)
        self.assertIn("attachment", packet_response.headers["Content-Disposition"])
        packet = packet_response.get_json()
        self.assertNotIn("source_excerpts", packet)
        with_source = self.owner.get(address + "/packet?source=1").get_json()
        self.assertIn("    echo $message;", [line["text"] for line in with_source["source_excerpts"]])
        self.assertEqual(self.stranger.get(address + "/packet").status_code, 403)
        pair = packet["candidate_refs"][0]
        suggestion = {
            "revision": "garden", "scope_id": self.render, "file_sha256": packet["scope"]["file_sha256"],
            "origin_instruction": pair["origin_index"], "sink_instruction": pair["sink_index"],
            "summary": "<b>Review output encoding</b>",
            "uncertainty": "Output context needs review.", "remediation": "Apply context-appropriate encoding.",
        }

        def submit(body, client=self.owner, headers=None):
            headers = self.headers if headers is None else headers
            return client.post(address + "/suggestion", data={"suggestion": json.dumps(body)}, headers=headers)

        self.assertEqual(submit(suggestion, headers={}).status_code, 403)
        self.assertEqual(submit(suggestion, self.stranger, self.stranger_headers).status_code, 403)
        self.assertEqual(submit({**suggestion, "revision": "other"}).status_code, 409)
        self.assertEqual(submit({**suggestion, "sink_instruction": 987654}).status_code, 400)
        first = submit(suggestion)
        self.assertEqual(first.status_code, 303)
        self.assertEqual(submit(suggestion).status_code, 303)
        notice = self.owner.get(first.headers["Location"])
        self.assertEqual(notice.data.count("Model suggestion · Review required".encode("utf-8")), 1)
        self.assertIn(b"&lt;b&gt;Review output encoding&lt;/b&gt;", notice.data)
        self.assertNotIn(b"<b>Review output encoding</b>", notice.data)
        (self.folder / "source" / "lib" / "render.php").write_bytes(INPUT + b"\n")
        self.assertEqual(submit(suggestion).status_code, 409)
        self.assertEqual(self.owner.get(address + "/packet?source=1").status_code, 409)

    def test_missing_index_can_be_prepared_for_a_published_revision(self):
        (self.folder / INDEX_NAME).unlink()
        (self.folder / LEADS_NAME).unlink()
        prepare_url = self.address + "/prepare"
        with patch("codevisor.web.app.explorer_preparation_status", return_value=None), patch("codevisor.web.app.low.enqueue_call") as queue:
            self.assertIn(b"Prepare Explore index", self.owner.get(self.address).data)
            self.assertEqual(self.stranger.post(prepare_url, headers=self.stranger_headers).status_code, 403)
            self.assertFalse(queue.called)
            self.assertEqual(self.owner.post(prepare_url, headers=self.headers).status_code, 303)
        queue.assert_called_once()
        self.assertIs(queue.call_args.args[0], prepare_explorer)
        prepare_explorer(*queue.call_args.kwargs["args"])
        content = self.owner.get(f"{self.address}?scope={self.render}").data
        self.assertIn(b"source/lib/render.php:3", content)
        self.assertIn(b"source/src/entry.php:3", content)
