"""Exercise revision review through compiled projects and authenticated HTTP views."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lxml import html

from codevisor.pipeline import backend
from codevisor.web import app as flask_app


SOURCE = b"""<?php
function Caption() { return 'shade'; }
function Mix($bright) {
    $color = 'sky';
    if ($bright) {
        $color = 'blue';
    }
    $copy = $color;
    return $copy;
}
function Display() { return Caption(); }
"""


class ReviewIntegrationTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(flask_app.app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        self.browser = self.client("review-owner")

    def client(self, owner, token=None, request_token=None):
        browser = flask_app.app.test_client()
        with browser.session_transaction() as session:
            session["owner"] = owner
            if token is not None:
                session["review_csrf"] = token
            if request_token is not None:
                session["request_token"] = request_token
        return browser

    def analyze(self, name, source=SOURCE, owner="review-owner"):
        folder = self.root / name
        folder.mkdir()
        path = folder / "review.php"
        path.write_bytes(source)
        self.assertEqual(Path(backend.resubmit_file(str(path), owner=owner)), folder)
        return json.loads((folder / "review.json").read_bytes())

    def scope(self, model, name):
        return next(scope for scope in model["scopes"] if scope["name"] == name)

    def note_form(self, revision, scope_id, **fields):
        page = self.browser.get(f"/review/{revision}?scope={scope_id}")
        self.assertEqual(page.status_code, 200)
        [form] = html.fromstring(page.data).xpath("//*[@id='analyst-note-form']")
        values = {item.get("name"): item.get("value") for item in form.xpath("input[@type='hidden']")}
        return form.get("action"), {**values, "anchor": "name", "note": "Check wording", **fields}

    def test_graph_link_source_provenance_and_branch_merge_slices(self):
        model = self.analyze("reviewed")
        self.assertEqual(model["schema"], 1)
        self.assertTrue((self.root / "reviewed" / "review.php.json").is_file())
        mix = self.scope(model, "Mix")
        graph = html.fromstring(self.browser.get(f"/view_graph/reviewed/{mix['id']}").data)
        [review_link] = graph.xpath("//*[@id='revision-review-link']/@href")
        self.assertIn("Legacy trace queries", graph.text_content())
        review = html.fromstring(self.browser.get(review_link).data)
        [definition] = review.xpath("//*[@id='review-definitions']//a[.='Declaration name']/@href")
        excerpt = self.browser.get(definition)
        self.assertEqual(excerpt.status_code, 200)
        self.assertEqual(html.fromstring(excerpt.data).xpath("string(//*[@id='source-excerpt'])"), "Mix")

        copy_index = next(event["index"] for event in mix["events"] if event["line"] == 8)
        definitions = {event["index"] for event in mix["events"] if event["line"] in {4, 6}}
        rows = review.xpath(f"//*[@id='review-flow']//tr[@data-use='{copy_index}']/@data-definition")
        self.assertEqual({int(index) for index in rows}, definitions)
        backward = self.browser.get(f"{review_link}&instruction={copy_index}&direction=backward")
        backward_page = html.fromstring(backward.data)
        predecessors = backward_page.xpath("//*[@id='review-slice']//tr/@data-definition")
        self.assertEqual({int(index) for index in predecessors}, definitions)
        forward = self.browser.get(f"{review_link}&instruction={min(definitions)}&direction=forward")
        self.assertIn(b"Forward slice", forward.data)
        self.assertEqual(self.browser.get(f"{review_link}&instruction=999&direction=forward").status_code, 400)

        caption = self.scope(model, "Caption")
        references = html.fromstring(self.browser.get(f"/review/reviewed?scope={caption['id']}").data)
        [reference] = references.xpath("//*[@id='review-references']//a[contains(@href, '/source/call/')]/@href")
        self.assertEqual(html.fromstring(self.browser.get(reference).data).xpath("string(//*[@id='source-excerpt'])"),
                         "Caption")

    def test_notes_are_idempotent_private_and_bound_to_verified_source(self):
        scope_id = self.scope(self.analyze("annotated"), "Mix")["id"]
        other_scope = self.scope(self.analyze("second"), "Mix")["id"]
        url, form = self.note_form("annotated", scope_id, note="Keep <em>shade</em>",
                                   uncertainty="Check the palette", remediation="Use the shared color name")
        self.assertEqual(self.browser.post(url, data={**form, "csrf_token": "other"}).status_code, 403)
        self.assertEqual(self.browser.post(url, data={**form, "anchor": "instruction:999"}).status_code, 404)
        self.assertEqual(self.browser.post("/review/second/notes", data=form).status_code, 403)
        stranger = self.client("stranger")
        self.assertEqual(stranger.post(url, data=form).status_code, 403)
        self.assertEqual(stranger.get("/review/annotated").status_code, 403)
        self.assertEqual(stranger.get("/uploads/user_upload/annotated/review.json").status_code, 403)

        for _ in range(2):
            saved = self.browser.post(url, data=form)
            self.assertEqual(saved.status_code, 303)
        self.assertEqual(self.browser.post(url, data={**form, "note": "Conflicting retry"}).status_code, 409)
        page = self.browser.get(saved.location)
        self.assertIn(b"Keep &lt;em&gt;shade&lt;/em&gt;", page.data)
        self.assertIn(b"Check the palette", page.data)
        self.assertIn(b"Use the shared color name", page.data)
        [note] = html.fromstring(page.data).xpath("//*[@id='analyst-notes']//article")
        [anchor] = note.xpath("a/@href | p/a/@href")
        self.assertEqual(html.fromstring(self.browser.get(anchor).data).xpath("string(//*[@id='source-excerpt'])"), "Mix")
        self.assertNotIn(b"Keep &lt;em&gt;shade", self.browser.get(f"/review/second?scope={other_scope}").data)
        store_path = self.root / "annotated" / ".review-notes.json"
        self.assertEqual(self.browser.get("/uploads/user_upload/annotated/.review-notes.json").status_code, 403)
        saved_note = json.loads(store_path.read_bytes())["notes"][0]
        self.assertEqual(saved_note["anchor"]["path"], "review.php")
        self.assertEqual(len(saved_note["anchor"]["sha256"]), 64)

        _, fresh = self.note_form("annotated", scope_id)
        (self.root / "annotated" / "review.php").write_bytes(SOURCE + b"\n")
        self.assertEqual(self.browser.post(url, data=fresh).status_code, 409)
        self.assertEqual(self.browser.get(anchor).status_code, 409)

    def test_concurrent_notes_preserve_independent_writes_and_bounds(self):
        scope_id = self.scope(self.analyze("concurrent"), "Mix")["id"]
        url, form = self.note_form("concurrent", scope_id)
        _, other = self.note_form("concurrent", scope_id, note="Keep the second observation")
        _, extra = self.note_form("concurrent", scope_id)
        self.assertEqual(self.browser.post(url, data={**form, "note": "é" * 1_001}).status_code, 413)
        with self.browser.session_transaction() as session:
            secret = session["review_csrf"]
            token = session["request_token"]

        def save(payload):
            client = self.client("review-owner", secret, token)
            return client.post(url, data=payload).status_code

        with ThreadPoolExecutor(max_workers=3) as pool:
            self.assertEqual(list(pool.map(save, [form, other, form])), [303, 303, 303])
        notes = json.loads((self.root / "concurrent" / ".review-notes.json").read_bytes())["notes"]
        self.assertEqual({note["id"] for note in notes}, {form["note_id"], other["note_id"]})
        with patch("codevisor.pipeline.revision_store.MAX_REVIEW_NOTES", 2):
            self.assertEqual(self.browser.post(url, data=extra).status_code, 413)
        with patch.dict(flask_app.app.config, {"STORAGE_OWNER_LIMIT_BYTES": 1}):
            self.assertEqual(self.browser.post(url, data=extra).status_code, 507)
        self.assertEqual(json.loads((self.root / "concurrent" / ".review-notes.json").read_bytes())["notes"], notes)

    def test_comparison_checks_both_owners_and_distinguishes_source_and_opcodes(self):
        self.analyze("baseline")
        self.analyze("current", SOURCE.replace(b"'sky'", b"'rose'") + b"function Added() { return 7; }\n")
        self.analyze("private", owner="another-owner")
        self.assertEqual(self.browser.get("/review/current/compare?baseline=private").status_code, 403)
        self.assertEqual(self.browser.get("/review/private/compare?baseline=baseline").status_code, 403)
        comparison = self.browser.get("/review/current/compare?baseline=baseline")
        self.assertEqual(comparison.status_code, 200)
        page = html.fromstring(comparison.data)
        self.assertEqual(page.xpath("//*[@data-compare-scope='Mix']/td[position() > 2]/text()"),
                         ["Changed", "Changed", "Changed"])
        self.assertEqual(page.xpath("//*[@data-compare-scope='Display']/td[position() > 2]/text()"),
                         ["Unchanged", "Changed", "Unchanged"])
        self.assertIn(b"Added scopes", comparison.data)
        self.assertNotIn("private", page.xpath("//select[@name='baseline']/option/@value"))

        (self.root / "baseline" / "review.json").unlink()
        self.assertIn(b"Saved review evidence is unavailable", self.browser.get("/review/baseline").data)
        self.assertIn(b"Saved review evidence is unavailable",
                      self.browser.get("/review/current/compare?baseline=baseline").data)
        self.assertEqual(self.browser.get("/view_graph/baseline/-1").status_code, 200)
