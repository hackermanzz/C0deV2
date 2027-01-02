"""Use the normal analysis worker on an owned, compile-only branch fixture."""

from io import BytesIO
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from lxml import html

from codevisor.pipeline import backend
from codevisor.web import app as flask_app
from codevisor.web.app import app
from codevisor.pipeline.explorer_artifacts import LEADS_NAME, finish_model_review, stage_model_review
from codevisor.analysis.explorer_index import INDEX_NAME
from codevisor.web.studio import source_window
from tests.http_support import request_headers


SOURCE = """<?php
function renderBadge() {
    /* Café */ $name = $_SERVER['HTTP_X_BADGE'];
    if ($name) {
        return badge($name);
    }
    return '<em>visitor</em>';
}
function badge($label) {return $label;}
function showPage() {return renderBadge();}
""".replace("\n", "\r\n").encode()


class StudioTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        self.client = app.test_client()
        self.headers = request_headers(self.client)
        with self.client.session_transaction() as session:
            self.owner = session["owner"]

    def publish(self, revision="badge", mode="studio"):
        folder = self.root / revision
        folder.mkdir()
        source = folder / "Badge.php"
        source.write_bytes(SOURCE)
        backend.resubmit_file(str(source), owner=self.owner, review_provider="off", render_mode=mode)
        return folder

    def page(self, url):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        return html.fromstring(response.data)

    def test_context_block_and_call_navigation(self):
        with patch("codevisor.pipeline.backend.view_graph", side_effect=AssertionError("unexpected diagram")):
            folder = self.publish()
        self.assertFalse(list(folder.rglob("*.svg")))
        base = "/studio/badge"
        with patch("codevisor.web.app.read_revision_model", wraps=flask_app.read_revision_model) as read:
            page = self.page(base)
            self.assertEqual(page.xpath("string(//mark)"), "$_SERVER['HTTP_X_BADGE']")
            self.assertIn("Café", page.text_content())
            self.assertIn("<em>visitor</em>", page.text_content())
            self.assertFalse(page.xpath("//em"))
            self.assertEqual(page.xpath("string(//aside/h2)"), "renderBadge")
            blocks = self.page(base + "?input=1&view=blocks")
            self.assertEqual(len(blocks.xpath("//a[@class='block']")), 2)
            self.assertIn("True", blocks.text_content())
            self.assertIn("False", blocks.text_content())
            branch = self.page(blocks.xpath("//a[@class='block']/@href")[0])
            source = self.page(branch.xpath("//a[@class='block-source']/@href")[0])
            self.assertIn("return badge($name)", source.xpath("string(//mark)"))
            calls = self.page(base + "?input=1&view=calls")
            self.assertEqual([node.text_content().strip() for node in calls.xpath("//a[@class='neighbor']")],
                             ["showPage", "badge"])
            site = self.page(calls.xpath("//a[contains(., 'Call site · L5')]/@href")[0])
            self.assertEqual(site.xpath("string(//mark)"), "badge")
            self.assertEqual({c.args[1] for c in read.call_args_list}, {".review-leads.json", ".findings.json"})
        redirect = self.client.get("/view_graph/badge/2", follow_redirects=True)
        self.assertIn(b"This revision uses Studio only", redirect.data)

    def test_owner_digest_bad_selection_and_pre_block_indexes(self):
        folder = self.publish()
        base = "/studio/badge"
        for mode in ("source", "blocks", "calls"):
            self.assertEqual(app.test_client().get(base + "?view=" + mode).status_code, 403)
        for arg in ("view=other", "input=99", "scope=99", "scope=1&call=999", "view=blocks&block=999"):
            self.assertEqual(self.client.get(base + "?" + arg).status_code, 404)
        with sqlite3.connect(folder / INDEX_NAME) as db:
            db.execute("DROP TABLE blocks")
        self.assertIn("Block data is unavailable", self.page(base + "?view=blocks").text_content())
        self.assertIn("HTTP_X_BADGE", self.page(base).text_content())
        (folder / "Badge.php").write_bytes(SOURCE + b"\n")
        for mode in ("source", "blocks", "calls"):
            self.assertEqual(self.client.get(base + "?view=" + mode).status_code, 409)

    def test_legacy_and_compact_publish_the_same_evidence(self):
        classic = self.publish("classic", "classic")
        compact = self.publish()
        self.assertTrue((classic / "graphs" / "All.svg").is_file())
        for name in ("analysis.json", "instructions.json", "control_flow.json", "review.json", ".review-leads.json"):
            self.assertEqual((classic / name).read_bytes(), (compact / name).read_bytes(), name)

    def test_unsupported_upload_mode_never_queues(self):
        with patch("codevisor.web.app.high.enqueue_call") as enqueue:
            response = self.client.post("/upload", headers=self.headers, data={
                "file": (BytesIO(SOURCE), "Badge.php"), "render_mode": "unknown"})
            self.assertEqual(response.status_code, 422)
            enqueue.assert_not_called()

    def test_directory_matrix_drills_into_real_calls_and_guided_cross_file_steps(self):
        folder = self.root / "guide"
        folder.mkdir()
        archive = folder / "bundle.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("Web/Input.php", "<?php\nfunction display() {\n $text = $_POST['title'];\n showTitle($text);\n missing();\n}\n")
            bundle.writestr("Views/Title.php", "<?php\nfunction showTitle($text) {\n echo $text;\n}\n")
        backend.resubmit_file(str(archive), owner=self.owner, review_provider="off", render_mode="studio")
        base = "/studio/guide"
        # studio.js makes one tab for each file from this path. Other views have no open-file tabs.
        opened = self.page(base + "?view=source&q=showTitle").xpath("//nav[@class='source-tabs']/@data-path")
        self.assertEqual(opened, ["source/Views/Title.php"])
        self.assertFalse(self.page(base + "?view=calls").xpath("//nav[@class='source-tabs']"))
        matrix = self.page(base + "?view=matrix")
        for label, line in (("source/Views", "4"), ("other", "5")):
            cell = matrix.xpath(f"//a[@aria-label='source/Web to {label} · 1']/@href")
            self.assertEqual(len(cell), 1)
            sites = self.page(cell[0])
            anchor = sites.xpath("//*[@id='sites']//a/@href")[0]
            self.assertIn("source/Web/Input.php:" + line, sites.text_content())
            text = self.page(anchor).xpath("string(//mark)")
            self.assertEqual(text, "showTitle" if line == "4" else "missing")
        flow = self.page(base + "?view=flow")
        self.assertIn("$_POST", flow.xpath("string(//mark)"))
        links = flow.xpath("//nav[@class='steps']/a/@href")
        self.assertGreater(len(links), 2)
        for url in links:
            page = self.page(url)
            self.assertTrue(page.xpath("string(//article/h2)"))
            self.assertTrue(page.xpath("string(//mark)"))
        self.assertIn("echo $text", page.xpath("string(//mark)"))
        self.assertIn("source/Views/Title.php", page.xpath("string(//div[@class='file-bar'])"))
        self.assertEqual(self.client.get(base + "?view=flow&step=999").status_code, 404)
        self.assertEqual(app.test_client().get(base + "?view=matrix").status_code, 403)
        (folder / "source/Views/Title.php").write_bytes(b"<?php")
        self.assertEqual(self.client.get(links[-1]).status_code, 409)

    def test_workspace_navigation_and_project_notebook(self):
        self.publish()
        self.publish("second")
        home = self.page("/")
        self.assertEqual(home.xpath("string(//a[@data-project and @title='badge']/@href)"),
                         "/studio/badge?view=findings")
        self.assertTrue(home.xpath("//dialog[@id='new-review']//form[@id='submit-project']"))
        self.assertTrue(home.xpath("//dialog[@id='settings']//*[@id='connect-accounts']"))
        page = self.page("/studio/badge?view=findings")
        tabs = page.xpath("//nav[@class='tabs']/a")
        self.assertEqual([a.text_content().strip() for a in tabs], ["Findings", "Source", "Notes"])
        self.assertTrue(page.xpath("//aside[@class='inspector' and @hidden]"))
        path = tabs[-1].get("href")
        version = self.page(path).xpath("string(//input[@name='version']/@value)")
        text = "Check punctuation.\n</textarea><b>literal</b>"
        form = {"version": version, "notebook": text}
        stranger = app.test_client()
        self.assertEqual(stranger.get(path).status_code, 403)
        self.assertEqual(stranger.post(path, data=form, headers=request_headers(stranger)).status_code, 403)
        self.assertEqual(self.client.post(path, data=form).status_code, 403)
        for _ in range(2):
            saved = self.client.post(path, data=form, headers=self.headers)
            self.assertEqual(saved.status_code, 303)
        book = self.page(saved.location)
        self.assertEqual(book.xpath("string(//textarea)").lstrip("\n"), text)
        self.assertFalse(book.xpath("//b[text()='literal']"))
        self.assertFalse(self.page("/studio/second/notes").xpath("string(//textarea)").strip())
        self.assertEqual(self.client.get("/uploads/user_upload/badge/.studio-notebook.txt").status_code, 403)
        form["notebook"] = "Another tab"
        self.assertEqual(self.client.post(path, data=form, headers=self.headers).status_code, 409)
        form["notebook"] = "x" * 4001
        self.assertEqual(self.client.post(path, data=form, headers=self.headers).status_code, 413)
        self.assertEqual(self.page(path).xpath("string(//textarea)").lstrip("\n"), text)

    def test_home_and_saved_input_notes(self):
        folder = self.publish()
        self.assertTrue(self.page("/").xpath("//form[@id='submit-project']"))
        self.assertIn("No supported flow leads", self.page("/studio/badge?view=flow").text_content())
        page = self.page("/studio/badge?input=1")
        form = page.xpath("//section[@id='scope-notes']//form")[0]
        fields = {field.get("name"): field.get("value") for field in form.xpath(".//input")}
        fields["note"] = "Check <strong>heading</strong>"
        for _ in range(2):
            reply = self.client.post(form.get("action"), data=fields)
            self.assertEqual(reply.status_code, 303)
            self.assertEqual(reply.location, "/studio/badge?input=1#scope-notes")
        page = self.page(reply.location)
        self.assertEqual(page.text_content().count(fields["note"]), 1)
        url = page.xpath("//div[@class='saved-notes']//a/@href")[0]
        self.assertEqual(self.page("/studio/badge/notes").xpath("//article/a/@href"), [url])
        self.assertEqual(self.page(url).xpath("string(//*[@id='source-excerpt'])"), "$_SERVER['HTTP_X_BADGE']")
        self.assertEqual(app.test_client().get(url).status_code, 403)
        (folder / "Badge.php").write_bytes(b"<?php")
        self.assertEqual(self.client.get(url).status_code, 409)
        self.assertEqual(self.client.post(form.get("action"), data=fields).status_code, 409)

    def test_background_review_cannot_overwrite_a_new_report(self):
        folder = self.publish()
        report = folder / LEADS_NAME
        replacement = report.read_bytes()
        _, digest = stage_model_review(folder, "local", "test-model", "badge")

        def replace_report(*args, **kwargs):
            report.write_bytes(replacement)
            return {"state": "ready"}

        with patch("codevisor.pipeline.explorer_artifacts.apply_automatic_review", side_effect=replace_report) as review:
            finish_model_review(folder, self.owner, digest)
            finish_model_review(folder, self.owner, digest)
            review.assert_called_once()
        self.assertEqual(report.read_bytes(), replacement)

    def test_source_view_shows_a_complete_long_file(self):
        lines = [f"$value{number} = $_GET['a']; echo $value{number};" for number in range(2, 3001)]
        with patch(f"{__name__}.SOURCE", "\n".join(["<?php", *lines]).encode()):
            self.publish()
        page = self.page("/studio/badge?view=source")
        self.assertEqual(page.xpath("//div[@class='code']//span[@class='number']/text()"),
                         [str(number) for number in range(1, 3001)])
        self.assertEqual(page.xpath("//a[text()='Earlier lines' or text()='Later lines']"), [])
        self.assertTrue(page.xpath("//div[@class='code']//span[@data-variable and text()='$value3000']"))

    def test_window_limits_and_long_line_focus(self):
        data = b"x\n" * 50 + b"z" * 3000 + b"FOCUS" + b"x\n" * 50
        span = {"start_byte": 3100, "end_byte": 3105, "start_line": 51, "end_line": 51}
        window = source_window(data, span)
        self.assertEqual(len(window["rows"]), 21)
        self.assertEqual(window["rows"][10]["highlight"], "FOCUS")
        self.assertTrue(window["rows"][10]["before"])
        self.assertEqual(source_window(data, span, window["following"])["rows"][0]["line"], 62)
        self.assertIsNone(source_window(data, span, 5000))
