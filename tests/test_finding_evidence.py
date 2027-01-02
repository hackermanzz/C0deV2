"""Studio owner reviews on an owned, compile-only colour sample with two synthetic findings."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from lxml import html

from codevisor.pipeline import finding_evidence as evidence
from codevisor.pipeline import backend
from codevisor.web.app import app
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from codevisor.pipeline.revision_store import FINDING_EVIDENCE_NAME


def publish(root, name, owner):
    folder = root / name
    folder.mkdir()
    source = folder / "Colour.php"
    source.write_bytes(b"<?php\nfunction colour() { return 'blue'; }\n")
    backend.resubmit_file(str(source), owner=owner, review_provider="off", render_mode="studio")
    path = folder / FINDINGS_NAME
    report = json.loads(path.read_bytes())
    point = {"path": "Colour.php", "label": "colour", "span": {
        "start_line": 2, "end_line": 2, "start_byte": 15, "end_byte": 21}}
    report["findings"] = [dict(id=ident, title="Check colour " + ident, priority=10, confidence="low",
                               severity="low", cwe="sample", rule="fixture", source=point, sink=point, steps=[],
                               reachability={"exposure": "unknown", "entries": []}, **{"class": "fixture"})
                          for ident in ("A", "B")]
    report["counts"]["by_severity"] = {"low": 2}
    path.write_text(json.dumps(report))
    return folder


class EvidenceTests(TestCase):
    url = "/studio/colours?view=findings&severity=low&finding=A"

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        config = patch.dict(app.config, UPLOAD_FOLDER=temp.name, TESTING=True)
        config.start()
        self.addCleanup(config.stop)
        self.client = app.test_client()
        with self.client.session_transaction() as session:
            session["owner"] = "owner"
        self.folder = publish(self.root, "colours", "owner")
        self.history = self.folder / FINDING_EVIDENCE_NAME
        self.action, self.data = self.form()

    def page(self, url=None):
        response = self.client.get(url or self.url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        return html.fromstring(response.data)

    def form(self):
        form, = self.page().xpath("//*[@id='finding-evidence']//form")
        data = {e.get("name"): e.get("value") for e in form.xpath(".//input[@type='hidden']")}
        return form.get("action"), dict(data, note="Blue <tag> & café", versions="Palette 1",
                                        configuration="Dim", decision="needs_fix", result="passed", reference="QA-12")

    def test_history_retries_and_independent_review(self):
        before = (self.folder / FINDINGS_NAME).read_bytes()
        _, second_tab = self.form()
        for _ in range(2):
            response = self.client.post(self.action, data=self.data)
            self.assertEqual(response.status_code, 303)
            self.assertIn("severity=low", response.location)
            self.assertTrue(response.location.endswith("#finding-evidence"))
        self.assertEqual(len(json.loads(self.history.read_bytes())["entries"]), 1)
        for data in (second_tab, dict(self.data, note="Changed")):
            self.assertEqual(self.client.post(self.action, data=data).status_code, 409)
        action, data = self.form()
        self.assertEqual(self.client.post(action, data=dict(data, note="Recheck", decision="pending")).status_code, 303)
        page = self.page()
        self.assertIn("Owner review · Under review", page.text_content())
        self.assertEqual(page.xpath("//div[@class='observation']/p/text()"), ["Recheck", self.data["note"]])
        self.assertIn("QA · Passed · QA-12", page.text_content())
        self.assertFalse(page.xpath("//tag"))
        self.assertNotIn("Recheck", self.page(self.url[:-1] + "B").text_content())
        self.assertEqual(before, (self.folder / FINDINGS_NAME).read_bytes())
        self.assertNotIn(b"QA-12", self.client.get("/studio/colours/findings.json").data)
        self.assertNotIn(str(self.root).encode(), self.history.read_bytes())

    def test_decisions_from_before_the_displayed_names_stay_current(self):
        finding = {"id": "F1", "class": "sqli", "rule": "php.sqli", "title": 'SQL injection: $_GET["a"] reaches query'}
        sources = evidence.source_key({"sources": {"source/a.php": "0" * 64}})
        self.assertEqual(evidence.finding_key("wp", sources, finding),
                         "bee0a67976f40328d9b31318f1fb226160d247e1f54cdfdfb39a29732b210f51")

    def test_owner_and_request_boundaries(self):
        stranger = app.test_client()
        with stranger.session_transaction() as session:
            session.update(owner="other", request_token="other-token")
        self.assertEqual(stranger.get(self.url).status_code, 403)
        self.assertEqual(stranger.post(self.action, data=dict(self.data, request_token="other-token")).status_code, 403)
        self.assertEqual(self.client.post(self.action, data=dict(self.data, request_token="")).status_code, 403)
        self.assertEqual(self.client.post(self.action.replace("finding=A", "finding=B"), data=self.data).status_code, 409)
        self.assertEqual(self.client.get("/uploads/user_upload/colours/" + self.history.name).status_code, 403)
        self.assertFalse(self.history.exists())

    def test_validation_and_limits(self):
        for change in (dict(note="  "), dict(note="x"*2001), dict(decision="invalid"), dict(reference=""),
                       dict(revision="colours"), dict(result="unknown"), dict(entry_id="bad")):
            self.assertEqual(self.client.post(self.action, data=dict(self.data, **change)).status_code, 400, change)
        self.assertEqual(self.client.post(self.action, data=dict(self.data, note="x"*50000)).status_code, 413)
        with patch.dict(app.config, STORAGE_OWNER_LIMIT_BYTES=1):
            self.assertEqual(self.client.post(self.action, data=self.data).status_code, 507)
        with patch("codevisor.pipeline.finding_evidence.MAX_ENTRIES", 0):
            self.assertEqual(self.client.post(self.action, data=self.data).status_code, 413)
        self.assertFalse(self.history.exists())

    def test_unreadable_history_stays_untouched(self):
        for raw in (b"broken", b'{"schema":1,"entries":[{}]}', b'{"schema":2,"entries":[]}'):
            self.history.write_bytes(raw)
            self.assertIn("Saved evidence is unavailable", self.page().text_content())
            self.assertEqual(self.client.post(self.action, data=self.data).status_code, 409)
            self.assertEqual(self.history.read_bytes(), raw)

    def test_background_refresh_keeps_selection_and_history(self):
        self.assertEqual(self.client.post(self.action, data=self.data).status_code, 303)
        with patch("codevisor.web.app.triage_active", return_value=True), patch("codevisor.web.app.summary_active", return_value=True):
            urls = self.page().xpath("//*[@data-triage-status or @data-summary-status]/@data-refresh")
        self.assertEqual(len(urls), 2)
        for url in urls:
            page = self.page(url)
            self.assertEqual(page.xpath("//*[@id='finding-detail']/@data-finding"), ["A"])
            self.assertIn("Blue <tag>", page.xpath("string(//*[@id='finding-evidence'])"))

    def test_changed_report_and_source(self):
        self.assertEqual(self.client.post(self.action, data=self.data).status_code, 303)
        action, data = self.form()
        path = self.folder / FINDINGS_NAME
        report = json.loads(path.read_bytes())
        report["elapsed_ms"] = 100
        path.write_text(json.dumps(report))
        self.assertIn("Owner review · Needs a fix", self.page().text_content())
        report["findings"][0]["title"] += " again"
        path.write_text(json.dumps(report))
        page = self.page().text_content()
        self.assertIn("Historical", page)
        self.assertNotIn("Owner review · Needs a fix", page)
        self.assertEqual(self.client.post(action, data=data).status_code, 409)
        action, data = self.form()
        (self.folder / "Colour.php").write_text("<?php\n")
        self.assertEqual(self.client.post(action, data=data).status_code, 409)
        self.assertIn("Source changed", self.page().text_content())
        self.assertEqual(len(json.loads(self.history.read_bytes())["entries"]), 1)

    def test_fix_link_requires_another_owned_revision(self):
        target = publish(self.root, "next", "owner")
        publish(self.root, "private", "someone-else")
        self.assertEqual(self.page().xpath("//select[@name='revision']/option/@value"), ["", "next"])
        for name in ("colours", "private", "../next", "missing"):
            data = dict(self.data, decision="fixed", revision=name)
            self.assertEqual(self.client.post(self.action, data=data).status_code, 409)
        data = dict(self.data, decision="fixed", revision="next")
        self.assertEqual(self.client.post(self.action, data=data).status_code, 303)
        self.assertEqual(self.page().xpath("//*[@id='finding-evidence']//a/@href"), ["/studio/next?view=findings"])
        self.assertNotIn("QA-12", self.page(self.url.replace("colours", "next")).text_content())
        (target / ".owner").unlink()
        self.assertIn("Fix revision changed or unavailable", self.page().text_content())
        self.assertFalse(self.page().xpath("//*[@id='finding-evidence']//a"))
