"""Studio routes and views for validator reviews, over a real project and the real second scan."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from lxml import html
from redis import RedisError

from tests.http_support import open_files
from codevisor.analysis.taint_engine import describe_functions, function_id
from codevisor.pipeline import backend
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from codevisor.review.finding_triage import TRIAGE_NAME
from codevisor.review.validator_protocol import VALIDATORS_NAME
from codevisor.review.validator_review import review_validators
from codevisor.web.app import app, low

PLUGIN = """<?php
add_action('wp_ajax_nopriv_cv_ping', 'cv_ping');
function cv_ping() {
    $host = $_GET['host'];
    if (cv_ok($host)) {
        system('ping -c 1 ' . $host);
    }
    echo $_GET['other'];
}
function cv_ok($value) {
    $parts = explode('.', $value);
    if (count($parts) !== 4) {
        return false;
    }
    return ip2long($value) !== 0;
}
function plainHelper($x) { return $x; }
class CvTools { public static function tidy($v) { return trim($v); } }
"""

TOKEN = "t" * 64
MARKUP = '<img src=x onerror="alert(1)">'
CONNECTED = [{"id": "claude_code", "label": "Claude", "model": "claude-test"}]


class ValidatorStudioTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        self.owner = "validator-owner"
        self.client = self.session(self.owner)
        folder = self.root / "wp"
        folder.mkdir()
        archive = folder / "plugin.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("plugin.php", PLUGIN)
        backend.resubmit_file(str(archive), owner=self.owner, review_provider="off", render_mode="studio")
        self.folder = folder
        findings = self.report()["findings"]
        self.command = next(item for item in findings if item["class"] == "cmdi")
        self.echo = next(item for item in findings if item["class"] == "xss")
        functions = self.describe(["cv_ok", "plainHelper"])
        self.check, self.plain = functions["cv_ok"], functions["plainHelper"]
        self.state = {"reviewing": False, "other": False, "connected": list(CONNECTED), "queued": True}
        self.enqueued = []

        def enqueue(*args, **kwargs):
            self.enqueued.append((args, kwargs))
            if isinstance(self.state["queued"], Exception):
                raise self.state["queued"]
            return self.state["queued"]

        for target, new in (("validators_active", lambda connection, name: self.state["reviewing"]),
                            ("other_jobs_active", lambda connection, name: self.state["other"]),
                            ("claude_connected", lambda: self.state["connected"]),
                            ("enqueue_validator_review", enqueue),
                            ("helper_connected", lambda socket_path=None: True)):
            patcher = patch("codevisor.web.app." + target, new)
            patcher.start()
            self.addCleanup(patcher.stop)

    def session(self, owner):
        client = app.test_client()
        with client.session_transaction() as session:
            session["owner"] = owner
            session["request_token"] = TOKEN
        return client

    def report(self):
        return json.loads((self.folder / FINDINGS_NAME).read_bytes())

    def describe(self, names):
        sources = [(path, (self.folder / path).read_bytes()) for path in self.report()["sources"]]
        path = next(path for path, _ in sources)
        data = dict(sources)[path]
        # A declaration starts at its first modifier.
        ids = [function_id(path, data.index((b"public static " if name == "tidy" else b"") + b"function %s(" % name.encode()))
               for name in names]
        found = describe_functions(sources, ids)
        self.assertEqual(set(found), set(ids))
        return dict(zip(names, (found[ident] for ident in ids)))

    def save_review(self, function=None, **changes):
        function = function or self.check
        review = {"function_id": function["id"], "kind": "true_if_safe", "parameter": 0, "classes": ["cmdi"],
                  "confidence": "high", "gaps": [], "reasons": ["It accepts only addresses."], "evidence": [
                      {"path": function["path"], "start_line": function["span"]["start_line"],
                       "end_line": function["span"]["end_line"], "note": "The check."}], **changes}
        record = {"state": "done", "name": function["name"], "path": function["path"],
                  "line": function["span"]["start_line"], "digest": function["digest"], "model": "claude-test",
                  "updated": 0, "rejected": False, "review": review}
        document = {"schema": 1, "job": {"state": "done", "provider": "claude_code", "model": "claude-test",
                                         "job": "j", "started": 0, "finished": 1, "requested": 1, "done": 1,
                                         "failed": 0},
                    "reviews": {function["id"]: record}}
        (self.folder / VALIDATORS_NAME).write_text(json.dumps(document))

    def saved(self):
        return json.loads((self.folder / VALIDATORS_NAME).read_bytes())

    def rescan(self):
        self.assertEqual(review_validators(self.folder, self.owner, "claude_code", "claude-test", []), "done")

    def suppress(self):
        self.save_review()
        self.rescan()
        report = self.report()
        self.assertEqual([item["id"] for item in report["suppressed"]], [self.command["id"]])

    def page(self, url):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, url)
        return html.fromstring(response.data)

    def detail(self, ident):
        return self.page(f"/studio/wp?view=findings&finding={ident}")

    def post(self, url, client=None, token=TOKEN, **data):
        return (client or self.client).post(url, data={"request_token": token, **data})

    def act(self, action, ids=None, **data):
        return self.post(f"/studio/wp/validators/{action}", function=ids or [self.check["id"]], **data)

    def cards(self, page):
        return {card.get("data-function"): card for card in page.xpath("//article[@data-function]")}

    def test_owner_and_request_token(self):
        self.save_review()
        before = (self.folder / VALIDATORS_NAME).read_bytes()
        other = self.session("someone-else")
        triage = self.post("/studio/wp/triage", other)
        for action in ("review", "reject"):
            url = f"/studio/wp/validators/{action}"
            self.assertEqual(self.post(url, other, function=self.check["id"]).status_code, triage.status_code)
            self.assertEqual(self.post(url, token="", function=self.check["id"]).status_code, 403)
        for url in ("/studio/wp/validators", "/studio/wp/validators/status"):
            self.assertEqual(other.get(url).status_code, 403, url)
        self.assertEqual((self.enqueued, (self.folder / VALIDATORS_NAME).read_bytes()), ([], before))

    def test_function_ids_are_checked(self):
        self.save_review()
        for action in ("review", "reject"):
            for ids in (["V" + "0" * 16], ["../x"], [self.check["id"], "V123"]):
                self.assertEqual(self.act(action, ids).status_code, 404, (action, ids))
            many = ["V%016x" % number for number in range(21)]
            self.assertEqual(self.act(action, many).status_code, 400)
            self.assertEqual(self.post(f"/studio/wp/validators/{action}").status_code, 400)
        self.assertEqual(self.act("reject", [self.plain["id"]]).status_code, 404)
        self.assertEqual(self.enqueued, [])

    def test_review_and_review_again_enqueue(self):
        self.assertEqual(self.act("review", [self.plain["id"], self.plain["id"]], finding=self.command["id"]).headers[
            "Location"], f"/studio/wp?view=findings&finding={self.command['id']}#finding-detail")
        self.assertEqual(self.enqueued[-1], ((self.folder.resolve(), self.owner, "claude_code", "claude-test"),
                                             {"queue": low, "function_ids": [self.plain["id"]]}))
        self.save_review()
        response = self.post("/studio/wp/validators/review?q=cv&page=2", function=self.check["id"],
                             next="https://example.invalid/")
        self.assertEqual((response.status_code, response.headers["Location"]),
                         (303, "/studio/wp/validators?q=cv&page=2"))
        self.assertEqual(self.enqueued[-1][1]["function_ids"], [self.check["id"]])
        self.assertEqual(self.act("review", provider="claude_code_opus").status_code, 409)
        self.state["connected"] = []
        self.assertEqual(self.act("review").status_code, 409)

    def test_suppressed_group_counts_and_filters(self):
        total = len(self.report()["findings"])
        self.suppress()
        page = self.page("/studio/wp?view=findings")
        rows = open_files(self.page, "/studio/wp?view=findings").xpath("//*[@id='finding-list']//article/@data-finding")
        self.assertEqual(len(rows), total - 1)
        self.assertNotIn(self.command["id"], rows)
        self.assertEqual(page.xpath("string(//header[@class='findings-head']/h2/span)"), str(total - 1))
        self.assertNotIn(self.command["id"], page.xpath("//section[@aria-label='Check first']//article/@data-finding"))
        group = page.xpath("//details[contains(@class,'suppressed-section')]")[0]
        self.assertIsNone(group.get("open"))
        self.assertEqual(group.xpath("string(summary)"), "Suppressed by validator (1)")
        self.assertEqual(group.xpath(".//article/@data-finding"), [self.command["id"]])
        text = " ".join(group.text_content().split())
        self.assertIn("Suppressed because cv_ok() was reviewed as a validator.", text)
        self.assertIn("can come back", text)
        self.assertEqual(group.xpath(".//form//input[@name='function']/@value"), [self.check["id"]])
        for query, shown in (("class=cmdi", 1), ("class=xss", 0), ("severity=high", 1), ("confidence=" +
                             self.command["confidence"], 1), ("exposure=authenticated", 0), ("ai=real", 1)):
            page = self.page("/studio/wp?view=findings&" + query)
            self.assertEqual(len(page.xpath("//*[contains(@class,'suppressed-section')]//article")), shown, query)

    def test_suppressed_finding_keeps_saved_work_and_refuses_checks(self):
        ident = self.command["id"]
        form = self.detail(ident).xpath("//*[@id='finding-evidence']//form")[0]
        values = {item.get("name"): item.get("value") for item in form.xpath(".//input[@type='hidden']")}
        self.assertEqual(self.client.post(form.get("action"), data={
            **values, "decision": form.xpath(".//select[@name='decision']/option/@value")[0],
            "note": "Checked by hand.", "result": "none"}).status_code, 303)
        verdict = {"verdict": "likely_true_positive", "confidence": "high", "summary": "Saved verdict.",
                   "check_first": "", "fp_cause": None, "reasons": [], "evidence": []}
        (self.folder / TRIAGE_NAME).write_text(json.dumps({"schema": 1, "job": {"state": "done"}, "findings": {
            ident: {"state": "done", "model": "claude-test", "verdict": verdict}}}))
        self.suppress()
        page = self.detail(ident)
        panel = page.xpath("//*[@id='finding-detail']")[0]
        text = " ".join(panel.text_content().split())
        for expected in ("Suppressed because cv_ok()", "Saved verdict.", "Checked by hand."):
            self.assertIn(expected, text)
        self.assertNotIn("Historical", text)
        self.assertEqual(panel.xpath(".//div[@class='suppression']//button/text()"), ["Undo"])
        actions = panel.xpath(".//form/@action")
        self.assertFalse([url for url in actions if "/triage" in url or url.endswith("/confirm")], actions)
        self.assertEqual(self.client.get(panel.xpath(".//a[@data-key='s']/@href")[0]).status_code, 200)
        listing = self.page("/studio/wp?view=findings")
        self.assertEqual(listing.xpath("string(//ul[@aria-label='AI review']//a[code='real']/span)"), "0")
        for url, data in (("/studio/wp/triage", {"scope": "finding", "finding": ident}),
                          ("/studio/wp/confirm", {"finding": ident})):
            response = self.post(url, **data)
            self.assertEqual(response.status_code, 409, url)
            self.assertIn(b"suppresses this finding", response.data)

    def test_export_keeps_suppressed_findings_and_verdicts(self):
        self.suppress()
        (self.folder / TRIAGE_NAME).write_text(json.dumps({"schema": 1, "job": {"state": "done"}, "findings": {
            self.command["id"]: {"state": "done", "model": "claude-test", "verdict": {
                "verdict": "needs_human", "confidence": "low", "summary": "s", "check_first": "", "fp_cause": None,
                "reasons": [], "evidence": []}}}}))
        data = self.client.get("/studio/wp/findings.json").get_json(force=True)
        self.assertNotIn(self.command["id"], [item["id"] for item in data["findings"]])
        suppressed = data["suppressed"][0]
        self.assertEqual(suppressed["suppressed_by"][0]["function_id"], self.check["id"])
        self.assertEqual(suppressed["aiTriage"]["verdict"], "needs_human")
        sarif = json.loads(self.client.get("/studio/wp/findings.sarif").data)
        result = next(item for item in sarif["runs"][0]["results"]
                      if item["partialFingerprints"]["codeVisualizer/v1"] == self.command["id"])
        self.assertTrue(result["suppressions"])
        self.assertIn("aiTriage", result["properties"])

    def test_panel_lists_candidates_and_disables_review(self):
        card = self.cards(self.detail(self.command["id"]))[self.check["id"]]
        self.assertEqual(card.get("data-state"), "none")
        self.assertIn("plugin.php:", card.xpath("string(small/a)"))
        self.assertEqual(self.client.get(card.xpath("string(small/a/@href)")).status_code, 200)
        self.assertEqual(card.xpath(".//button/text()"), ["Review this function"])
        self.assertIsNone(card.xpath(".//button")[0].get("disabled"))
        for key, value, reason in (("connected", [], "Claude is not connected"),
                                   ("other", True, "Another check is running"),
                                   ("reviewing", True, "Another check is running")):
            before, self.state[key] = self.state[key], value
            page = self.detail(self.command["id"])
            self.assertIsNotNone(self.cards(page)[self.check["id"]].xpath(".//button")[0].get("disabled"), key)
            self.assertIn(reason, page.xpath("string(//section[@aria-label='Validators on this path'])"))
            self.state[key] = before

    def test_review_card_states_gaps_and_escaping(self):
        self.save_review(gaps=[MARKUP], reasons=[MARKUP], confidence="medium")
        self.rescan()
        page = self.detail(self.command["id"])
        card = self.cards(page)[self.check["id"]]
        self.assertEqual((card.get("data-state"), page.xpath("//img[@onerror]")), ("reviewed", []))
        self.assertEqual(card.xpath(".//ul[@class='validator-gaps']/li/text()"), [MARKUP])
        text = " ".join(card.text_content().split())
        for expected in ("Inputs that get through", "Returns true only for a safe value", "Parametervalue", "cmdi",
                         "medium", "The check."):
            self.assertIn(expected, text)
        self.assertEqual(text.count(MARKUP), 2)
        self.assertEqual(card.xpath(".//button/text()"), ["Review again", "Reject review"])
        self.assertIn("does not suppress", page.xpath("string(//section[@aria-label='Validators on this path'])"))
        listing = self.page("/studio/wp/validators")
        self.assertEqual(listing.xpath("//img[@onerror]"), [])
        saved = listing.xpath("//section[@aria-label='Saved reviews']")[0]
        self.assertEqual(saved.xpath(".//ul[@class='validator-gaps']/li/text()"), [MARKUP])

        document = self.saved()
        record = document["reviews"][self.check["id"]]
        for changes, state in (({"state": "queued"}, "queued"), ({"state": "running"}, "running"),
                               ({"state": "failed", "error_code": "timeout"}, "failed"),
                               ({"state": "done", "digest": "0" * 64}, "outdated"),
                               ({"state": "done", "rejected": True}, "rejected")):
            document["reviews"][self.check["id"]] = {**record, **changes}
            (self.folder / VALIDATORS_NAME).write_text(json.dumps(document))
            self.state["reviewing"] = state in {"queued", "running"}
            self.assertEqual(self.cards(self.detail(self.command["id"]))[self.check["id"]].get("data-state"), state)

    def test_page_counts_suppressed_findings(self):
        self.suppress()
        page = self.page("/studio/wp/validators")
        # workspace.js reads the class "home" as the start page and opens the upload dialog.
        self.assertEqual(page.xpath("//main/@class"), ["validators-page"])
        card = page.xpath("//section[@aria-label='Saved reviews']/article")[0]
        self.assertEqual(card.xpath("string(.//dt[.='Findings suppressed']/following-sibling::dd[1])"), "1")
        self.assertTrue(self.page("/studio/wp?view=findings").xpath("//a[@href='/studio/wp/validators']"))

    def test_search_finds_every_function_with_the_engine_id(self):
        functions = self.describe(["plainHelper", "tidy"])
        for query, name in (("plainhelper", "plainHelper"), ("tidy", "tidy")):
            page = self.page("/studio/wp/validators?q=" + query)
            found = page.xpath("//section[@aria-label='Function search']/article/@data-function")
            self.assertEqual(found, [functions[name]["id"]])
        found = self.page("/studio/wp/validators").xpath("//section[@aria-label='Function search']/article")
        self.assertEqual(len(found), 4)  # No file scope and no class in the list.
        self.assertEqual(self.act("review", [functions["tidy"]["id"]]).status_code, 303)
        self.assertEqual(self.page("/studio/wp/validators?q=%3Cscript%3E").xpath("//main//script"), [])
        self.assertEqual(self.page("/studio/wp/validators?page=2").xpath("//article[@data-function]"), [])

    def test_undo_rejects_without_claude_and_the_finding_returns(self):
        self.suppress()
        self.state["connected"] = []
        form = self.page("/studio/wp?view=findings&class=cmdi").xpath(
            "//*[contains(@class,'suppressed-section')]//form")[0]
        values = {item.get("name"): item.get("value") for item in form.xpath(".//input")}
        response = self.client.post(form.get("action"), data=values)
        self.assertEqual((response.status_code, response.headers["Location"]),
                         (303, "/studio/wp?view=findings&class=cmdi"))
        self.assertTrue(self.saved()["reviews"][self.check["id"]]["rejected"])
        self.assertEqual(self.enqueued, [((self.folder.resolve(), self.owner, "claude_code", "claude-test"),
                                          {"queue": low, "function_ids": []})])
        self.rescan()
        self.assertIn(self.command["id"], [item["id"] for item in self.report()["findings"]])
        self.assertEqual(self.report()["suppressed"], [])

    def test_queue_errors(self):
        self.suppress()
        self.state["queued"] = RedisError("down")
        self.assertEqual(self.act("review").status_code, 503)
        response = self.act("reject")
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"The rejection is saved", response.data)
        self.assertIn(b"again to run it", response.data)
        self.assertTrue(self.saved()["reviews"][self.check["id"]]["rejected"])
        # The finding is still suppressed, so the button that runs the scan again must stay.
        self.assertIn("Reject review", self.cards(self.detail(self.command["id"]))[self.check["id"]].text_content())
        self.state["queued"] = False
        self.assertEqual(self.act("review").status_code, 409)
        self.assertIn(b"The rejection is saved", self.act("reject").data)

    def test_jobs_refuse_each_other(self):
        self.save_review()
        before = (self.folder / VALIDATORS_NAME).read_bytes()
        for key in ("reviewing", "other"):
            self.state[key] = True
            for action in ("review", "reject"):
                self.assertEqual(self.act(action).status_code, 409, (key, action))
            self.state[key] = False
        self.assertEqual((self.enqueued, (self.folder / VALIDATORS_NAME).read_bytes()), ([], before))
        self.state["reviewing"] = True
        with patch("codevisor.web.app.enqueue_triage") as triage, patch("codevisor.web.app.enqueue_summary") as summary, \
                patch("codevisor.web.app.enqueue_confirmation") as confirm:
            for url, data in (("triage", {}), ("summary", {}), ("confirm", {"finding": self.command["id"]})):
                response = self.post("/studio/wp/" + url, **data)
                self.assertEqual(response.status_code, 409, url)
                self.assertIn(b"validator review is running", response.data)
        for job in (triage, summary, confirm):
            job.assert_not_called()
        page = self.page("/studio/wp?view=findings")
        buttons = page.xpath("//form[contains(@action,'/triage') or contains(@action,'/summary')]//button")
        self.assertTrue(buttons)
        self.assertTrue(all(button.get("disabled") is not None for button in buttons))

    def test_status_and_progress(self):
        url = "/studio/wp/validators/status"
        self.assertEqual(self.client.get(url).get_json()["state"], "none")
        self.save_review()
        self.assertEqual(self.client.get(url).get_json(),
                         {"state": "done", "requested": 1, "done": 1, "failed": 0, "model": "claude-test"})
        document = self.saved()
        document["job"].update(state="running", requested=3, done=1, failed=0)
        (self.folder / VALIDATORS_NAME).write_text(json.dumps(document))
        self.assertEqual(self.client.get(url).get_json()["state"], "interrupted")
        self.state["reviewing"] = True
        self.assertEqual(self.client.get(url).get_json()["state"], "running")
        panel = self.page("/studio/wp?view=findings").xpath("//*[@data-validator-status]")[0]
        self.assertEqual((panel.get("role"), panel.get("data-validator-status"), panel.text.strip()),
                         ("status", url, "Reviewing validators 2 of 3"))
        self.assertTrue(self.page("/studio/wp/validators").xpath("//*[@data-validator-status]"))
        document["job"]["state"] = "done"
        (self.folder / VALIDATORS_NAME).write_text(json.dumps(document))
        self.assertEqual(self.client.get(url).get_json()["state"], "queued")

    def test_old_report_renders_without_validator_parts(self):
        report = self.report()
        for key in ("suppressed", "validators"):
            report.pop(key, None)
        (self.folder / FINDINGS_NAME).write_text(json.dumps(report))
        for url in ("/studio/wp?view=findings", f"/studio/wp?view=findings&finding={self.command['id']}"):
            page = self.page(url)
            self.assertNotIn("Validators on this path", page.text_content())
            self.assertNotIn("Suppressed", page.text_content())
            self.assertNotIn("Reviewed functions", page.text_content())
        self.assertNotIn("suppressed", self.client.get("/studio/wp/findings.json").get_json(force=True))
        self.assertEqual(self.client.get("/studio/wp/validators").status_code, 200)
