"""Studio presentation, actions and SARIF for dynamic confirmation, over a real findings revision."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock, patch
from zipfile import ZipFile

from lxml import html

from codevisor.pipeline import backend
from codevisor.sandbox import confirm_protocol
from codevisor.web.app import app
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from codevisor.review.finding_triage import TRIAGE_NAME
from codevisor.web.studio import CONFIRM_LABELS, CONFIRM_REASON_TEXT
from tests.http_support import open_files
from tests.test_finding_triage import PLUGIN
from codevisor.analysis.vuln_scan import to_sarif

TOKEN = "t" * 64
EVIDENCE = "confirmations/wp/Fabc/20260101T000000Z-0123abcd"
ENVIRONMENT = {"wordpress": "6.9", "php": "8.3", "mariadb": "10.11", "plugin": {"name": "Hello Plugin", "version": "1.2"}}
SPEC = {"template": "wp_ajax", "role": "anonymous", "oracle": {"kind": "query_log"},
        "fixtures": [{"kind": "set_option"}], "rationale": "Reads the term parameter."}


def text(element):
    return " ".join(element.text_content().split())


def entry(result=None, reason=None, state="done", **extra):
    return {"state": state, "result": result, "reason": reason, "detail": "detail text", "attempts": 1,
            "rejections": [], "spec": SPEC, "environment": ENVIRONMENT, "observations": [
                {"label": "query", "text": "marker reached the SQL"}],
            "evidence_path": EVIDENCE, "run_id": "r", "model": "claude-test", "duration_ms": 5, "updated": 0, **extra}


class ConfirmStudioTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        self.owner = "confirm-owner"
        self.client = self.session(self.owner)
        folder = self.root / "wp"
        folder.mkdir()
        archive = folder / "plugin.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("plugin.php", PLUGIN)
        backend.resubmit_file(str(archive), owner=self.owner, review_provider="off", render_mode="studio")
        self.folder = folder
        report = json.loads((folder / FINDINGS_NAME).read_bytes())
        self.ids = [item["id"] for item in report["findings"]]
        self.assertGreaterEqual(len(self.ids), 4)
        self.assertTrue(all(confirm_protocol.is_testable(item) for item in report["findings"]))
        self.write_triage()
        self.document = {"schema": 1, "report_digest": "x", "helper": {"connected": True}, "findings": {},
                         "job": {"state": "done", "provider": "claude_code", "model": "claude-test", "job": "j",
                                 "started": 0, "finished": 1, "requested": 1, "done": 1, "failed": 0,
                                 "trigger": "auto"}}
        self.state = {"active": False, "helper": True, "running": True}
        self.asked = []
        for target, new in (("codevisor.web.app.read_confirmation", lambda folder, ids=None: self.document),
                            ("codevisor.web.app.confirmation_active", lambda connection, name: self.state["active"]),
                            ("codevisor.web.app.helper_connected", lambda socket_path=None: self.state["helper"]),
                            ("codevisor.web.app.claude_connected", lambda: []),
                            ("codevisor.web.app.sandbox_running",
                             lambda path, run_id: self.asked.append(run_id) or self.state["running"])):
            patcher = patch(target, new)
            patcher.start()
            self.addCleanup(patcher.stop)

    def session(self, owner):
        client = app.test_client()
        with client.session_transaction() as session:
            session["owner"] = owner
            session["request_token"] = TOKEN
        return client

    def write_triage(self, provider="claude_code"):
        document = {"schema": 1, "report_digest": "x", "findings": {},
                    "job": {"state": "done", "provider": provider, "model": "claude-test", "job": "j", "started": 0,
                            "finished": 0, "requested": 0, "done": 0, "failed": 0}}
        (self.folder / TRIAGE_NAME).write_text(json.dumps(document))

    def page(self, url):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, url)
        return html.fromstring(response.data)

    def detail(self, ident=None, **query):
        return self.page(f"/studio/wp?view=findings&finding={ident or self.ids[0]}")

    def badges(self, url):
        page = open_files(self.page, url)
        return {row.get("data-finding"): row.xpath(".//*[@data-confirm]/@data-confirm")
                for row in page.xpath("//*[@id='finding-list']//article")}

    def test_every_result_state_renders_beside_the_ai_verdict(self):
        self.document["findings"] = {
            self.ids[0]: entry("confirmed", "oracle_observed"),
            self.ids[1]: entry("not_reproduced", "oracle_silent"),
            self.ids[2]: entry("not_testable", "no_oracle"),
            self.ids[3]: entry("harness_error", "timeout"),
        }
        if len(self.ids) > 4:
            self.document["findings"][self.ids[4]] = entry(None, None, "queued")
        if len(self.ids) > 5:
            self.document["findings"][self.ids[5]] = entry(None, None, "running")
        self.state["active"] = True
        page = open_files(self.page, "/studio/wp?view=findings")
        found = self.badges("/studio/wp?view=findings")
        self.assertEqual(found[self.ids[0]], ["confirmed"])
        self.assertEqual(found[self.ids[1]], ["not_reproduced"])
        self.assertEqual(found[self.ids[2]], ["not_testable"])
        self.assertEqual(found[self.ids[3]], ["harness_error"])
        if len(self.ids) > 4:
            self.assertEqual(found[self.ids[4]], ["queued"])
        text = page.text_content()
        for label in ("Confirmed", "Not reproduced", "Not testable", "Harness error"):
            self.assertIn(label, text)
        self.assertEqual(len(found), len(self.ids), "no result hides a finding")
        row = page.xpath(f"//*[@id='finding-list']//article[@data-finding='{self.ids[0]}']")[0]
        self.assertIn("Not yet reviewed by AI", row.text_content())

    def schema_entry(self, result, database="supplied", guessed=False, **extra):
        additions = [] if database == "supplied" else [
            {"table": "orders", "column": None, "at": [{"path": "a.php", "line": 3}]},
            {"table": "items", "column": "<b>", "at": [{"path": "<i>.php", "line": 9}]}]
        if additions:
            additions[1]["column"] = "bcity"
        schema = {"database": database, "additions": additions, "guessed_type": guessed}
        reason = {"confirmed": "oracle_observed", "not_reproduced": "oracle_silent",
                  "not_testable": "no_oracle"}[result]
        return entry(result, reason, schema=schema, **extra)

    def badge_texts(self, ident):
        """The result badge of one finding in the list and in the detail panel."""
        page = self.detail(ident)
        listed = page.xpath(f"//*[@id='finding-list']//article[@data-finding='{ident}']//*[@data-confirm]")
        panel = page.xpath("//*[@id='finding-detail']//*[contains(@class,'confirm-section')]/h4//*[@data-confirm]")
        return [(item.get("data-confirm"), text(item)) for item in (*listed, *panel)]

    def test_badges_name_the_database_of_the_result(self):
        cases = ((self.schema_entry("confirmed"), "confirmed", "Confirmed as shipped"),
                 (self.schema_entry("confirmed", "repaired"), "confirmed", "Confirmed after schema repair"),
                 (self.schema_entry("not_reproduced", "repaired"), "not_reproduced", "Not reproduced"),
                 (self.schema_entry("not_testable"), "not_testable", "Not testable"),
                 (entry("confirmed", "oracle_observed"), "confirmed", "Confirmed"),
                 (entry("confirmed", "oracle_observed", schema=None), "confirmed", "Confirmed"),
                 (entry("confirmed", "oracle_observed", schema={"database": "repaired"}), "confirmed", "Confirmed"))
        for record, key, label in cases:
            self.document["findings"] = {self.ids[0]: record}
            self.assertEqual(self.badge_texts(self.ids[0]), [(key, label)] * 2, record.get("schema"))

    def access(self, without, with_login, source):
        return {"without_login": without, "with_login": with_login, "source": source}

    def test_access_line_and_badge(self):
        cases = (
            (self.schema_entry("confirmed", access=self.access("not_testable", "confirmed", "code")),
             "Confirmed as shipped with login",
             "Without login: Not testable. With login: Confirmed. The program wrote the login steps from the code."),
            (entry("confirmed", "oracle_observed", access=self.access("not_reproduced", "confirmed", "owner")),
             "Confirmed with login",
             "Without login: Not reproduced. With login: Confirmed. The test used your login steps."),
            (self.schema_entry("confirmed", "repaired", access=self.access("confirmed", None, None)),
             "Confirmed after schema repair without login",
             "Without login: Confirmed. With login: not tested."),
            (entry("not_testable", "login_failed", access=self.access("not_testable", None, None)),
             "Not testable", "Without login: Not testable. With login: not tested."))
        for record, label, line in cases:
            self.document["findings"] = {self.ids[0]: record}
            self.assertEqual([item[1] for item in self.badge_texts(self.ids[0])], [label] * 2)
            self.assertEqual(text(self.detail().xpath("//p[@class='confirm-access']")[0]), line)

    def test_absent_or_malformed_access_shows_nothing(self):
        for access in (None, "x", [], {"without_login": "<b>", "with_login": None, "source": None},
                       {"without_login": "confirmed", "with_login": "confirmed", "source": None},
                       {"without_login": "confirmed", "with_login": None, "source": None, "more": 1}):
            self.document["findings"] = {self.ids[0]: entry("confirmed", "oracle_observed", access=access)}
            self.assertFalse(self.detail().xpath("//p[@class='confirm-access']"), access)
            self.assertEqual([item[1] for item in self.badge_texts(self.ids[0])], ["Confirmed"] * 2)

    def test_login_reasons_say_what_the_owner_can_do(self):
        for reason in ("login_unknown", "login_failed"):
            for part in ("needs a login", "could not get one", "project panel"):
                self.assertIn(part, CONFIRM_REASON_TEXT[reason])
            self.document["findings"] = {self.ids[0]: entry("not_testable", reason)}
            # A plugin has no login steps, so there is no link to them.
            self.assertFalse(self.detail().xpath("//a[@href='#login-steps']"))

    def test_filter_and_count_use_the_plain_result(self):
        self.document["findings"] = {self.ids[0]: self.schema_entry("confirmed"),
                                     self.ids[1]: self.schema_entry("confirmed", "repaired")}
        rows = self.badges("/studio/wp?view=findings&confirm=confirmed")
        self.assertEqual(sorted(rows), sorted(self.ids[:2]))

    def test_detail_lists_the_additions_and_the_guessed_type(self):
        guess = "The test stored the value in a guessed column."

        def section(record):
            self.document["findings"] = {self.ids[0]: record}
            return self.detail().xpath("//*[contains(@class,'confirm-section')]")[0]

        found = section(self.schema_entry("confirmed", "repaired", guessed=True))
        self.assertEqual([text(item) for item in found.xpath("./details/ul[@class='schema-additions']/li")],
                         ["Table orders needed at a.php:3", "Column items.bcity needed at <i>.php:9"])
        self.assertFalse(found.xpath(".//ul[@class='schema-additions']//i"))
        self.assertIn(guess + " The real column can have a different type, and that can block the flaw.",
                      text(found))
        self.assertNotIn(guess, text(section(self.schema_entry("confirmed", "repaired"))))
        for record in (self.schema_entry("confirmed"), entry("confirmed", "oracle_observed")):
            found = section(record)
            self.assertFalse(found.xpath(".//ul[@class='schema-additions']"))
            self.assertNotIn(guess, text(found))

    def test_confirmation_filter_and_count(self):
        self.document["findings"] = {self.ids[0]: entry("confirmed", "oracle_observed"),
                                     self.ids[1]: entry("not_reproduced", "oracle_silent")}
        base = "/studio/wp?view=findings&confirm="
        self.assertEqual([r for r in self.badges(base + "confirmed")], [self.ids[0]])
        self.assertEqual([r for r in self.badges(base + "not_reproduced")], [self.ids[1]])
        none = self.badges(base + "none")
        self.assertEqual(len(none), len(self.ids) - 2)
        self.assertEqual(self.client.get(base + "bogus").status_code, 404)
        facet = self.page("/studio/wp?view=findings").xpath("//div[@class='facet'][.//span[text()='Sandbox']]")[0]
        count = facet.xpath(".//a[contains(@href,'confirm=confirmed')]/span[@class='count']/text()")
        self.assertEqual(count, ["1"])

    def test_summary_counts_confirmed_findings(self):
        self.document["findings"] = {self.ids[0]: entry("confirmed", "oracle_observed")}
        with patch("codevisor.web.app.summary_status", return_value={"state": "none", "document": None}):
            page = self.page("/studio/wp?view=findings")
        self.assertIn("1 confirmed by dynamic test", " ".join(page.xpath("string(//section[@class='findings-summary'])").split()))

    def test_reason_wording_covers_every_code(self):
        codes = {code for codes in confirm_protocol.REASONS.values() for code in codes}
        self.assertEqual(codes, set(CONFIRM_REASON_TEXT))
        self.assertTrue(all(len(text) > 20 for text in CONFIRM_REASON_TEXT.values()))
        self.assertEqual(set(confirm_protocol.RESULTS) | {"queued", "running"}, set(CONFIRM_LABELS))
        self.assertIn("not a safety verdict", CONFIRM_REASON_TEXT["oracle_silent"])
        self.assertIn("sandbox", CONFIRM_REASON_TEXT["oracle_observed"])
        for result, reasons in confirm_protocol.REASONS.items():
            for reason in reasons:
                self.document["findings"] = {self.ids[0]: entry(result, reason)}
                section = self.detail().xpath("//section[@class='confirm-section']")[0]
                self.assertIn(CONFIRM_REASON_TEXT[reason], section.text_content(), reason)

    def test_detail_section_contents(self):
        self.document["findings"] = {self.ids[0]: entry("not_reproduced", "oracle_silent", rejections=["bad param"],
                                                         attempts=2)}
        section = self.detail().xpath("//section[@class='confirm-section']")[0]
        text = " ".join(section.text_content().split())
        for expected in ("Not reproduced", "not a safety verdict", "detail text", "WordPress", "6.9", "PHP", "8.3",
                         "MariaDB", "10.11", "Hello Plugin 1.2", "marker reached the SQL", "wp_ajax", "anonymous",
                         "query_log", "1 fixture", "Reads the term parameter.", "Claude wrote 2 test plans", "Rejected: bad param",
                         EVIDENCE, "disposable sandbox with no network"):
            self.assertIn(expected, text)
        copy = section.xpath(".//button[@data-copy]")[0]
        self.assertEqual(copy.get("data-copy"), EVIDENCE)
        self.assertFalse(EVIDENCE.startswith("/") or ":" in EVIDENCE)

    def test_no_record_still_offers_a_run(self):
        page = self.detail()
        section = page.xpath("//section[@class='confirm-section']")[0]
        self.assertIn("Not run for this finding", section.text_content())
        button = page.xpath("//*[@class='finding-toolbar']/form[@class='confirm-actions']//button")[0]
        self.assertEqual(text(button), "Run dynamic test")
        self.assertNotIn("disabled", button.attrib)
        self.document["findings"] = {self.ids[0]: entry("confirmed", "oracle_observed")}
        again = self.detail().xpath("//form[@class='confirm-actions']//button")[0]
        self.assertEqual(text(again), "Run again")

    def test_php_dropdown_defaults_to_auto_and_keeps_the_operators_last_choice(self):
        def picker():
            select = self.detail().xpath("//form[@class='confirm-actions']//select[@name='php']")[0]
            values = select.xpath("./option/@value")
            return values, select.xpath("./option[@selected]/@value")
        values, selected = picker()
        self.assertEqual(values, [""] + list(confirm_protocol.PHP_CHOICES))
        self.assertEqual(selected, [])
        operator = {"wordpress": "6.1.9", "php": "7.4.33", "php_source": "operator", "mariadb": "11.4.1"}
        self.document["findings"] = {self.ids[0]: entry("not_reproduced", "oracle_silent", environment=operator)}
        self.assertEqual(picker()[1], ["7.4"])
        env = dict(zip(self.detail().xpath("//dl[@class='confirm-env']/dt/text()"),
                       self.detail().xpath("//dl[@class='confirm-env']/dd/text()")))
        self.assertEqual((env["PHP"], env["PHP chosen by"]), ("7.4.33", "operator"))
        # A version Claude chose is not carried over: Run again starts at Auto.
        chosen = dict(operator, php_source="test plan")
        self.document["findings"] = {self.ids[0]: entry("not_reproduced", "oracle_silent", environment=chosen)}
        self.assertEqual(picker()[1], [])

    def test_post_passes_the_php_choice_of_a_single_finding(self):
        url = "/studio/wp/confirm"
        queue = MagicMock(return_value=True)
        data = {"finding": self.ids[0], "request_token": TOKEN}
        with patch("codevisor.web.app.enqueue_confirmation", queue):
            self.assertEqual(self.client.post(url, data={**data, "php": "7.4"}).status_code, 303)
            self.assertEqual(queue.call_args.kwargs["php"], "7.4")
            self.client.post(url, data={**data, "php": ""})
            self.assertIsNone(queue.call_args.kwargs["php"])
            calls = queue.call_count
            self.assertEqual(self.client.post(url, data={**data, "php": "5.6"}).status_code, 400)
            self.assertEqual(queue.call_count, calls)

    def test_button_rules(self):
        self.document["job"]["provider"] = "local"
        self.write_triage("local")
        page = self.detail()
        self.assertFalse(page.xpath("//form[@class='confirm-actions']"))
        self.assertIn("only for revisions reviewed with Claude", page.text_content())
        self.write_triage("claude_code_opus")
        self.assertTrue(self.detail().xpath("//form[@class='confirm-actions']"))
        self.write_triage()
        report = json.loads((self.folder / FINDINGS_NAME).read_bytes())
        report["findings"][0]["reachability"]["entries"] = []
        (self.folder / FINDINGS_NAME).write_text(json.dumps(report))
        page = self.detail()
        self.assertFalse(page.xpath("//form[@class='confirm-actions']"))
        self.assertIn("no entry point or check", page.xpath("string(//section[@class='confirm-section'])"))
        self.assertEqual(text(self.detail(self.ids[1]).xpath("//form[@class='confirm-actions']//button")[0]),
                         "Run dynamic test")

    def test_helper_disconnected_disables_the_button(self):
        self.state["helper"] = False
        page = self.detail()
        self.assertTrue(page.xpath("//form[@class='confirm-actions']//button[@disabled]"))
        hint = page.xpath("string(//form[@class='confirm-actions'])")
        self.assertIn("Docker sandbox service", hint)
        self.assertNotIn(".cmd", hint)
        self.state.update(helper=True, active=True)
        self.assertTrue(self.detail().xpath("//form[@class='confirm-actions']//button[@disabled]"))

    def test_post_is_owner_only_token_checked_and_enqueues_one_finding(self):
        url = "/studio/wp/confirm"
        queue = MagicMock(return_value=True)
        data = {"finding": self.ids[1], "request_token": TOKEN}
        with patch("codevisor.web.app.enqueue_confirmation", queue):
            self.assertEqual(self.client.post(url, data={"finding": self.ids[1]}).status_code, 403)
            self.assertEqual(self.client.post(url, data={**data, "request_token": "x" * 64}).status_code, 403)
            self.assertEqual(self.session("someone-else").post(url, data=data).status_code, 403)
            self.assertEqual(app.test_client().post(url, data=data).status_code, 403)
            queue.assert_not_called()
            for bad in ("Fnothing", "../x", ""):
                self.assertEqual(self.client.post(url, data={**data, "finding": bad}).status_code, 404)
            response = self.client.post(url, data=data)
            self.assertEqual(response.status_code, 303)
            self.assertIn(f"finding={self.ids[1]}", response.headers["Location"])
            self.assertEqual(queue.call_args.args[2:4], ("claude_code", "claude-test"))
            self.assertEqual(queue.call_args.kwargs["finding_ids"], [self.ids[1]])
            self.assertEqual(queue.call_args.kwargs["trigger"], "manual")
            # The provider comes from the saved jobs, never from the form.
            self.client.post(url, data={**data, "provider": "claude_code_opus"})
            self.assertEqual(queue.call_args.args[2], "claude_code")
            queue.return_value = False
            self.assertEqual(self.client.post(url, data=data).status_code, 409)

    def test_post_refusals(self):
        url = "/studio/wp/confirm"
        data = {"finding": self.ids[0], "request_token": TOKEN}
        queue = MagicMock(return_value=True)
        with patch("codevisor.web.app.enqueue_confirmation", queue):
            self.state["helper"] = False
            self.assertEqual(self.client.post(url, data=data).status_code, 409)
            self.state["helper"] = True
            self.write_triage("local")
            self.document["job"]["provider"] = "local"
            self.assertEqual(self.client.post(url, data=data).status_code, 409)
            self.write_triage()
            self.document["job"]["provider"] = "claude_code"
            (self.folder / "source/plugin.php").write_bytes(PLUGIN.encode() + b"\n// changed\n")
            self.assertEqual(self.client.post(url, data=data).status_code, 409, "stale revision")
            queue.assert_not_called()

    def test_non_testable_finding_is_refused(self):
        report = json.loads((self.folder / FINDINGS_NAME).read_bytes())
        report["findings"][0]["reachability"]["entries"] = []
        (self.folder / FINDINGS_NAME).write_text(json.dumps(report))
        with patch("codevisor.web.app.enqueue_confirmation", return_value=True) as queue:
            response = self.client.post("/studio/wp/confirm", data={"finding": self.ids[0], "request_token": TOKEN})
            self.assertEqual(response.status_code, 409)
            queue.assert_not_called()

    def test_post_without_the_sandbox_service_is_refused(self):
        self.state["helper"] = False
        with patch("codevisor.web.app.enqueue_confirmation", return_value=True) as queue:
            response = self.client.post("/studio/wp/confirm", data={"finding": self.ids[0], "request_token": TOKEN})
            self.assertEqual(response.status_code, 409)
            self.assertIn(b"Docker sandbox service", response.data)
            self.assertNotIn(b".cmd", response.data)
            queue.assert_not_called()

    def test_test_likely_real_button_uses_the_automatic_selection(self):
        url = "/studio/wp/confirm"
        data = {"scope": "top", "request_token": TOKEN}
        button = self.page("/studio/wp?view=findings").xpath("//form[@class='test-actions']//button")[0]
        self.assertIn("disabled", button.attrib, "nothing is rated likely real yet")
        with patch("codevisor.web.app.enqueue_confirmation") as queue:
            self.assertEqual(self.client.post(url, data=data).status_code, 409)
            queue.assert_not_called()
        document = json.loads((self.folder / TRIAGE_NAME).read_text())
        for ident in self.ids[:2]:
            document["findings"][ident] = {"state": "done", "verdict": {"verdict": "likely_true_positive",
                                                                       "confidence": "high", "summary": "s"}}
        (self.folder / TRIAGE_NAME).write_text(json.dumps(document))
        with patch("codevisor.web.app.read_triage", side_effect=lambda folder, ids=None: document):
            button = self.page("/studio/wp?view=findings").xpath("//form[@class='test-actions']//button")[0]
            self.assertNotIn("disabled", button.attrib)
            self.assertIn("2", text(button))
            with patch("codevisor.web.app.enqueue_confirmation", return_value=True) as queue:
                self.assertEqual(self.client.post(url, data=data).status_code, 303)
            self.assertEqual(sorted(queue.call_args.kwargs["finding_ids"]), sorted(self.ids[:2]))

    def test_status_endpoint_polling_and_owner(self):
        url = "/studio/wp/confirm/status"
        self.document["job"].update(state="running", requested=3, done=1)
        self.document["findings"] = {self.ids[0]: entry(None, None, "running")}
        self.state["active"] = True
        first = self.client.get(url).json
        self.assertEqual((first["state"], first["requested"], first["done"]), ("running", 3, 1))
        self.assertEqual(first["findings"], {self.ids[0]: "running"})
        panel = self.page("/studio/wp?view=findings").xpath("//*[@data-confirm-status]")[0]
        self.assertTrue(panel.get("data-confirm-status").endswith(url))
        self.assertEqual(panel.get("data-signature"), first["signature"])
        self.assertIn("1 of 3", panel.text_content())
        self.document["findings"][self.ids[0]] = entry("confirmed", "oracle_observed")
        self.assertNotEqual(self.client.get(url).json["signature"], first["signature"])
        self.state["active"] = False
        self.assertEqual(self.client.get(url).json["state"], "interrupted")
        self.assertFalse(self.page("/studio/wp?view=findings").xpath("//*[@data-confirm-status]"))
        self.assertEqual(self.session("someone-else").get(url).status_code, 403)
        self.assertEqual(app.test_client().get(url).status_code, 403)

    def test_interrupted_record_is_not_shown_as_running(self):
        self.document["findings"] = {self.ids[0]: entry(None, None, "queued")}
        self.assertEqual(self.badges("/studio/wp?view=findings")[self.ids[0]], [])

    def test_sarif_property_present_and_absent(self):
        plain = self.client.get("/studio/wp/findings.sarif")
        self.assertEqual(plain.status_code, 200)
        self.assertFalse([item for item in plain.json["runs"][0]["results"]
                          if "codevisor/confirmation" in item["properties"]])
        self.document["findings"] = {self.ids[0]: entry("confirmed", "oracle_observed"),
                                     self.ids[1]: entry(None, None, "running")}
        results = {item["partialFingerprints"]["codeVisualizer/v1"]: item["properties"]
                   for item in self.client.get("/studio/wp/findings.sarif").json["runs"][0]["results"]}
        self.assertEqual(results[self.ids[0]]["codevisor/confirmation"],
                         {"result": "confirmed", "reason": "oracle_observed", "evidence_path": EVIDENCE})
        self.assertNotIn("codevisor/confirmation", results[self.ids[1]])
        self.assertNotIn("codevisor/confirmation", results[self.ids[2]])
        self.assertEqual(self.session("someone-else").get("/studio/wp/findings.sarif").status_code, 403)

    def test_to_sarif_unchanged_without_a_document(self):
        report = json.loads((self.folder / FINDINGS_NAME).read_bytes())
        self.assertEqual(to_sarif(report, tool_version="1"), to_sarif(report, tool_version="1", confirmation=None))
        self.assertEqual(to_sarif(report, tool_version="1"), to_sarif(report, tool_version="1", confirmation={}))
