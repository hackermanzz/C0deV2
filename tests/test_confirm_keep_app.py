"""Kept sandboxes and test transcripts in the worker job and in Studio (runs in the image)."""

import json
from unittest import TestCase
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox import finding_confirm
from codevisor.sandbox.finding_confirm import read_closed_sandboxes, read_transcripts
from tests.test_confirm_studio import TOKEN, ConfirmStudioTests, entry
from tests.test_finding_confirm import ConfirmJobTests, good_spec, result_for

URL = "http://cvm-0123abcd.localhost:5000/"
LOGINS = [{"role": "administrator", "user": "cvm_administrator", "password": "ab" * 12}]
TRANSCRIPT = {"spec": {"template": "wp_ajax"}, "scripts": {"observe": "<?php"}, "steps": [],
              "requests": [{"label": "marker", "title": "Marker", "role": "anonymous",
                            "request": {"method": "GET", "path": "/wp-admin/admin-ajax.php", "cookies": {}},
                            "response": {"status": 200, "headers": {}, "body": "<script>x</script>",
                                         "body_length": 18}}]}


def kept_result(run_id, result="confirmed", reason="oracle_observed", detail=""):
    value = result_for(run_id, result, reason, detail)
    return cp.make_result(run_id, value["result"], value["reason"], value["detail"],
                          environment=value["environment"], observations=value["observations"],
                          evidence_path=value["evidence_path"], duration_ms=value["duration_ms"],
                          transcript=TRANSCRIPT, sandbox={"state": "open", "url": URL, "logins": LOGINS})


class KeepJob(TestCase):
    """Reuses the worker tests' real revision and fake broker."""

    setUp = ConfirmJobTests.setUp
    run_job = ConfirmJobTests.run_job
    saved = ConfirmJobTests.saved

    def script(self, results):
        self.closes, self.runs = [], []

        def run_script(body, number):
            if set(body) == {"run_id"}:
                self.closes.append(body["run_id"])
                return 200, {"closed": True, "removed": 4}
            self.runs.append(body)
            return 200, results[len(self.runs) - 1](body["run_id"])
        self.server.run_script = run_script

    def test_single_manual_run_keeps_the_sandbox_and_saves_the_transcript(self):
        self.script([kept_result])
        self.assertEqual(self.run_job([self.ids[0]]), "done")
        self.assertIs(self.runs[0]["keep"], True)
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual(record["sandbox"], {"state": "open", "url": URL, "logins": LOGINS,
                                             "run_id": self.runs[0]["run_id"]})
        attempts = read_transcripts(self.folder)[self.ids[0]]["attempts"]
        self.assertEqual([item["attempt"] for item in attempts], [1])
        self.assertEqual(attempts[0]["transcript"]["requests"][0]["label"], "marker")
        self.assertEqual(attempts[0]["evidence_path"], "confirmations/rev/F1/20260101T000000Z-abcd1234")

    def test_bulk_and_automatic_runs_do_not_keep(self):
        self.script([lambda run: result_for(run)] * 4)
        self.run_job(self.ids[:2])
        self.run_job([self.ids[2]], trigger="auto")
        self.assertTrue(self.runs)
        self.assertFalse([body for body in self.runs if "keep" in body])

    def test_retried_attempt_closes_its_sandbox(self):
        self.script([lambda run: kept_result(run, "not_reproduced", "compare_silent", "nothing differed"),
                     kept_result])
        self.run_job([self.ids[0]])
        self.assertEqual(self.closes, [self.runs[0]["run_id"]])
        attempts = read_transcripts(self.folder)[self.ids[0]]["attempts"]
        self.assertEqual([item["result"] for item in attempts], ["not_reproduced", "confirmed"])
        self.assertEqual(self.saved()["findings"][self.ids[0]]["sandbox"]["run_id"], self.runs[1]["run_id"])

    def test_running_again_ends_the_earlier_sandbox(self):
        self.script([kept_result, kept_result])
        self.run_job([self.ids[0]])
        first = self.runs[0]["run_id"]
        self.run_job([self.ids[0]])
        self.assertEqual(self.closes, [first])
        self.assertIn(first, read_closed_sandboxes(self.folder))

    def test_refused_plan_is_kept_for_review(self):
        def spec_script(request, finding, number):
            if number == 1:
                return 200, {"spec": {"template": "nonsense"}, "model": "claude-test", "duration_ms": 1}
            return good_spec(request, finding, number)
        self.server.spec_script = spec_script
        self.script([kept_result])
        self.run_job([self.ids[0]])
        attempts = read_transcripts(self.folder)[self.ids[0]]["attempts"]
        self.assertIsNone(attempts[0]["run_id"])
        self.assertEqual(attempts[0]["transcript"]["spec"], {"template": "nonsense"})
        self.assertTrue(attempts[0]["detail"])
        self.assertEqual(attempts[1]["result"], "confirmed")


class SchemaUse(TestCase):
    """The database of a test result goes from the sandbox answer to the record and the transcript."""

    setUp = ConfirmJobTests.setUp
    run_job = ConfirmJobTests.run_job
    saved = ConfirmJobTests.saved
    script = KeepJob.script

    SCHEMA = {"database": "repaired", "guessed_type": False,
              "additions": [{"table": "orders", "column": None, "at": [{"path": "a.php", "line": 3}]}]}

    def test_record_and_transcript_keep_the_database(self):
        def repaired(run_id):
            value = result_for(run_id)
            return {**value, "schema": self.SCHEMA, "transcript": TRANSCRIPT}

        self.script([repaired])
        self.run_job([self.ids[0]])
        self.assertEqual(self.saved()["findings"][self.ids[0]]["schema"], self.SCHEMA)
        attempt = read_transcripts(self.folder)[self.ids[0]]["attempts"][0]
        self.assertEqual(attempt["transcript"]["schema"], self.SCHEMA)

    def test_result_without_a_database_stays_without(self):
        self.script([lambda run: {**result_for(run), "transcript": TRANSCRIPT}])
        self.run_job([self.ids[0]])
        self.assertIsNone(self.saved()["findings"][self.ids[0]]["schema"])
        attempt = read_transcripts(self.folder)[self.ids[0]]["attempts"][0]
        self.assertNotIn("schema", attempt["transcript"])

    def test_invalid_database_is_refused(self):
        self.script([lambda run: {**result_for(run), "schema": {"database": "repaired"}}])
        self.run_job([self.ids[0]])
        record = self.saved()["findings"][self.ids[0]]
        self.assertEqual((record["reason"], record["schema"]), ("invalid_response", None))


class KeepStudio(TestCase):
    setUp = ConfirmStudioTests.setUp
    session = ConfirmStudioTests.session
    write_triage = ConfirmStudioTests.write_triage
    page = ConfirmStudioTests.page
    detail = ConfirmStudioTests.detail

    def open_record(self, run_id="c" * 32):
        self.document["findings"] = {self.ids[0]: entry("confirmed", "oracle_observed", sandbox={
            "state": "open", "url": URL, "logins": LOGINS, "run_id": run_id})}

    def test_open_sandbox_shows_links_logins_and_end(self):
        self.open_record()
        page = self.detail()
        panel = page.xpath("//*[contains(@class,'confirm-sandbox-open')]")[0]
        self.assertIn(URL + "wp-admin/", panel.xpath(".//a/@href"))
        self.assertIn("cvm_administrator", panel.text_content())
        self.assertTrue(panel.xpath(".//form[contains(@action,'/end')]//button"))
        self.assertTrue(panel.xpath(".//form[contains(@action,'/query-log')]//input[@name='q']"))

    def test_stopped_sandbox_has_no_links_logins_or_query_log(self):
        self.open_record()
        self.document["findings"][self.ids[0]]["spec"] = dict(self.document["findings"][self.ids[0]]["spec"],
                                                             manual=self.MANUAL)
        self.write_attempt(None, [])
        self.state["running"] = False
        page = self.detail()
        self.assertEqual(self.asked, ["c" * 32])
        self.assertFalse(page.xpath("//*[contains(@class,'confirm-sandbox-open')]"))
        panel = page.xpath("//*[contains(@class,'confirm-sandbox-stopped')]")[0]
        text = " ".join(panel.text_content().split())
        self.assertIn("Sandbox stopped", text)
        self.assertIn("The containers of this sandbox are stopped, so its site cannot be opened. "
                      "Press End to remove it.", text)
        self.assertFalse(panel.xpath(".//a"))
        self.assertFalse(panel.xpath(".//form[contains(@action,'/query-log')]"))
        self.assertNotIn("cvm_administrator", panel.text_content())
        self.assertNotIn(LOGINS[0]["password"], page.text_content())
        self.assertTrue(panel.xpath(".//form[contains(@action,'/end')]//button"))
        manual = page.xpath("//*[contains(@class,'confirm-manual')]")[0].text_content()
        self.assertNotIn("in the sandbox above", manual)
        self.assertNotIn(URL, manual)
        self.assertIn("<sandbox site>/wp-admin/", manual)
        calls = []
        with patch("codevisor.web.app.close_sandbox", lambda path, run: calls.append(run) or "closed"):
            response = self.client.post(f"/studio/wp/confirm/{self.ids[0]}/end", data={"request_token": TOKEN})
        self.assertEqual((response.status_code, calls), (303, ["c" * 32]))
        self.asked.clear()
        self.assertIn("was ended", self.detail().text_content())
        self.assertEqual(self.asked, [])

    def test_unknown_state_shows_the_sandbox_as_open(self):
        self.open_record()
        self.state["running"] = None
        panel = self.detail().xpath("//*[contains(@class,'confirm-sandbox-open')]")[0]
        self.assertIn(URL + "wp-admin/", panel.xpath(".//a/@href"))

    def test_no_state_question_without_an_open_sandbox(self):
        self.detail()
        self.document["findings"] = {self.ids[0]: entry("confirmed", "oracle_observed")}
        self.detail()
        self.document["findings"] = {self.ids[0]: entry("confirmed", "oracle_observed",
                                                        sandbox={"state": "not_kept", "reason": "x"})}
        self.detail()
        self.assertEqual(self.asked, [])

    def test_transcript_is_shown_as_text(self):
        self.open_record()
        (self.folder / cp.TRANSCRIPT_NAME).write_text(json.dumps({"schema": 1, "findings": {self.ids[0]: {
            "attempts": [{"attempt": 1, "run_id": "c" * 32, "model": "claude-test", "result": "confirmed",
                          "reason": "oracle_observed", "detail": "", "transcript": TRANSCRIPT}]}}}))
        response = self.client.get(f"/studio/wp?view=findings&finding={self.ids[0]}")
        self.assertIn(b"&lt;script&gt;x&lt;/script&gt;", response.data)
        self.assertNotIn(b"<script>x</script>", response.data)
        self.assertIn(b"GET /wp-admin/admin-ajax.php", response.data)

    def test_end_closes_and_records(self):
        self.open_record()
        calls = []
        with patch("codevisor.web.app.close_sandbox", lambda path, run: calls.append(run) or "closed"):
            response = self.client.post(f"/studio/wp/confirm/{self.ids[0]}/end", data={"request_token": TOKEN})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(calls, ["c" * 32])
        self.assertEqual(read_closed_sandboxes(self.folder), {"c" * 32})
        self.assertIn("was ended", self.detail().text_content())

    def test_end_while_busy_keeps_it_open(self):
        self.open_record()
        with patch("codevisor.web.app.close_sandbox", lambda path, run: "busy"):
            response = self.client.post(f"/studio/wp/confirm/{self.ids[0]}/end", data={"request_token": TOKEN})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(read_closed_sandboxes(self.folder), set())

    def test_end_needs_owner_and_token(self):
        self.open_record()
        with patch("codevisor.web.app.close_sandbox", lambda path, run: "closed"):
            other = self.session("someone-else")
            self.assertEqual(other.post(f"/studio/wp/confirm/{self.ids[0]}/end",
                                        data={"request_token": TOKEN}).status_code, 403)
            self.assertEqual(self.client.post(f"/studio/wp/confirm/{self.ids[0]}/end").status_code, 403)
        self.assertEqual(read_closed_sandboxes(self.folder), set())

    def test_end_without_open_sandbox(self):
        self.document["findings"] = {self.ids[0]: entry("confirmed", "oracle_observed")}
        response = self.client.post(f"/studio/wp/confirm/{self.ids[0]}/end", data={"request_token": TOKEN})
        self.assertEqual(response.status_code, 409)

    def test_query_log_is_plain_text_of_the_open_sandbox(self):
        self.open_record()
        calls = []
        log = {"log": "\t\t    61 Query\tSELECT '<script>'\n", "matched": 7, "shown": 1, "found": True}
        with patch("codevisor.web.app.read_query_log", lambda path, run, search: calls.append((run, search)) or ("ok", log)):
            response = self.client.get(f"/studio/wp/confirm/{self.ids[0]}/query-log?q=%20cvm%20%20mark%20")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/plain")
        self.assertEqual(calls, [("c" * 32, "cvm mark")])
        text = response.get_data(as_text=True)
        self.assertIn("7 entries containing 'cvm mark' found, the newest 1 shown", text)
        self.assertTrue(text.endswith("SELECT '<script>'\n"))

    def test_query_log_refusals(self):
        self.open_record()
        for outcome, status in (("missing", 409), ("unavailable", 409), ("failed", 503)):
            with patch("codevisor.web.app.read_query_log", lambda path, run, search: (outcome, None)):
                self.assertEqual(self.client.get(f"/studio/wp/confirm/{self.ids[0]}/query-log").status_code, status)
        with patch("codevisor.web.app.read_query_log", lambda path, run, search: self.fail("read for someone else")):
            self.assertNotEqual(self.session("someone-else").get(
                f"/studio/wp/confirm/{self.ids[0]}/query-log").status_code, 200)
            with patch("codevisor.web.app.close_sandbox", lambda path, run: "closed"):
                self.client.post(f"/studio/wp/confirm/{self.ids[0]}/end", data={"request_token": TOKEN})
            self.assertEqual(self.client.get(f"/studio/wp/confirm/{self.ids[0]}/query-log").status_code, 409)
            self.document["findings"] = {self.ids[0]: entry("confirmed", "oracle_observed")}
            self.assertEqual(self.client.get(f"/studio/wp/confirm/{self.ids[0]}/query-log").status_code, 409)

    MANUAL = {"setup": ["Log in as cvm_subscriber."],
              "steps": ["Open {{SITE_URL}}wp-admin/admin-ajax.php?action=x&q={{MARKER}}", "Read the reply."],
              "vulnerable_if": "{{MARKER}} appears unescaped.", "safe_if": "It is escaped."}

    def write_attempt(self, evidence_path, screenshots):
        transcript = dict(TRANSCRIPT, values={"MARKER": "cvm00112233aabbccdd"}, screenshots=screenshots)
        (self.folder / cp.TRANSCRIPT_NAME).write_text(json.dumps({"schema": 1, "findings": {self.ids[0]: {
            "attempts": [{"attempt": 1, "run_id": "c" * 32, "model": "claude-test", "result": "confirmed",
                          "reason": "oracle_observed", "detail": "", "evidence_path": evidence_path,
                          "transcript": transcript}]}}}))

    def test_manual_steps_show_this_runs_values(self):
        self.open_record()
        self.document["findings"][self.ids[0]]["spec"] = dict(self.document["findings"][self.ids[0]]["spec"],
                                                             manual=self.MANUAL)
        self.write_attempt(None, [])
        panel = self.detail().xpath("//*[contains(@class,'confirm-manual')]")[0]
        text = panel.text_content()
        self.assertIn(URL + "wp-admin/admin-ajax.php?action=x&q=cvm00112233aabbccdd", text)
        self.assertIn("cvm00112233aabbccdd appears unescaped.", text)
        self.assertIn("Log in as cvm_subscriber.", text)
        self.assertEqual(len(panel.xpath(".//ol[@class='manual-steps']/li")), 2)

    def test_transcript_attempt_names_the_database(self):
        self.open_record()
        schema = {"database": "repaired", "guessed_type": True,
                  "additions": [{"table": "orders", "column": "note", "at": [{"path": "a.php", "line": 3}]}]}

        def attempt(**extra):
            (self.folder / cp.TRANSCRIPT_NAME).write_text(json.dumps({"schema": 1, "findings": {self.ids[0]: {
                "attempts": [{"attempt": 1, "run_id": "c" * 32, "result": "confirmed", "reason": "oracle_observed",
                              "transcript": dict(TRANSCRIPT, **extra)}]}}}))
            return self.detail().xpath("//section[@class='transcript-attempt']")[0]

        section = attempt(schema=schema)
        self.assertIn("Confirmed after schema repair", section.xpath("./h5")[0].text_content())
        self.assertEqual(section.xpath("./details/ul[@class='schema-additions']/li/code/text()"), ["orders.note"])
        self.assertTrue(section.xpath("./p[@class='schema-guess']"))
        for extra in ({}, {"schema": {"database": "repaired"}}):
            section = attempt(**extra)
            title = " ".join(section.xpath("./h5")[0].text_content().split())
            self.assertIn("· Confirmed (oracle_observed)", title)
            self.assertFalse(section.xpath(".//*[@class='schema-additions' or @class='schema-guess']"))

    def test_screenshots_are_served_from_the_attempts_evidence(self):
        self.open_record()
        with TemporaryDirectory() as directory:
            run = "confirmations/wp/%s/20260101T000000Z-abcd1234" % self.ids[0]
            image = Path(directory, *run.split("/"), "screenshots", "01-marker-response.png")
            image.parent.mkdir(parents=True)
            image.write_bytes(b"\x89PNG picture")
            shots = [{"label": "Marker response", "role": "anonymous", "when": "after", "path": "/", "status": 200,
                      "file": "screenshots/01-marker-response.png", "error": None},
                     {"label": "Admin", "role": "administrator", "when": "before", "path": "/wp-admin/",
                      "status": None, "file": None, "error": "chromium crashed"}]
            self.write_attempt(run, shots)
            with patch("codevisor.web.app.CONFIRMATIONS_DIR", Path(directory, "confirmations")):
                page = self.detail()
                gallery = page.xpath("//*[contains(@class,'confirm-screenshots')]")[0]
                source = gallery.xpath(".//img/@src")
                self.assertEqual(source, [f"/studio/wp/confirm/{self.ids[0]}/screenshot/1/1"])
                self.assertIn("chromium crashed", gallery.text_content())
                response = self.client.get(source[0])
                self.assertEqual((response.status_code, response.mimetype), (200, "image/png"))
                self.assertEqual(response.data, b"\x89PNG picture")
                self.assertEqual(response.headers["Content-Security-Policy"], "default-src 'none'")
                for url in (f"/studio/wp/confirm/{self.ids[0]}/screenshot/1/2",
                            f"/studio/wp/confirm/{self.ids[0]}/screenshot/2/1",
                            f"/studio/wp/confirm/{self.ids[1]}/screenshot/1/1"):
                    self.assertEqual(self.client.get(url).status_code, 404, url)
                self.assertNotEqual(self.session("someone-else").get(source[0]).status_code, 200)
                # An evidence path of another revision or finding is never served.
                self.write_attempt(run.replace("/wp/", "/other/"), shots)
                self.assertEqual(self.client.get(source[0]).status_code, 404)

