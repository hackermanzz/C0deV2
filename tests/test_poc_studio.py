"""The proof of concept panel, download and run of Studio, over a real findings revision (runs in the image)."""

import json
from copy import deepcopy
from unittest import TestCase
from unittest.mock import patch

from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox.finding_poc import POCS_NAME, REASONS, build_poc, read_pocs
from codevisor.sandbox.poc_plan import make_poc_result, render, script_digest
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from tests import test_confirm_studio as studio_tests
from tests.test_confirm_studio import TOKEN, entry, text

URL = "http://cvm-0123abcd.localhost:5000/"
RUN = "c" * 32
LOGINS = [{"role": "administrator", "user": "cvm_administrator", "password": "ab" * 12}]
MARKER = "cvm00112233aabbccdd"
HOSTILE = "</textarea><script>alert(1)</script>"


def area(element):
    """The value of a textarea as a browser reads it: without the line break after the tag."""
    return element.text_content().removeprefix("\n")


def poc_spec(**changes):
    return {"template": "wp_ajax", "role": "anonymous", "action": "hello", "method": "GET",
            "params": [{"name": "q", "value": "{{MARKER_TAG}}", "location": "query"}],
            "oracle": {"kind": "html_marker"}, "fixtures": [], **changes}


class PocStudioTests(TestCase):
    session = studio_tests.ConfirmStudioTests.session
    write_triage = studio_tests.ConfirmStudioTests.write_triage
    page = studio_tests.ConfirmStudioTests.page
    detail = studio_tests.ConfirmStudioTests.detail

    def setUp(self):
        studio_tests.ConfirmStudioTests.setUp(self)
        self.ident = self.ids[0]
        self.url = f"/studio/wp/finding/{self.ident}/poc"

    def confirm(self, spec=None, result="confirmed", sandbox=True, transcript=True, **extra):
        if sandbox:
            extra["sandbox"] = {"state": "open", "url": URL, "logins": LOGINS, "run_id": RUN}
        reason = "oracle_observed" if result == "confirmed" else "oracle_silent"
        self.document["findings"] = {self.ident: entry(result, reason, **extra)}
        self.document["findings"][self.ident]["spec"] = spec or poc_spec()
        sent = {"method": "GET", "path": "/wp-admin/admin-ajax.php", "query": {"action": "hello"}}
        attempts = [{"attempt": 1, "run_id": RUN, "result": result, "reason": reason, "transcript": {
            "values": {"MARKER": MARKER}, "requests": [{"label": "marker", "request": sent}]}}] if transcript else []
        (self.folder / cp.TRANSCRIPT_NAME).write_text(json.dumps(
            {"schema": 1, "findings": {self.ident: {"attempts": attempts}}}))

    def base(self):
        report = json.loads((self.folder / FINDINGS_NAME).read_bytes())
        finding = next(item for item in report["findings"] if item["id"] == self.ident)
        record = self.document["findings"][self.ident]
        saved = json.loads((self.folder / cp.TRANSCRIPT_NAME).read_bytes())["findings"][self.ident]["attempts"]
        built = build_poc(finding, record, saved[-1]["transcript"])
        self.assertIsNone(built["reason"])
        return built["plan"]

    def panel(self):
        found = self.detail().xpath("//section[@class='poc']")
        self.assertEqual(len(found), 1)
        return found[0]

    def post(self, action, client=None, **fields):
        data = {"request_token": TOKEN, "action": action, **fields}
        return (client or self.client).post(self.url, data=data)

    def values(self, **changes):
        """The form of the unchanged base plan, as the page posts it."""
        form = self.panel().xpath(".//form[@class='poc-form']")[0]
        fields = {item.get("name"): area(item) for item in form.xpath(".//textarea")}
        fields.update({item.get("name"): item.get("value") for item in form.xpath(".//input[@name='path']")})
        for select in form.xpath(".//select"):
            chosen = select.xpath("./option[@selected]") or select.xpath("./option")
            fields[select.get("name")] = chosen[0].text_content()
        return {**fields, **changes}

    def run_with(self, state="reproduced", output="RESULT: reproduced", **changes):
        sent = []

        def run(path, request):
            sent.append(request)
            return make_poc_result(request["run_id"], state, output, script_digest(request["plan"]), 1200)
        with patch("codevisor.web.app.run_poc", run):
            response = self.post("run", **self.values(**changes))
        return response, sent

    def test_no_panel_without_a_test(self):
        self.assertFalse(self.detail().xpath("//*[@class='poc']"))
        self.document["findings"] = {self.ident: entry(None, None, "queued")}
        self.state["active"] = True
        self.assertFalse(self.detail().xpath("//*[@class='poc']"))

    def test_each_reason_is_one_sentence_without_actions(self):
        cases = {
            "not_confirmed": dict(result="not_reproduced"),
            "server_proof": dict(spec=poc_spec(oracle={"kind": "query_log"})),
            "needs_token": dict(spec=poc_spec(nonce={"action": "a", "param": "n"})),
            "needs_content": dict(spec=poc_spec(params=[{"name": "title", "value": "{{MARKER_TAG}}",
                                                         "location": "attribute"}])),
            "no_record": dict(transcript=False),
        }
        for reason, arguments in cases.items():
            with self.subTest(reason):
                self.confirm(**arguments)
                panel = self.panel()
                self.assertIn(REASONS[reason], text(panel))
                self.assertFalse(panel.xpath(".//form|.//a"))
                response = self.client.get(self.url)
                self.assertEqual(response.status_code, 409)
                self.assertIn(REASONS[reason].split(".")[0], response.get_data(as_text=True))
                self.assertEqual(self.post("save").status_code, 409)

    def test_broken_records_never_break_the_page(self):
        for spec in ({"template": "wp_ajax"}, poc_spec(params=7), poc_spec(oracle="x"), poc_spec(fixtures=None)):
            self.confirm(spec=spec)
            self.assertIn(REASONS["no_record"], text(self.panel()), spec)
        self.confirm()
        for data in ("not json", json.dumps({"schema": 1, "findings": {self.ident: {"base": 1, "check": []}}})):
            (self.folder / POCS_NAME).write_text(data)
            self.assertIn("Not verified", text(self.panel()))

    def test_unverified_panel(self):
        self.confirm()
        panel = self.panel()
        self.assertEqual(len(self.asked), 1, "the panel asks the sandbox service no more often than before")
        self.assertIn("Not verified", text(panel))
        self.assertNotIn("Edited", text(panel))
        self.assertIn("Use it only on systems that you are authorised to test.", text(panel))
        self.assertIn(f"python3 poc-{self.ident}.py --target", text(panel))
        self.assertEqual(panel.xpath(".//h5/@id"), ["poc"])
        self.assertEqual(panel.xpath(".//a[@download]/@href"), [self.url])
        self.assertTrue(panel.xpath(".//ol/li"))
        self.assertIsNone(panel.xpath(".//button[@value='run']")[0].get("disabled"))
        self.assertIsNotNone(panel.xpath(".//button[@value='reset']")[0].get("disabled"))

    def test_download_is_the_rendered_plan(self):
        self.confirm()
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/x-python")
        self.assertEqual(response.headers["Content-Disposition"], f"attachment; filename=poc-{self.ident}.py")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.data, render(self.base()).encode("utf-8"))
        compile(response.data, "poc.py", "exec")

    def test_owner_token_and_identifiers(self):
        self.confirm()
        other = self.session("someone-else")
        self.assertEqual(other.get(self.url).status_code, 403)  # as every other Studio route
        self.assertEqual(self.post("save", client=other).status_code, 403)
        self.assertEqual(self.client.post(self.url, data={"action": "save"}).status_code, 403)
        self.assertEqual(self.client.get("/studio/wp/finding/F0000000000000000/poc").status_code, 404)
        self.assertEqual(self.client.get("/studio/wp/finding/nonsense/poc").status_code, 404)
        self.assertEqual(self.post("delete").status_code, 400)
        self.assertFalse((self.folder / POCS_NAME).exists())

    def test_save_edits_and_reset(self):
        self.confirm()
        base = self.base()
        response = self.post("save", **self.values())
        self.assertEqual(response.status_code, 303)
        self.assertTrue(response.headers["Location"].endswith("#poc"))
        self.assertIsNone(read_pocs(self.folder)[self.ident]["plan"], "unchanged values are not an edit")
        self.assertEqual(self.post("save", **self.values(field_query_0="x {{MARKER_TAG}}\r\ny")).status_code, 303)
        plan = read_pocs(self.folder)[self.ident]["plan"]
        self.assertEqual(plan["request"]["query"]["q"], "x {{MARKER_TAG}}\ny")
        panel = self.panel()
        self.assertIn("Edited", text(panel))
        self.assertEqual(area(panel.xpath(".//textarea[@name='field_query_0']")[0]), "x {{MARKER_TAG}}\ny")
        self.assertEqual(self.client.get(self.url).data, render(plan).encode("utf-8"))
        self.assertEqual(self.post("reset").status_code, 303)
        self.assertNotIn("Edited", text(self.panel()))
        self.assertEqual(self.client.get(self.url).data, render(base).encode("utf-8"))

    def test_invalid_edit_is_refused_with_its_sentence(self):
        self.confirm()
        for changes, sentence in (({"field_query_0": "no marker"}, "{{MARKER_TAG}}"),
                                  ({"path": "http://example.com/"}, "The path must be a page of the application")):
            response = self.post("save", **self.values(**changes))
            self.assertEqual(response.status_code, 409)
            self.assertIn(sentence, response.get_data(as_text=True))
        self.assertFalse((self.folder / POCS_NAME).exists())

    def test_hostile_values_are_escaped(self):
        self.confirm(environment={"wordpress": "6.9", "plugin": {"name": HOSTILE, "version": "1"}})
        self.assertEqual(self.post("save", **self.values(field_query_0=HOSTILE + "{{MARKER_TAG}}")).status_code, 303)
        with patch("codevisor.web.app.run_poc", lambda path, request: make_poc_result(RUN, "error", HOSTILE)):
            self.assertEqual(self.post("run", **self.values()).status_code, 303)
        response = self.client.get(f"/studio/wp?view=findings&finding={self.ident}")
        self.assertNotIn(b"<script>alert(1)</script>", response.data)
        panel = self.panel()
        self.assertFalse(panel.xpath(".//script"))
        self.assertEqual(area(panel.xpath(".//textarea[@name='field_query_0']")[0]),
                         HOSTILE + "{{MARKER_TAG}}")
        self.assertIn(HOSTILE, text(panel))

    def test_run_marks_the_file_as_verified_and_changes_no_result(self):
        self.confirm()
        record = self.folder / ".findings-confirm.json"
        record.write_bytes(b"unchanged")
        before = deepcopy(self.document)
        response, sent = self.run_with()
        self.assertEqual(response.status_code, 303)
        self.assertEqual((sent[0]["run_id"], sent[0]["values"], sent[0]["account"]), (RUN, {}, None))
        panel = self.panel()
        self.assertIn("Verified in the sandbox", text(panel))
        self.assertIn("Operator run. It does not change the result of the finding.", text(panel))
        self.assertIn("RESULT: reproduced", text(panel))
        self.assertEqual((record.read_bytes(), self.document), (b"unchanged", before))
        # A later edit has another file, so the last run no longer verifies it.
        self.assertEqual(self.post("save", **self.values(field_query_0="a {{MARKER_TAG}}")).status_code, 303)
        panel = self.panel()
        self.assertIn("Not verified", text(panel))
        self.assertIn("This run used other values.", text(panel))

    def test_run_that_does_not_reproduce_is_not_verified(self):
        self.confirm()
        self.run_with("not_reproduced", "RESULT: not reproduced")
        self.assertIn("Not verified", text(self.panel()))

    def test_run_with_another_role_uses_the_account_of_the_sandbox(self):
        self.confirm()
        response, sent = self.run_with(role="administrator")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(sent[0]["account"], {"user": "cvm_administrator", "password": "ab" * 12})
        self.assertEqual(sent[0]["plan"]["role"], "administrator")
        with patch("codevisor.web.app.run_poc", lambda path, request: self.fail("run without an account")):
            response = self.post("run", **self.values(role="editor"))
        self.assertEqual(response.status_code, 409)
        self.assertIn("test account", response.get_data(as_text=True))

    def test_run_refusals(self):
        self.confirm()
        for outcome, status in (("busy", 409), ("unavailable", 409), ("failed", 503)):
            with patch("codevisor.web.app.run_poc", lambda path, request: outcome):
                self.assertEqual(self.post("run", **self.values()).status_code, status, outcome)
        self.assertIsNone(read_pocs(self.folder)[self.ident]["check"])

    def test_run_needs_an_open_sandbox(self):
        self.confirm(sandbox=False)
        panel = self.panel()
        self.assertIsNotNone(panel.xpath(".//button[@value='run']")[0].get("disabled"))
        self.assertIn("Run in sandbox needs an open sandbox.", text(panel))
        self.assertEqual(self.post("run", **self.values()).status_code, 409)
        self.confirm()
        with patch("codevisor.web.app.close_sandbox", lambda path, run: "closed"):
            self.client.post(f"/studio/wp/confirm/{self.ident}/end", data={"request_token": TOKEN})
        self.assertIsNotNone(self.panel().xpath(".//button[@value='run']")[0].get("disabled"))
        with patch("codevisor.web.app.run_poc", lambda path, request: self.fail("run in an ended sandbox")):
            response = self.post("run", **self.values())
        self.assertEqual(response.status_code, 409)
        self.assertIn("was ended", response.get_data(as_text=True))
