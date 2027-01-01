"""The proof of concept panel, download and run of Studio, over a real findings revision (runs in the image)."""

import json
from copy import deepcopy
from hashlib import sha256
from unittest import TestCase
from unittest.mock import patch

from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox.finding_poc import POCS_NAME, REASONS, build_poc, read_pocs
from codevisor.sandbox.poc_plan import SCRIPT_LIMIT, make_poc_result, render, script_digest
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

    def test_panel_without_a_test_opens_the_editor(self):
        for state in ("none", "queued"):
            if state == "queued":
                self.document["findings"] = {self.ident: entry(None, None, "queued")}
                self.state["active"] = True
            panel = self.panel()
            self.assertIn(REASONS["not_confirmed"], text(panel))
            self.assertEqual(len(panel.xpath(".//a[contains(@href,'/poc/editor')]")), 1)

    def test_each_reason_is_one_sentence_with_only_the_editor(self):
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
                self.assertFalse(panel.xpath(".//form"))
                self.assertEqual([link.get("href").split("?")[0] for link in panel.xpath(".//a")],
                                 [self.url + "/editor"])
                response = self.post("save")
                self.assertEqual(response.status_code, 409)
                self.assertIn(REASONS[reason].split(".")[0], response.get_data(as_text=True))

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

    def test_panel_shows_the_token_page(self):
        spec = poc_spec(nonce={"action": "a", "param": "n"})
        for shortcode, command in ((None, False), ("form", True)):
            self.confirm(spec=spec)
            path = self.folder / cp.TRANSCRIPT_NAME
            document = json.loads(path.read_bytes())
            document["findings"][self.ident]["attempts"][0]["transcript"]["page_token"] = {
                "path": "wp-admin/admin.php?page=x", "kind": "field", "name": "n", "object": None,
                "shortcode": shortcode}
            path.write_text(json.dumps(document))
            panel = self.panel()
            self.assertIn("Get the nonce from the page /wp-admin/admin.php?page=x.", text(panel))
            field = panel.xpath(".//input[@name='token_path']")[0]
            self.assertEqual(field.get("value"), "wp-admin/admin.php?page=x")
            self.assertEqual("--token-page PATH" in text(panel.xpath(".//pre[contains(@class,'poc-command')]")[0]),
                             command)
        self.assertEqual(self.post("save", **self.values(token_path="page-two")).status_code, 303)
        self.assertEqual(read_pocs(self.folder)[self.ident]["plan"]["page_token"]["path"], "page-two")


class PocEditorTests(TestCase):
    session = PocStudioTests.session
    write_triage = PocStudioTests.write_triage
    page = PocStudioTests.page
    detail = PocStudioTests.detail
    confirm = PocStudioTests.confirm
    base = PocStudioTests.base
    panel = PocStudioTests.panel
    post = PocStudioTests.post
    values = PocStudioTests.values

    def setUp(self):
        PocStudioTests.setUp(self)
        self.editor_url = self.url + "/editor"
        self.confirm()
        self.generated = render(self.base())
        self.record = self.folder / ".findings-confirm.json"
        self.record.write_bytes(b"unchanged")

    def send(self, action, script=None, client=None, token=TOKEN):
        data = {"action": action}
        if script is not None:
            data["script"] = script
        return (client or self.client).post(self.editor_url, data=data,
                                            headers={"X-Codevisor-Request-Token": token})

    def editor(self):
        return self.page(self.editor_url)

    def shown(self):
        return area(self.editor().xpath("//textarea")[0])

    def fake_run(self, state="finished", output="hello", exit_code=3):
        sent = []

        def run(path, request):
            sent.append(request)
            digest = script_digest(request["plan"]) if request["script"] is None \
                else sha256(request["script"].encode()).hexdigest()
            return make_poc_result(request["run_id"], state, output, digest, 1500, exit_code)
        return sent, patch("codevisor.web.app.run_poc", run)

    def test_page_shows_the_generated_script(self):
        page = self.editor()
        self.assertEqual(area(page.xpath("//textarea")[0]), self.generated)
        content = text(page.xpath("//main")[0])
        self.assertIn("The script runs only in an open sandbox of this project. It cannot reach the internet.", content)
        self.assertIn("Operator run. It does not change the result of the finding.", content)
        self.assertEqual(page.xpath("//*[@id='poc-editor']/@data-open"), ["true"])
        self.assertEqual(page.xpath("//*[@id='poc-editor']/@data-edited"), ["false"])
        self.assertIsNotNone(page.xpath("//*[@id='poc-edited']")[0].get("hidden"))
        self.assertNotIn("Verified", content)
        self.assertTrue(self.panel().xpath(f".//a[contains(@href,'/poc/editor')]"))

    def test_the_panel_and_the_editor_open_the_script_window(self):
        self.assertEqual(self.panel().xpath(".//button/@data-script-window"), [self.editor_url])
        link = self.editor().xpath("//a[@data-script-window]")[0]
        self.assertEqual(link.get("data-script-window"), self.editor_url)
        self.assertIn("at=sink", link.get("href"))
        self.assertEqual(self.client.get(link.get("href")).status_code, 200)

    def test_owner_and_token(self):
        other = self.session("someone-else")
        self.assertEqual(other.get(self.editor_url).status_code, 403)
        self.assertEqual(self.send("save", "x", client=other).status_code, 403)
        self.assertEqual(self.send("save", "x", token="wrong").status_code, 403)
        self.assertEqual(self.client.post(self.editor_url, data={"action": "save"}).status_code, 403)
        self.assertEqual(self.client.post(self.editor_url, data={"action": "save", "script": "x = 1",
                                                                 "request_token": TOKEN}).status_code, 200)

    def test_save_download_and_reset(self):
        response = self.send("save", "print(1)\r\nprint(2)\r\n")
        self.assertEqual(response.status_code, 200)
        self.assertEqual((response.json["ok"], response.json["saved"], response.json["edited"]), (True, True, True))
        self.assertEqual(self.shown(), "print(1)\nprint(2)\n")
        download = self.client.get(self.url + "?version=edited")
        self.assertEqual(download.data, b"print(1)\nprint(2)\n")
        self.assertEqual(download.headers["Content-Disposition"],
                         f"attachment; filename=poc-{self.ident}-edited.py")
        self.assertEqual(download.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(self.client.get(self.url).data, self.generated.encode())
        panel = text(self.panel())
        self.assertIn("Edited script", panel)
        response = self.send("reset")
        self.assertEqual((response.json["script"], response.json["edited"]), (self.generated, False))
        self.assertEqual(self.shown(), self.generated)
        self.assertNotIn("Edited script", text(self.panel()))
        self.assertEqual(self.client.get(self.url + "?version=edited").status_code, 409)
        # The generated text is not an edit.
        self.assertFalse(self.send("save", self.generated.replace("\n", "\r\n")).json["edited"])

    def test_hostile_script_and_output_stay_text(self):
        hostile = "\n</textarea><script>alert(1)</script>"
        sent, fake = self.fake_run(output=hostile)
        with fake:
            response = self.send("run", hostile)
        self.assertEqual(response.mimetype, "application/json")
        self.assertEqual(response.json["output"], hostile)
        data = self.client.get(self.editor_url).data
        self.assertNotIn(b"<script>alert(1)</script>", data)
        self.assertEqual(self.shown(), hostile)
        self.assertEqual(self.editor().xpath("//*[@id='poc-output']")[0].text_content(), hostile)

    def test_run_of_an_edit_is_never_verified(self):
        sent, fake = self.fake_run("finished", "done", 0)
        with fake:
            response = self.send("run", "print('x')\r\n")
        self.assertEqual(response.status_code, 200)
        self.assertEqual((sent[0]["script"], sent[0]["run_id"]), ("print('x')\n", RUN))
        expected = {"ok": True, "state": "finished", "exit_code": 0, "output": "done", "duration_ms": 1500,
                    "saved": True, "edited": True}
        self.assertEqual({key: response.json[key] for key in expected}, expected)
        self.assertTrue(response.json["time"])
        content = text(self.editor().xpath("//main")[0])
        self.assertIn("The script ended.", content)
        self.assertIn("1.5 s", content)
        self.assertNotIn("Verified", content)
        self.assertNotIn("Verified in the sandbox", text(self.panel()))
        self.assertEqual(self.record.read_bytes(), b"unchanged")

    def test_edit_removes_the_badge_of_the_generated_file(self):
        sent, fake = self.fake_run("reproduced", "RESULT: reproduced", 0)
        with fake:
            self.assertEqual(self.send("run", self.generated).status_code, 200)
        self.assertIsNone(sent[0]["script"], "the unchanged text is the generated file")
        self.assertIn("Verified in the sandbox", text(self.panel()))
        self.assertEqual(self.send("save", "x = 1").status_code, 200)
        self.assertIn("Not verified", text(self.panel()))

    def test_edit_stays_when_the_test_changes(self):
        self.send("save", "x = 1")
        self.confirm(spec=poc_spec(action="other"))
        self.confirm(spec=poc_spec(params=[{"name": "p", "value": "{{MARKER_TAG}}", "location": "query"}]))
        page = self.editor()
        self.assertEqual(area(page.xpath("//textarea")[0]), "x = 1")
        self.assertIsNone(page.xpath("//*[@id='poc-outdated']")[0].get("hidden"))
        self.assertTrue(self.send("save", "x = 1").json["outdated"])
        self.assertFalse(self.send("save", "x = 2").json["outdated"])

    def test_refused_text(self):
        cases = (("", 409, "empty"), ("  \n ", 409, "empty"), ("a\x00", 409, "NUL"),
                 ("#" * (SCRIPT_LIMIT + 1), 413, "larger"))
        for script, status, word in cases:
            response = self.send("save", script)
            self.assertEqual((response.status_code, response.json["ok"], response.json["saved"]),
                             (status, False, False), word)
            self.assertIn(word, response.json["message"])
        self.assertEqual(self.send("save", "#" * (4 * SCRIPT_LIMIT)).status_code, 413)
        self.assertEqual(self.send("save", "#" * SCRIPT_LIMIT).status_code, 200)
        self.assertEqual(self.send("delete").status_code, 400)

    def test_run_refusals_keep_the_saved_text(self):
        for outcome, status, word in (("busy", 409, "another test"), ("unavailable", 409, "not running"),
                                      ("failed", 503, "could not run")):
            with patch("codevisor.web.app.run_poc", lambda path, request: outcome):
                response = self.send("run", "x = 1")
            self.assertEqual((response.status_code, response.json["ok"], response.json["saved"]),
                             (status, False, True), outcome)
            self.assertIn(word, response.json["message"])
        with patch("codevisor.web.app.close_sandbox", lambda path, run: "closed"):
            self.client.post(f"/studio/wp/confirm/{self.ident}/end", data={"request_token": TOKEN})
        with patch("codevisor.web.app.run_poc", lambda path, request: self.fail("run in an ended sandbox")):
            response = self.send("run", "x = 2")
        self.assertEqual(response.status_code, 409)
        self.assertIn("was ended", response.json["message"])
        page = self.editor()
        self.assertEqual(page.xpath("//*[@id='poc-editor']/@data-open"), ["false"])
        self.assertIn("Run needs an open sandbox.", text(page.xpath("//main")[0]))
        self.assertEqual(self.send("save", "x = 3").status_code, 200)
        self.assertEqual(self.client.get(self.url + "?version=edited").data, b"x = 3")
        self.assertEqual(self.record.read_bytes(), b"unchanged")

    def test_a_changed_request_is_sent_and_not_saved(self):
        self.confirm()
        sent, note = [], {
            "method": "POST", "url": "http://wp/a.php?x=1", "headers": [["Cookie", "a=b"]], "body": "q=1", "body_cut": False,
            "status": 200, "response_headers": [], "response": HOSTILE, "response_cut": False, "error": "", "ms": 3}

        def run(path, request):
            sent.append(request)
            return make_poc_result(RUN, "finished", "", "a" * 64, 5, 0, [note])
        good = {"method": "POST", "path": "/a.php?x=1", "headers": [["Cookie", "a=b"], ["Host", "evil.test"]], "body": "q=\u00e9"}
        post = lambda value, client=None: (client or self.client).post(self.url + "/editor", data={
            "action": "send", "request": value if isinstance(value, str) else json.dumps(value)},
            headers={"X-Codevisor-Request-Token": TOKEN})
        before = read_pocs(self.folder)
        with patch("codevisor.web.app.run_poc", run):
            answer = post(good).json
            self.assertEqual((answer["ok"], answer["saved"], answer["sent"]), (True, False, note))
            self.assertEqual(post(good, self.session("someone-else")).status_code, 403)
            for bad in ("{", "[]", {**good, "method": "GET /x"}, {**good, "path": "http://evil.test/"},
                        {**good, "path": "/a b"}, {**good, "headers": [["A", "b\r\nC: d"]]}, {**good, "extra": 1},
                        {**good, "headers": [["A b", "c"]]}, {**good, "body": "x" * 40000}):
                self.assertEqual(post(bad).status_code, 409, bad)
        self.assertEqual(len(sent), 1)
        script = sent[0]["script"]
        compile(script, "send", "exec")
        self.assertIsNone(sent[0]["plan"])
        self.assertIn('HTTPConnection("wp"', script)
        self.assertNotIn("evil.test", script)
        self.assertEqual(read_pocs(self.folder), before)

    def test_the_requests_of_the_last_run_are_shown(self):
        self.confirm()
        note = {"method": "GET", "url": "http://wp/?a='><script>alert(1)</script>", "headers": [], "body": "", "body_cut": False,
                "status": 200, "response_headers": [], "response": HOSTILE, "response_cut": False, "error": "", "ms": 3}
        with patch("codevisor.web.app.run_poc", lambda path, request: make_poc_result(RUN, "finished", "", "a" * 64, 5, 0, [note])):
            self.assertEqual(self.send("run", "x = 1").json["requests"], [note])
        page = self.editor()
        self.assertEqual(json.loads(page.xpath("//*[@id='request-list']/@data-requests")[0]), [note])
        self.assertEqual(page.xpath("//script[contains(text(),'alert')]"), [])

    def test_a_finding_without_a_test_has_a_starter_script(self):
        self.document["findings"] = {}
        page = self.editor()
        starter = self.shown()
        compile(starter, "starter", "exec")
        self.assertIn(self.ident, starter)
        self.assertIn("This finding has no generated proof of concept.", text(page.xpath("//main")[0]))
        self.assertEqual(page.xpath("//*[@id='poc-editor']/@data-open"), ["false"])
        self.assertEqual(self.client.get(self.url).data, starter.encode())
        answer = self.send("save", "x = 1").json
        self.assertEqual((answer["ok"], answer["edited"], answer["outdated"]), (True, True, False))
        self.assertEqual(self.shown(), "x = 1")
        self.assertIn("Edited script", text(self.panel()))
        self.assertEqual(self.client.get(self.url + "?version=edited").data, b"x = 1")
        with patch("codevisor.web.app.run_poc", lambda path, request: self.fail("run without a sandbox")):
            response = self.send("run", "x = 1")
        self.assertEqual((response.status_code, response.json["saved"]), (409, True))
        self.assertIn("No sandbox is open", response.json["message"])
        self.assertEqual(self.send("reset").json["script"], starter)

    def test_a_saved_script_is_only_for_its_finding(self):
        self.document["findings"] = {}
        self.send("save", "x = 1")
        self.assertNotEqual(area(self.page(f"/studio/wp/finding/{self.ids[1]}/poc/editor").xpath("//textarea")[0]),
                            "x = 1")

    def test_a_saved_script_stays_when_a_later_test_confirms(self):
        confirmed = self.document["findings"]
        self.document["findings"] = {}
        self.send("save", "x = 1")
        self.document["findings"] = confirmed
        page = self.editor()
        self.assertEqual(area(page.xpath("//textarea")[0]), "x = 1")
        self.assertIsNone(page.xpath("//*[@id='poc-outdated']")[0].get("hidden"))
        self.assertEqual(self.send("reset").json["script"], self.generated)

    def test_run_in_the_sandbox_of_a_test_that_did_not_confirm(self):
        self.confirm(result="not_reproduced")
        starter = self.shown()
        for script in (starter, "x = 1"):
            sent, fake = self.fake_run("finished", "done", 0)
            with fake:
                response = self.send("run", script)
            self.assertEqual((response.status_code, response.json["state"]), (200, "finished"))
            self.assertEqual(sent, [{"run_id": RUN, "plan": None, "values": {}, "account": None, "folder": "",
                                     "script": script}])
            self.assertIn("The script ended.", text(self.editor().xpath("//main")[0]))
        self.assertEqual(self.record.read_bytes(), b"unchanged")

    def test_run_in_the_project_sandbox(self):
        site = {"sandbox": {"state": "open", "url": URL, "path": "shop/", "logins": [], "run_id": "d" * 32},
                "environment": {"url_path": "shop"}}
        self.document["findings"] = {}
        with patch("codevisor.web.app.read_site", lambda folder: site):
            self.assertIn("Run uses the project sandbox.", text(self.editor().xpath("//main")[0]))
            sent, fake = self.fake_run()
            with fake:
                self.assertEqual(self.send("run", "x = 1").status_code, 200)
            self.assertEqual((sent[0]["run_id"], sent[0]["folder"]), ("d" * 32, "shop/"))
            self.confirm()  # the sandbox of the finding's own test goes first
            sent, fake = self.fake_run()
            with fake:
                self.assertEqual(self.send("run", "x = 1").status_code, 200)
            self.assertEqual(sent[0]["run_id"], RUN)
            with patch("codevisor.web.app.sandbox_running", lambda path, run_id: False):
                self.assertEqual(self.send("run", "x = 1").status_code, 409)

    def test_unknown_finding_has_no_editor(self):
        self.assertEqual(self.client.get("/studio/wp/finding/F0000000000000000/poc/editor").status_code, 404)
