"""The operator's own tests: storage, and the pages of Studio over a real revision (runs in the image)."""

import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from lxml import html

from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from codevisor.sandbox import operator_tests as ot
from codevisor.sandbox.poc_plan import SCRIPT_LIMIT, make_poc_result
from codevisor.sandbox.site_sandbox import SITE_NAME
from codevisor.web.app import app
from tests import test_site_studio as site
from tests.test_site_studio import OPEN, RUN, TOKEN

HOSTILE = "</textarea><script>alert(1)</script>"


class DetailTests(TestCase):
    def test_details(self):
        self.assertEqual(ot.test_details(" A bug ", "admin/users.php", "12"),
                         {"title": "A bug", "path": "admin/users.php", "line": 12})
        self.assertEqual(ot.test_details("A bug"), {"title": "A bug", "path": "", "line": None})
        for bad in (("",), ("x" * 121,), ("a\nb",), ("a", "/etc/passwd"), ("a", "../x.php"), ("a", "a//b"),
                    ("a", "a\\b"), ("a", "x" * 301), ("a", "", "0"), ("a", "", "x"), ("a", "", "12345678")):
            with self.assertRaises(ValueError):
                ot.test_details(*bad)

    def test_result_belongs_to_the_script(self):
        found = ot.test_result("vulnerable", " seen\r\ntwice ", "x = 1")
        self.assertEqual((found["note"], found["result_script"]), ("seen\ntwice", ot.script_digest("x = 1")))
        self.assertIsNone(ot.test_result("", "", "x = 1")["result_script"])
        with self.assertRaisesRegex(ValueError, "save your script"):
            ot.test_result("vulnerable", "", None)
        self.assertEqual(ot.test_result("", "a", None)["note"], "a")
        for bad in (("confirmed", ""), ("vulnerable", "x" * 2001), ("vulnerable", "a\x00b")):
            with self.assertRaises(ValueError):
                ot.test_result(*bad, "x = 1")

    def test_generated_script_has_the_page(self):
        names = {"__name__": "x"}
        exec(compile(ot.generated_script("T" + "0" * 16, ot.test_details("A", "admin/u.php", "3"), "shop"), "s", "exec"), names)
        self.assertEqual(names["REQUEST"], {"method": "GET", "path": "admin/u.php"})
        self.assertEqual(names["FINDING"]["source"], "source/shop/admin/u.php:3")
        exec(compile(ot.generated_script("T" + "0" * 16, ot.test_details('"""\n'.strip() + "'"), ""), "s", "exec"), names)
        self.assertEqual((names["REQUEST"]["path"], names["FINDING"]["source"]), ("", ""))


class OwnTestStudioTests(TestCase):
    session = site.SiteStudioTests.session
    revision = site.SiteStudioTests.revision
    shop = site.SiteStudioTests.shop
    plugin = site.SiteStudioTests.plugin
    post = site.SiteStudioTests.post

    def setUp(self):
        site.SiteStudioTests.setUp(self)
        self.folder = self.shop()

    def create(self, **data):
        response = self.post("/studio/shop/tests", **{"title": "Level change", "path": "index.php", "line": "3", **data})
        self.assertEqual(response.status_code, 303)
        return response.location

    def saved(self):
        return ot.read_tests(self.folder)

    def open_site(self):
        (self.folder / SITE_NAME).write_text(json.dumps({
            "schema": 1, "state": "open", "run_id": RUN, "reason": None, "detail": "", "sandbox": OPEN,
            "environment": {"php": "8.2", "url_path": "shop"}, "setup_log": "", "schema_report": None,
            "started": 1, "finished": 2, "updated": 2}))

    def send(self, url, action, script="", client=None):
        return (client or self.client).post(url + "/script", data={"action": action, "script": script},
                                            headers={"X-Codevisor-Request-Token": TOKEN})

    def page(self, url):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        return html.fromstring(response.data)

    def panel(self):
        return self.page("/studio/shop?view=findings").xpath("//*[@id='own-tests']")[0]

    def test_create_edit_result_and_delete(self):
        before = (self.folder / FINDINGS_NAME).read_bytes()
        self.assertIn("My tests", self.panel().text_content())
        url = self.create()
        page = self.page(url)
        starter = page.xpath("//textarea[@aria-label='Script']")[0].text_content().removeprefix("\n")
        compile(starter, "starter", "exec")
        self.assertIn("'path': 'index.php'", starter.replace('"', "'"))
        self.assertEqual(page.xpath("//*[@id='poc-editor']/@data-open"), ["false"])
        self.assertEqual(self.client.get(url + "/script").data, starter.encode())
        answer = self.send(url, "save", "x = 1\r\n").json
        self.assertEqual((answer["ok"], answer["edited"]), (True, True))
        self.assertEqual(self.client.get(url + "/script").data, b"x = 1\n")
        self.assertEqual(self.post(url, action="save", title="New name", path="", line="", result="vulnerable",
                                   note="seen").status_code, 303)
        text = self.panel().text_content()
        for part in ("New name", "Operator: Vulnerable", "Not run"):
            self.assertIn(part, text)
        self.assertNotIn("Script changed", text)
        self.send(url, "save", "x = 2")
        self.assertIn("Script changed", self.panel().text_content())
        self.assertIn("The script changed after you set this result.", self.page(url).text_content())
        self.assertEqual(self.send(url, "reset").json["script"].splitlines()[0], starter.splitlines()[0])
        self.assertIn("Script changed", self.panel().text_content())
        self.assertEqual(self.post(url, action="delete").status_code, 303)
        self.assertEqual(self.saved(), {})
        self.assertEqual(self.client.get(url).status_code, 404)
        self.assertEqual((self.folder / FINDINGS_NAME).read_bytes(), before)

    def test_the_list_and_the_editor_open_the_script_window(self):
        url = self.create()
        self.assertEqual(self.panel().xpath(".//button/@data-script-window"), [url])
        page = self.page(url)
        link = page.xpath("//a[@data-script-window]")[0]
        self.assertEqual(link.get("data-script-window"), url)
        self.assertIn("view=source", link.get("href"))
        self.assertIn("q=index.php", link.get("href"))
        self.assertEqual(self.client.get(link.get("href")).status_code, 200)
        self.assertEqual(page.xpath("//*[@id='poc-title']")[0].text_content(), "Level change")
        self.assertIn("Start sandbox", page.xpath("//*[@id='poc-sandbox']")[0].text_content())

    def test_run_uses_the_project_sandbox(self):
        url, sent = self.create(), []
        with patch("codevisor.web.app.run_poc", lambda path, request: self.fail("run without a sandbox")):
            response = self.send(url, "run", "x = 1")
        self.assertEqual((response.status_code, response.json["saved"]), (409, True))
        self.assertIn("Start sandbox", response.json["message"])
        self.open_site()

        def run(path, request):
            sent.append(request)
            return make_poc_result(RUN, "finished", "level changed", "a" * 64, 1200, 0)
        with patch("codevisor.web.app.run_poc", run):
            answer = self.send(url, "run", "x = 1").json
        self.assertEqual((answer["ok"], answer["output"], answer["exit_code"]), (True, "level changed", 0))
        self.assertEqual(sent, [{"run_id": RUN, "plan": None, "values": {}, "account": None, "folder": "shop/",
                                 "script": "x = 1"}])
        test = next(iter(self.saved().values()))
        self.assertEqual((test["check"]["output"], test["result"]), ("level changed", ""))
        self.assertIn("Last run", self.panel().text_content())
        self.assertIn("No result yet", self.panel().text_content())

    def test_refused_input_saves_nothing(self):
        for data in ({"title": ""}, {"title": "a", "path": "../x"}, {"title": "a", "line": "x"}):
            self.assertEqual(self.post("/studio/shop/tests", **data).status_code, 409)
        self.assertEqual(self.saved(), {})
        url = self.create()
        before = self.saved()
        for data in ({"result": "confirmed"}, {"note": "x" * 2001}, {"title": " "}):
            self.assertEqual(self.post(url, **{"action": "save", "title": "a", **data}).status_code, 409)
        self.assertEqual(self.post(url, action="other").status_code, 400)
        self.assertEqual(self.send(url, "other").status_code, 400)
        self.assertEqual(self.send(url, "save", "x" * (SCRIPT_LIMIT + 1)).status_code, 413)
        self.assertEqual(self.saved(), before)
        for name in ("T" + "0" * 16, "F" + "0" * 16, "T1"):
            self.assertEqual(self.client.get("/studio/shop/tests/" + name).status_code, 404)

    def test_owner_token_and_project_type(self):
        url = self.create()
        other = self.session("someone-else")
        self.assertEqual(other.get(url).status_code, 403)
        self.assertEqual(other.get(url + "/script").status_code, 403)
        self.assertEqual(self.send(url, "save", "x = 1", client=other).status_code, 403)
        self.assertEqual(other.post(url, data={"request_token": TOKEN, "action": "delete"}).status_code, 403)
        self.assertEqual(self.client.post(url, data={"action": "delete"}).status_code, 403)
        self.assertEqual(self.client.post("/studio/shop/tests", data={"title": "a"}).status_code, 403)
        self.assertEqual(len(self.saved()), 1)
        self.plugin()
        self.assertEqual(self.post("/studio/plug/tests", title="a").status_code, 409)
        self.assertEqual(self.page("/studio/plug?view=findings").xpath("//*[@id='own-tests']"), [])

    def test_hostile_text_stays_text(self):
        url = self.create(title=HOSTILE[:100])
        self.send(url, "save", HOSTILE)
        self.post(url, action="save", title=HOSTILE[:100], result="unclear", note=HOSTILE)
        for page in (self.page(url), self.panel()):
            self.assertEqual(page.xpath("//script[contains(text(),'alert')]"), [])
        self.assertEqual(self.page(url).xpath("//textarea[@name='note']")[0].text_content().removeprefix("\n"), HOSTILE)

    def test_limits_and_broken_files(self):
        with patch("codevisor.sandbox.operator_tests.MAX_TESTS", 1):
            self.create()
            self.assertEqual(self.post("/studio/shop/tests", title="b").status_code, 409)
        path = self.folder / ot.TESTS_NAME
        for bad in (b"{", b"[]", b'{"schema":1,"tests":[]}', b'{"schema":1,"tests":{"T1":{},"x":1}}'):
            path.write_bytes(bad)
            self.assertEqual(self.saved(), {})
            self.assertIn("New test", self.panel().text_content())
        with patch("codevisor.sandbox.operator_tests.TESTS_FILE_LIMIT", 10):
            self.assertEqual(self.post("/studio/shop/tests", title="b").status_code, 409)
