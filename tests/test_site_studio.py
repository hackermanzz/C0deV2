"""Studio project type, settings and the standalone sandbox panel, over real revisions."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock, patch
from zipfile import ZipFile

from lxml import html

from codevisor.pipeline import backend
from codevisor.sandbox import confirm_protocol
from codevisor.sandbox import site_sandbox
from codevisor.sandbox.site_sandbox import PROJECT_NAME, SITE_NAME, read_record
from codevisor.web.app import PROJECT_FORM_LIMIT, app
from tests.test_finding_triage import PLUGIN

TOKEN = "t" * 64
PASSWORD = "Recognisable-Pass-123"
STANDALONE = {
    "shop/index.php": '<?php\n$con = mysqli_connect("localhost", "shopuser", "%s", "shop");\n'
                      '$id = $_GET["id"];\nmysqli_query($con, "SELECT * FROM items WHERE id=" . $id);\n'
                      'echo $_GET["name"];\n' % PASSWORD,
    "shop/database.sql": "CREATE TABLE items (id int, name text);\n",
}
HEADED = PLUGIN.replace("<?php", "<?php\n/* Plugin Name: Hello Plugin */", 1)
RUN = "0123456789abcdef0123456789abcdef"
URL = "http://cvm-01234567.localhost:40123/"
OPEN = {"state": "open", "url": URL, "logins": [], "path": "shop/", "run_id": RUN}
SUPPLIED = {"database": "supplied", "additions": [], "guessed_type": False}
PAGE_SPEC = {"template": "script_page", "method": "GET", "role": "anonymous", "conditions": [], "login": None,
             "params": [{"name": "id", "value": "{{MARKER_VALUE}}", "location": "query"}],
             "oracle": {"kind": "query_accepted", "statement": None}, "fixtures": [],
             "rationale": "Sends the id field.",
             "manual": {"setup": [], "steps": ["Open {{SITE_URL}}index.php?id={{MARKER}}"],
                        "vulnerable_if": "The database accepts it.", "safe_if": "The database refuses it."}}
PAGE_ENVIRONMENT = {"php": "8.2", "mariadb": "11.4", "url_path": "", "php_source": "sql file", "sql_mode": "",
                    "sql_server": None, "sql_file": "shop/database.sql"}


def at(path="shop/index.php", line=4):
    return {"path": path, "line": line}


def report(**fields):
    value = {"complete": True, "reason": "", "repaired": False, "checked": 7, "not_checked": 2, "additions": [],
             "problems": [], "broken": [], **fields}
    return confirm_protocol.validate_schema_report(value)


ADDITIONS = [{"table": "orders", "column": None, "at": [at(line=10)]},
             {"table": "orders", "column": "total", "at": [at(line=11)]},
             {"table": "items", "column": "bcity", "at": [at("shop/checkout.php", 12), at(line=13)]},
             {"table": "orders", "column": "note", "at": [at(line=14)]}]


class SiteStudioTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        self.owner = "site-owner"
        self.client = self.session(self.owner)
        self.state = {"active": False, "helper": True, "running": True}
        self.asked = []
        self.selection = MagicMock(return_value=[])
        for target, new in (("codevisor.web.app.site_active", lambda connection, name: self.state["active"]),
                            ("codevisor.web.app.confirmation_active", lambda connection, name: False),
                            ("codevisor.web.app.helper_connected", lambda socket_path=None: self.state["helper"]),
                            ("codevisor.web.app.claude_connected", lambda: []),
                            ("codevisor.web.app.select_candidates", self.selection),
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

    def revision(self, name, files):
        folder = self.root / name
        folder.mkdir()
        with ZipFile(folder / "upload.zip", "w") as bundle:
            for member, content in files.items():
                bundle.writestr(member, content)
        backend.resubmit_file(str(folder / "upload.zip"), owner=self.owner, review_provider="off",
                              render_mode="studio")
        return folder

    def shop(self):
        return self.revision("shop", STANDALONE)

    def plugin(self):
        return self.revision("plug", {"plugin.php": HEADED})

    def post(self, url, **data):
        return self.client.post(url, data={"request_token": TOKEN, **data})

    def page(self, name, query=""):
        response = self.client.get(f"/studio/{name}?view=findings{query}")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(PASSWORD.encode(), response.data)
        return html.fromstring(response.data)

    def panel(self, name):
        return self.page(name).xpath("//*[@id='site-sandbox']")[0]

    def settings(self, name):
        return self.page(name).xpath("//dialog[@id='site-settings']")[0]

    def issues(self, panel):
        """The Issues sidebar of the page of this panel. It and every part of it are closed at first."""
        box = panel.xpath("//dialog[@id='site-issues']")[0]
        self.assertFalse(box.xpath("descendant-or-self::*[@open]"))
        return box

    def text(self, element):
        return " ".join(element.text_content().split())

    def start_button(self, name):
        buttons = self.panel(name).xpath(".//form[@class='site-start']//button")
        return buttons[0] if buttons else None

    def write_site(self, folder, **fields):
        site = {"schema": 1, "state": "open", "run_id": RUN, "reason": None, "detail": "", "sandbox": None,
                "environment": None, "setup_log": "", "started": 0, "finished": 0, "updated": 0, **fields}
        (folder / SITE_NAME).write_text(json.dumps(site))

    def saved(self, folder):
        return (folder / PROJECT_NAME).read_bytes()

    def test_plugin_revision_has_one_line_and_no_start_button(self):
        self.plugin()
        panel = self.panel("plug")
        self.assertEqual(self.text(panel), "Project type: WordPress plugin Project settings")
        self.assertIn("No issues.", self.text(self.issues(panel)))
        settings = self.settings("plug")
        self.assertIsNone(settings.get("open"))
        self.assertNotIn("chosen by you", self.text(panel))
        self.assertIsNone(self.start_button("plug"))
        self.assertFalse(settings.xpath(".//input[@name='db_host']"))
        self.assertIsNone(settings.xpath(".//option[@value='wordpress_plugin']")[0].get("disabled"))

    def test_standalone_revision_shows_the_plan_and_a_start_button(self):
        self.shop()
        panel = self.panel("shop")
        settings = self.settings("shop")
        for expected in ("Project type: Standalone app", "Start sandbox"):
            self.assertIn(expected, self.text(panel))
        self.assertFalse(panel.xpath(".//details"))
        self.assertFalse(panel.xpath(".//input[@name='db_host']"))
        self.assertIsNone(settings.get("open"))
        text = self.text(settings)
        for expected in ("shop/index.php", "Database name", "shopuser", "password: from the source",
                         "shop/database.sql", "Connection settings", "Login steps"):
            self.assertIn(expected, text)
        # The forms stay apart: one saves the settings, one starts the sandbox.
        self.assertEqual(len(settings.xpath(".//form")), 1)
        self.assertEqual(settings.xpath(".//option[@value='wordpress_plugin']")[0].get("disabled"), "disabled")
        field = settings.xpath(".//input[@name='db_password']")[0]
        self.assertEqual((field.get("type"), field.get("value")), ("password", None))
        self.assertNotIn("disabled", self.start_button("shop").attrib)
        versions = panel.xpath(".//form[@class='site-start']//option/@value")
        self.assertEqual(versions, ["", *confirm_protocol.PHP_CHOICES])

    def test_start_button_is_disabled_with_a_reason(self):
        self.shop()
        for key, value, reason in (("helper", False, "Docker sandbox service"),
                                   ("active", True, "already queued or running")):
            self.state.update(active=False, helper=True)
            self.state[key] = value
            self.assertIn("disabled", self.start_button("shop").attrib)
            self.assertIn(reason, self.text(self.panel("shop")))
        self.state.update(active=False, helper=True)
        with patch("codevisor.web.app.site_plan", return_value=(None, ["Choose the SQL file."])):
            self.assertIn("disabled", self.start_button("shop").attrib)
            panel = self.panel("shop")
            self.assertEqual(self.issues(panel).xpath(".//ul[@class='site-problems']/li/text()"), ["Choose the SQL file."])
            self.assertIn("Solve the problems listed under Issues first.", self.text(panel))
            self.assertEqual(self.issue_count(panel), "1")

    def test_only_a_valid_choice_of_the_owner_is_saved(self):
        folder = self.plugin()
        url = "/studio/plug/project"
        before = self.saved(folder)
        self.assertEqual(self.client.post(url, data={"choice": "standalone"}).status_code, 403)
        other = self.session("someone-else")
        self.assertEqual(other.post(url, data={"choice": "standalone", "request_token": TOKEN}).status_code, 403)
        self.assertEqual(self.post(url, choice="laravel").status_code, 400)
        self.assertEqual(self.post(url).status_code, 400)
        self.assertEqual(self.saved(folder), before)
        response = self.post(url, choice="standalone")
        self.assertEqual(response.status_code, 303)
        self.assertIn("view=findings", response.headers["Location"])
        self.assertTrue(response.headers["Location"].endswith("#site-sandbox"))
        self.assertEqual(read_record(folder)["choice"], "standalone")
        self.assertIn("(chosen by you)", self.text(self.panel("plug")))

    def test_plugin_choice_without_a_header_is_refused(self):
        folder = self.shop()
        before = self.saved(folder)
        response = self.post("/studio/shop/project", choice="wordpress_plugin")
        self.assertEqual(response.status_code, 409)
        self.assertIn(b"plugin header", response.data)
        self.assertEqual(self.saved(folder), before)

    def test_settings_keep_the_password_until_the_owner_changes_it(self):
        folder = self.shop()
        url = "/studio/shop/project"
        fields = {"choice": "standalone", "db_host": "localhost", "db_port": "3306", "db_user": "other",
                  "db_name": "shop", "db_password": "", "sql_file": ""}
        self.assertEqual(self.post(url, **fields).status_code, 303)
        settings = read_record(folder)["settings"]
        self.assertEqual(settings["database"], {"host": "localhost", "port": 3306, "user": "other",
                                                "password": PASSWORD, "name": "shop"})
        self.assertEqual(settings["sql_file"], "")
        self.assertIn("password: from the source", self.text(self.settings("shop")))
        self.assertIn("none, an empty database", self.text(self.settings("shop")))
        self.post(url, **{**fields, "db_password": "Another-Secret-9"})
        self.assertEqual(read_record(folder)["settings"]["database"]["password"], "Another-Secret-9")
        page = self.client.get("/studio/shop?view=findings").data
        self.assertNotIn(b"Another-Secret-9", page)
        self.assertIn(b"password: set by you", page)
        self.post(url, **{**fields, "db_password_empty": "1"})
        self.assertEqual(read_record(folder)["settings"]["database"]["password"], "")

    def test_bad_settings_are_refused(self):
        folder = self.shop()
        before = self.saved(folder)
        for data in ({"db_port": "http", "db_user": "u", "db_name": "shop"}, {"db_port": "3306", "db_user": "u"}, {"sql_file": "other.sql"}):
            self.assertEqual(self.post("/studio/shop/project", choice="standalone", **data).status_code, 409, data)
        self.assertEqual(self.saved(folder), before)

    def test_setup_files_are_saved_shown_and_removed(self):
        folder = self.shop()
        text = '<?php // </textarea><b id="x">\r\n$a = 1;\r\n'
        send = lambda **data: self.post("/studio/shop/project", choice="standalone", **data)
        self.assertEqual(send(setup_path_0=" inc/config.php ", setup_text_0=text, setup_path_1="",
                              setup_text_1="left out").status_code, 303)
        saved = [{"path": "inc/config.php", "text": text.replace("\r\n", "\n")}]
        self.assertEqual(read_record(folder)["settings"]["setup_files"], saved)
        page = self.page("shop")
        boxes = page.xpath("//fieldset[@class='site-login-step site-setup-file']")
        self.assertEqual([box.xpath(".//input")[0].get("value") for box in boxes], ["inc/config.php", ""])
        self.assertEqual(boxes[0].xpath(".//textarea")[0].text_content().removeprefix("\n"), saved[0]["text"])
        self.assertEqual(page.xpath("//b[@id='x']"), [])
        # A request without these fields keeps the files.
        self.assertEqual(send().status_code, 303)
        self.assertEqual(read_record(folder)["settings"]["setup_files"], saved)
        self.assertEqual(send(setup_path_0="../x.php", setup_text_0="a").status_code, 409)
        self.assertEqual(send(setup_path_0="", setup_text_0="").status_code, 303)
        self.assertNotIn("setup_files", read_record(folder)["settings"])

    def test_default_host_and_port_alone_are_not_settings(self):
        folder = self.shop()
        self.assertEqual(self.post("/studio/shop/project", choice="automatic", db_host="localhost",
                                   db_port="3306").status_code, 303)
        self.assertNotIn("database", read_record(folder)["settings"])

    def test_revision_without_a_saved_type_is_detected(self):
        folder = self.shop()
        (folder / PROJECT_NAME).unlink()
        self.assertIn("Project type: Standalone app", self.text(self.panel("shop")))
        self.assertEqual(read_record(folder)["detected"]["type"], "standalone")

    def test_missing_upload_keeps_the_page(self):
        folder = self.shop()
        (folder / PROJECT_NAME).unlink()
        (folder / "upload.zip").unlink()
        self.assertIn("The project type is not known", self.text(self.panel("shop")))
        with patch("codevisor.web.app.project_for", side_effect=RuntimeError("boom")):
            self.assertIn("The project type is not known", self.text(self.panel("shop")))
        response = self.post("/studio/shop/site/start")
        self.assertEqual(response.status_code, 409)

    def test_start_enqueues_and_refusals_do_not(self):
        self.shop()
        url = "/studio/shop/site/start"
        with patch("codevisor.web.app.enqueue_site", return_value=True) as queue:
            self.assertEqual(self.client.post(url).status_code, 403)
            self.assertEqual(self.session("someone-else").post(url, data={"request_token": TOKEN}).status_code, 403)
            self.assertEqual(self.post(url, php="5.6").status_code, 400)
            self.state["helper"] = False
            self.assertEqual(self.post(url).status_code, 409)
            self.state.update(helper=True, active=True)
            self.assertEqual(self.post(url).status_code, 409)
            self.state["active"] = False
            with patch("codevisor.web.app.site_plan", return_value=(None, ["No SQL file is chosen."])):
                response = self.post(url)
                self.assertEqual(response.status_code, 409)
                self.assertIn(b"No SQL file is chosen.", response.data)
            queue.assert_not_called()
            response = self.post(url, php="7.4")
            self.assertEqual(response.status_code, 303)
            self.assertTrue(response.headers["Location"].endswith("#site-sandbox"))
            self.assertEqual(queue.call_args.args[1:], (self.owner, "7.4"))
            self.post(url, php="")
            self.assertIsNone(queue.call_args.args[2])
            queue.return_value = False
            self.assertEqual(self.post(url).status_code, 409)

    def test_start_is_refused_for_a_plugin(self):
        self.plugin()
        with patch("codevisor.web.app.enqueue_site", return_value=True) as queue:
            self.assertEqual(self.post("/studio/plug/site/start").status_code, 409)
            queue.assert_not_called()

    def test_queued_running_and_interrupted_states_with_status_polling(self):
        folder = self.shop()
        url = "/studio/shop/site/status"
        self.assertEqual(self.client.get(url).json["state"], "none")
        self.assertFalse(self.panel("shop").xpath(".//*[@data-confirm-status]"))
        self.state["active"] = True
        self.assertIn("start is queued", self.text(self.panel("shop")))
        queued = self.client.get(url).json
        marker = self.panel("shop").xpath(".//*[@data-confirm-status]")[0]
        self.assertTrue(marker.get("data-confirm-status").endswith(url))
        self.assertEqual(marker.get("data-signature"), queued["signature"])
        self.write_site(folder, state="running", updated=10**12)
        self.assertIn("sandbox is starting", self.text(self.panel("shop")))
        self.assertNotEqual(self.client.get(url).json["signature"], queued["signature"])
        self.state["active"] = False
        self.assertEqual(self.client.get(url).json["state"], "interrupted")
        self.assertIn("start was interrupted", self.text(self.panel("shop")))
        self.assertEqual(self.session("someone-else").get(url).status_code, 403)

    def test_failed_start_shows_the_reason_and_the_setup_log(self):
        folder = self.shop()
        self.write_site(folder, state="failed", reason="sql_import_failed", detail="ERROR 1064 at line 3",
                        setup_log="importing database.sql")
        panel = self.panel("shop")
        text = self.text(panel)
        self.assertIn("The database did not import the SQL file.", text)
        self.assertNotIn("ERROR 1064", text)
        self.assertEqual(self.issue_count(panel), "1")
        self.assertIn("ERROR 1064 at line 3", self.text(self.issues(panel)))
        self.assertTrue(self.issues(panel).xpath(".//details[summary[text()='Sandbox setup log']]"))
        self.assertFalse(panel.xpath(".//a[text()='Open site']"))

    def test_every_start_reason_has_a_sentence(self):
        from codevisor.web.studio import SITE_START_TEXT
        self.assertEqual(set(SITE_START_TEXT), set(confirm_protocol.START_REASONS))

    def test_open_sandbox_has_no_wordpress_links(self):
        folder = self.shop()
        self.write_site(folder, sandbox=OPEN, environment={"php": "8.2", "mariadb": "11.4", "sql_mode": "",
                                                           "sql_file": "shop/database.sql"})
        panel = self.panel("shop")
        self.assertEqual(panel.xpath(".//a[text()='Open site']/@href"), [URL + "shop/"])
        text = self.text(panel)
        for expected in ("Sandbox open on this computer", "A new start ends the open sandbox first."):
            self.assertIn(expected, text)
        box = panel.xpath(".//div[contains(@class,'confirm-sandbox-open')]")[0]
        self.assertEqual(dict(zip(box.xpath(".//dt/text()"), box.xpath(".//dd/text()"))),
                         {"PHP": "8.2", "MariaDB": "11.4", "SQL mode": "empty", "SQL file": "shop/database.sql"})
        self.assertNotIn("wp-admin", text)
        self.assertNotIn("WordPress site", text)
        self.assertFalse(panel.xpath(".//a[contains(@href,'wp-')]"))
        self.assertTrue(panel.xpath(".//form[contains(@action,'/site/query-log')]"))
        self.assertTrue(panel.xpath(".//form[contains(@action,'/site/end')]"))

    def test_a_failed_new_start_keeps_the_open_sandbox(self):
        folder = self.shop()
        self.write_site(folder, state="failed", reason="timeout", sandbox=OPEN)
        panel = self.panel("shop")
        self.assertIn("took too long", self.text(panel))
        self.assertTrue(panel.xpath(".//a[text()='Open site']"))
        self.post("/studio/shop/project", choice="automatic")
        self.assertTrue(self.panel("shop").xpath(".//a[text()='Open site']"))

    def test_end_closes_the_sandbox_and_shows_it_ended(self):
        folder = self.shop()
        url = "/studio/shop/site/end"
        self.assertEqual(self.post(url).status_code, 409)
        self.write_site(folder, sandbox=OPEN)
        with patch("codevisor.web.app.close_sandbox", return_value="unavailable") as close:
            self.assertEqual(self.client.post(url).status_code, 403)
            self.assertEqual(self.session("someone-else").post(url, data={"request_token": TOKEN}).status_code, 403)
            close.assert_not_called()
            self.assertEqual(self.post(url).status_code, 409)
            close.return_value = "closed"
            response = self.post(url)
            self.assertEqual(response.status_code, 303)
            self.assertEqual(close.call_args.args[1], RUN)
            panel = self.panel("shop")
            self.assertIn("The sandbox was ended and removed.", self.text(panel))
            self.assertFalse(panel.xpath(".//a[text()='Open site']"))
            close.reset_mock()
            self.assertEqual(self.post(url).status_code, 303)
            close.assert_not_called()

    def test_save_database_and_use_the_supplied_one_again(self):
        folder, url = self.shop(), "/studio/shop/site/database"
        target = "codevisor.web.app.save_database"
        with patch(target, lambda *args: self.fail("saved without an open sandbox")):
            self.assertEqual(self.post(url, action="save").status_code, 409)
        self.write_site(folder, sandbox=OPEN, environment={"php": "8.2", "saved_database": "a" * 64},
                        schema_report=report())
        panel = self.panel("shop")
        self.assertIn("Save database", self.text(panel))
        self.assertIn("Databasesaved by you", self.text(panel))
        answer = {"saved": {"sha256": "b" * 64, "bytes": 5000}, "detail": ""}
        with patch(target, return_value=answer) as save:
            self.assertEqual(self.client.post(url, data={"action": "save"}).status_code, 403)
            self.assertEqual(self.session("someone-else").post(
                url, data={"request_token": TOKEN, "action": "save"}).status_code, 403)
            self.assertEqual(self.post(url, action="other").status_code, 400)
            save.assert_not_called()
            self.assertEqual(self.post(url, action="save").status_code, 303)
        self.assertEqual(save.call_args.args[1:3], (RUN, "shop"))
        self.assertEqual(save.call_args.args[3], {"host": "localhost", "port": 3306, "user": "shopuser",
                                                  "password": PASSWORD, "name": "shop"})
        self.assertEqual(read_record(folder)["settings"]["saved_database"]["sha256"], "b" * 64)
        before = self.saved(folder)
        for refused, status in (("busy", 409), ("unavailable", 409), ("failed", 503),
                                ({"saved": None, "detail": "The database has no table."}, 409)):
            with patch(target, return_value=refused):
                self.assertEqual(self.post(url, action="save").status_code, status)
        self.assertEqual(self.saved(folder), before)
        self.assertIn("Your saved database", self.text(self.panel("shop")))
        self.write_site(folder, sandbox=OPEN, environment={"saved_database": "b" * 64},
                        schema_report=report(additions=ADDITIONS))
        panel = self.panel("shop")
        self.assertIn("As saved by you", self.text(panel))
        self.assertIn("Database as saved by you. The code uses", self.text(self.issues(panel)))
        # The settings form does not remove it.
        self.post("/studio/shop/project", choice="standalone", login_path_0="")
        self.assertIn("saved_database", read_record(folder)["settings"])
        self.assertEqual(self.post(url, action="supplied").status_code, 303)
        self.assertNotIn("Your saved database", self.text(self.panel("shop")))

    def test_stopped_sandbox_has_no_links_and_keeps_end(self):
        folder = self.shop()
        self.write_site(folder, sandbox=OPEN, environment={"php": "8.2"})
        self.state["running"] = False
        panel = self.panel("shop")
        self.assertEqual(self.asked, [RUN])
        text = self.text(panel)
        for expected in ("Sandbox stopped", "The containers of this sandbox are stopped, so its site cannot be opened. "
                         "Press End to remove it.", "A new start ends the stopped sandbox first."):
            self.assertIn(expected, text)
        for absent in ("Sandbox open", "Query log", URL):
            self.assertNotIn(absent, text)
        self.assertFalse(panel.xpath(".//a[text()='Open site']"))
        self.assertFalse(panel.xpath(".//form[contains(@action,'/site/query-log')]"))
        self.assertFalse(panel.xpath(".//div[contains(@class,'confirm-sandbox')]//dl"))
        self.assertTrue(panel.xpath(".//form[contains(@action,'/site/end')]//button"))
        with patch("codevisor.web.app.close_sandbox", return_value="closed") as close:
            self.assertEqual(self.post("/studio/shop/site/end").status_code, 303)
            self.assertEqual(close.call_args.args[1], RUN)
        self.asked.clear()
        text = self.text(self.panel("shop"))
        self.assertIn("The sandbox was ended and removed.", text)
        self.assertNotIn("Sandbox stopped", text)
        self.assertEqual(self.asked, [])

    def test_unknown_state_shows_the_sandbox_as_open(self):
        folder = self.shop()
        self.write_site(folder, sandbox=OPEN)
        for running in (True, None):
            self.state["running"] = running
            panel = self.panel("shop")
            self.assertIn("Sandbox open on this computer", self.text(panel))
            self.assertNotIn("Sandbox stopped", self.text(panel))
            self.assertTrue(panel.xpath(".//a[text()='Open site']"))

    def test_no_state_question_without_an_open_sandbox(self):
        folder = self.shop()
        self.panel("shop")
        self.write_site(folder, state="failed", reason="timeout")
        self.panel("shop")
        self.assertEqual(self.asked, [])

    def test_query_log_of_the_site(self):
        folder = self.shop()
        url = "/studio/shop/site/query-log"
        self.assertEqual(self.client.get(url).status_code, 409)
        self.write_site(folder, sandbox=OPEN)
        log = {"log": "SELECT 1", "matched": 1, "shown": 1}
        with patch("codevisor.web.app.read_query_log", return_value=("ok", log)) as read:
            response = self.client.get(url + "?q=%20SELECT%20%20")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.mimetype, "text/plain")
            self.assertIn(b"cvm-01234567", response.data)
            self.assertEqual(read.call_args.args[1:], (RUN, "SELECT"))
            self.assertEqual(self.session("someone-else").get(url).status_code, 403)
            read.return_value = ("missing", None)
            self.assertIn(b"for this revision is no longer running", self.client.get(url).data)

    def test_finding_sandbox_of_a_standalone_application_has_no_wordpress_links(self):
        from codevisor.web.studio import confirm_sandbox_view
        view = confirm_sandbox_view({"sandbox": OPEN}, set())
        self.assertEqual(view, {"state": "open", "url": URL + "shop/", "admin": None, "login": None, "logins": []})
        self.assertIsNone(confirm_sandbox_view({"sandbox": {**OPEN, "path": "../"}}, set()))
        self.assertIsNone(confirm_sandbox_view({"sandbox": {**OPEN, "path": "../"}}, set(), False))
        self.assertEqual(confirm_sandbox_view({"sandbox": OPEN}, set(), False), {"state": "stopped"})
        self.assertEqual(confirm_sandbox_view({"sandbox": OPEN}, set(), None), view)
        self.assertEqual(confirm_sandbox_view({"sandbox": OPEN}, {RUN}, False), {"state": "ended"})
        not_kept = {"sandbox": {"state": "not_kept", "reason": "no room"}}
        self.assertEqual(confirm_sandbox_view(not_kept, set(), False), {"state": "not_kept", "reason": "no room"})
        folder = self.plugin()
        report = json.loads((folder / ".findings.json").read_bytes())
        ident = report["findings"][0]["id"]
        record = {"state": "done", "result": "not_reproduced", "reason": "oracle_silent", "sandbox": OPEN}
        document = {"schema": 1, "findings": {ident: record}, "job": {}}
        with patch("codevisor.web.app.read_confirmation", lambda folder, ids=None: document):
            page = self.page("plug", f"&finding={ident}")
        box = page.xpath("//div[contains(@class,'confirm-sandbox ')]")[0]
        self.assertEqual(box.xpath(".//p[@class='sandbox-links']/a/text()"), ["Open site"])
        self.assertNotIn("WordPress site", self.text(box))
        self.assertNotIn("Test accounts", self.text(box))

    def with_report(self, value):
        """read_site with a schema report, as the sandbox job saves it."""
        def read(folder):
            site = site_sandbox.read_site(folder)
            if site is None:
                return None
            if site["state"] == "open" and value["repaired"]:
                site["sandbox"]["repaired"] = True
            return {**site, "schema_report": value}

        patcher = patch("codevisor.web.app.read_site", read)
        patcher.start()
        self.addCleanup(patcher.stop)

    def schema_panel(self, value, **site):
        folder = self.shop()
        self.write_site(folder, **{"sandbox": OPEN, "environment": {"php": "8.2"}, **site})
        self.with_report(value)
        return self.panel("shop")

    def rows(self, panel):
        box = panel.xpath(".//div[contains(@class,'confirm-sandbox-open')]")[0]
        return dict(zip(box.xpath(".//dt/text()"), box.xpath(".//dd/text()")))

    def schema_box(self, panel):
        found = self.issues(panel).xpath(".//section[@class='site-schema']")
        return found[0] if found else None

    def issue_count(self, panel):
        return self.text(panel.xpath(".//button[@id='site-issues-button']/span[contains(@class,'chip')]")[0])

    def repair_options(self, panel):
        return panel.xpath(".//form[@class='site-start']//select[@name='repair']/option/@value")

    def test_complete_schema_without_differences(self):
        panel = self.schema_panel(report())
        box = self.schema_box(panel)
        self.assertEqual(self.text(panel.xpath(".//button[@id='site-issues-button']")[0]),
                         "Database check no issues found")
        text = self.text(box)
        self.assertIn("The database has every table and column that the checked statements use.", text)
        self.assertIn("Statements checked: 7. Statements not checked: 2.", text)
        for absent in ("Missing", "Repaired", "not complete", "do not work", "could not settle"):
            self.assertNotIn(absent, text)
        self.assertEqual(self.rows(panel)["Database"], "as supplied")
        self.assertEqual(self.repair_options(panel), [])
        self.assertFalse(panel.xpath(".//*[contains(@class,'site-repaired')]"))

    def test_additions_are_grouped_by_table(self):
        panel = self.schema_panel(report(additions=ADDITIONS))
        box = self.schema_box(panel)
        self.assertEqual(self.issue_count(panel), "4")
        self.assertIn("Database as supplied. The code uses 1 table and 3 columns that the database does not have.",
                      self.text(box))
        # The page itself shows only the count.
        self.assertNotIn("orders", self.text(panel))
        orders, items = box.xpath("./div/details[@class='site-table']")
        self.assertEqual(self.text(orders.xpath("./summary")[0]), "orders total, note missing table")
        self.assertEqual([self.text(li) for li in orders.xpath("./ul/li")],
                         ["Table with an id key shop/index.php:10", "Column total shop/index.php:11", "Column note shop/index.php:14"])
        self.assertEqual(self.text(items.xpath("./summary")[0]), "items bcity missing column")
        self.assertEqual([self.text(li) for li in items.xpath("./ul/li")],
                         ["Column bcity shop/checkout.php:12 shop/index.php:13"])
        self.assertEqual(self.repair_options(panel), ["", "1"])
        self.assertEqual(self.rows(panel)["Database"], "as supplied")
        self.assertNotIn("repaired, not as supplied", self.text(panel))

    def test_repaired_database_is_never_hidden(self):
        panel = self.schema_panel(report(additions=ADDITIONS, repaired=True))
        self.assertIn("Repaired database. The sandbox added 1 table and 3 columns that the supplied database does "
                      "not have. The types are guesses (nullable text).", self.text(self.schema_box(panel)))
        self.assertNotIn("Database as supplied", self.text(panel))
        self.assertEqual(self.rows(panel)["Database"], "repaired: 4 additions")
        line = panel.xpath(".//div[contains(@class,'confirm-sandbox-open')]/p[contains(@class,'site-repaired')]")[0]
        self.assertEqual(self.text(line), "Database: repaired, not as supplied")

    def test_incomplete_check_shows_the_reason_and_claims_nothing(self):
        panel = self.schema_panel(report(complete=False, reason="The check stopped at its limit."))
        text = self.text(self.schema_box(panel))
        self.assertEqual(self.issue_count(panel), "not complete")
        self.assertIn("The check is not complete: The check stopped at its limit.", text)
        self.assertIn("The check found no missing table or column, but it is not complete.", text)
        self.assertNotIn("has every table", text)

    def test_no_checked_statement_claims_nothing(self):
        panel = self.schema_panel(report(checked=0))
        self.assertEqual(self.issue_count(panel), "nothing to check")
        text = self.text(self.schema_box(panel))
        self.assertIn("The check found no statement to compare with the database.", text)
        self.assertNotIn("has every table", text)

    def test_broken_statements_and_problems(self):
        panel = self.schema_panel(report(additions=ADDITIONS[:1], repaired=True, broken=[at(line=21)],
                                         problems=[{**at(line=22), "reason": "syntax error"}]))
        box = self.schema_box(panel)
        self.assertIn("These statements worked on the supplied database and do not work after the repair:",
                      self.text(box))
        self.assertEqual(box.xpath("./details[@class='site-broken']/ul/li/code/text()"), ["shop/index.php:21"])
        # A statement that the check could not settle is not an issue of the database.
        self.assertEqual(self.issue_count(panel), "2")
        problems = box.xpath("./details[@class='site-schema-problems']")[0]
        self.assertIn("shop/index.php:22 syntax error", self.text(problems))

    def test_old_record_has_no_schema_parts(self):
        folder = self.shop()
        self.write_site(folder, sandbox=OPEN, environment={"php": "8.2"})
        panel = self.panel("shop")
        self.assertIsNone(self.schema_box(panel))
        self.assertEqual(self.rows(panel), {"PHP": "8.2"})
        self.assertEqual(self.repair_options(panel), [])

    def test_invalid_report_is_not_shown(self):
        panel = self.schema_panel({**report(additions=ADDITIONS), "checked": -1})
        self.assertIsNone(self.schema_box(panel))
        self.assertNotIn("Database", self.rows(panel))
        self.assertEqual(self.repair_options(panel), [])

    def test_text_of_the_archive_is_escaped(self):
        path = "shop/<img src=x>.php"
        panel = self.schema_panel(report(complete=False, reason="<img src=r>",
                                         additions=[{"table": "t", "column": "c", "at": [at(path)]}],
                                         problems=[{**at(path), "reason": "<img src=p>"}], broken=[at(path)]))
        box = self.schema_box(panel)
        self.assertFalse(box.xpath(".//img"))
        for expected in (path + ":4", "<img src=r>", "<img src=p>"):
            self.assertIn(expected, self.text(box))

    def test_report_is_shown_after_a_failed_start_and_after_end(self):
        folder = self.shop()
        self.with_report(report(additions=ADDITIONS))
        for site in ({"state": "failed", "reason": "schema_repair_failed"},
                     {"state": "ended", "sandbox": None}):
            self.write_site(folder, **site)
            self.assertIsNotNone(self.schema_box(self.panel("shop")), site)
        self.state["running"] = False
        self.write_site(folder, sandbox=OPEN)
        self.assertIsNotNone(self.schema_box(self.panel("shop")))
        self.state["active"] = True
        self.write_site(folder, state="running", updated=10**12)
        self.assertIsNone(self.schema_box(self.panel("shop")))

    def test_failed_new_start_does_not_describe_the_earlier_sandbox(self):
        panel = self.schema_panel(report(additions=ADDITIONS, repaired=True), state="failed", reason="timeout")
        self.assertEqual(self.issue_count(panel), "5")
        self.assertNotIn("Database", self.rows(panel))
        self.assertNotIn("repaired, not as supplied", self.text(panel))

    def test_saved_record_shows_the_report_and_the_repaired_sandbox(self):
        folder = self.shop()
        sandbox = {"state": "open", "url": URL, "logins": [], "path": "", "run_id": RUN, "repaired": True}
        site = site_sandbox._site("open", run_id=RUN, sandbox=sandbox,
                                  schema_report=report(additions=ADDITIONS, repaired=True))
        self.assertTrue(site_sandbox._save_site(site_sandbox.RevisionStore(folder.parent), folder,
                                                 (folder / ".owner").read_text(encoding="utf-8").strip(), site))
        panel = self.panel("shop")
        self.assertIn("Repaired database.", self.text(self.schema_box(panel)))
        self.assertIn("repaired, not as supplied", self.text(panel))
        # The report of a later start that failed is gone, and the earlier sandbox is still repaired.
        self.write_site(folder, state="failed", reason="timeout", sandbox=sandbox)
        panel = self.panel("shop")
        self.assertIsNone(self.schema_box(panel))
        self.assertIn("repaired, not as supplied", self.text(panel))

    def test_repair_is_queued_only_when_chosen_and_possible(self):
        folder = self.shop()
        url = "/studio/shop/site/start"
        saved = {"value": None}

        def read(path):
            return {"state": "ended", "schema_report": saved["value"]}

        with patch("codevisor.web.app.read_site", read), \
                patch("codevisor.web.app.enqueue_site", return_value=True) as queue:
            for value in (None, report(), {**report(additions=ADDITIONS), "checked": -1}):
                saved["value"] = value
                response = self.post(url, repair="1")
                self.assertEqual(response.status_code, 409, value)
                self.assertIn(b"Start the application with the supplied database first.", response.data)
            saved["value"] = report(additions=ADDITIONS)
            for bad in ("0", "yes"):
                self.assertEqual(self.post(url, repair=bad).status_code, 400, bad)
            self.assertEqual(self.client.post(url, data={"repair": "1"}).status_code, 403)
            self.assertEqual(self.session("someone-else").post(
                url, data={"repair": "1", "request_token": TOKEN}).status_code, 403)
            queue.assert_not_called()
            self.assertEqual(self.post(url, repair="1").status_code, 303)
            self.assertIs(queue.call_args.kwargs["repair"], True)
            for data in ({}, {"repair": ""}):
                self.assertEqual(self.post(url, **data).status_code, 303)
                self.assertNotIn("repair", queue.call_args.kwargs)

    # Automatic tests of the pages of a standalone application.

    def findings(self, folder):
        """{end of the sink path: finding id} of the revision's report."""
        report_ = json.loads((folder / ".findings.json").read_bytes())
        return {(item["class"], item["sink"]["path"].split("/", 1)[1]): item["id"] for item in report_["findings"]}

    def app_revision(self):
        folder = self.revision("shop", {**STANDALONE,
                                        "shop/vendor/lib.php": "<?php\necho $_GET['v'];\n",
                                        "shop/helper.php": "<?php\nfunction show() { echo $_GET['z']; }\n"})
        ids = self.findings(folder)
        return folder, ids[("sqli", "shop/index.php")], ids

    def test_page_test_starts_without_a_provider(self):
        _, ident, _ = self.app_revision()
        form = self.page("shop", f"&finding={ident}").xpath("//form[@class='confirm-actions']")[0]
        button = form.xpath(".//button")[0]
        self.assertEqual(button.get("title"), "Builds the request from the code and runs it in a disposable offline "
                                              "sandbox on this computer.")
        self.assertNotIn("disabled", button.attrib)
        self.assertEqual(form.xpath(".//select[@name='php']")[0].get("title"),
                         "Auto: the PHP version of the SQL file, or the default.")
        with patch("codevisor.web.app.enqueue_confirmation", return_value=True) as queue:
            url = "/studio/shop/confirm"
            self.assertEqual(self.client.post(url, data={"finding": ident}).status_code, 403)
            self.assertEqual(self.session("someone-else").post(
                url, data={"finding": ident, "request_token": TOKEN}).status_code, 403)
            self.assertEqual(self.post(url, finding=ident, php="5.6").status_code, 400)
            queue.assert_not_called()
            response = self.post(url, finding=ident, php="7.4")
            self.assertEqual(response.status_code, 303)
            self.assertIn(f"finding={ident}", response.headers["Location"])
            self.assertEqual(queue.call_args.args[1:], (self.owner, "", ""))
            self.assertEqual(queue.call_args.kwargs["finding_ids"], [ident])
            self.assertEqual(queue.call_args.kwargs["trigger"], "manual")
            self.assertEqual(queue.call_args.kwargs["php"], "7.4")
            with patch("codevisor.web.app.confirm_provider", return_value=("claude_code", "claude-test")):
                self.assertEqual(self.post(url, finding=ident).status_code, 303)
            self.assertEqual(queue.call_args.args[2:], ("claude_code", "claude-test"))
            self.assertIsNone(queue.call_args.kwargs["php"])

    def test_page_test_refusals(self):
        _, ident, ids = self.app_revision()
        untestable = ids[("xss", "shop/helper.php")]
        page = self.page("shop", f"&finding={untestable}")
        self.assertFalse(page.xpath("//form[@class='confirm-actions']"))
        self.assertIn("no entry point or check", self.text(page.xpath("//section[@class='confirm-section']")[0]))
        url = "/studio/shop/confirm"
        with patch("codevisor.web.app.enqueue_confirmation", return_value=True) as queue:
            response = self.post(url, finding=untestable)
            self.assertEqual(response.status_code, 409)
            self.assertIn(b"no entry point or check", response.data)
            self.state["helper"] = False
            response = self.post(url, finding=ident)
            self.assertEqual(response.status_code, 409)
            self.assertIn(b"sandbox service is not running", response.data)
            form = self.page("shop", f"&finding={ident}").xpath("//form[@class='confirm-actions']")[0]
            self.assertIn("disabled", form.xpath(".//button")[0].attrib)
            queue.assert_not_called()
            self.state["helper"] = True
            queue.return_value = False
            response = self.post(url, finding=ident)
            self.assertEqual(response.status_code, 409)
            self.assertIn(b"already queued or running", response.data)
        with patch("codevisor.web.app.confirmation_active", return_value=True):
            form = self.page("shop", f"&finding={ident}").xpath("//form[@class='confirm-actions']")[0]
            self.assertIn("disabled", form.xpath(".//button")[0].attrib)

    def test_library_finding_is_tested_by_hand(self):
        _, _, ids = self.app_revision()
        library = ids[("xss", "shop/vendor/lib.php")]
        with patch("codevisor.web.app.enqueue_confirmation", return_value=True) as queue:
            self.assertEqual(self.post("/studio/shop/confirm", finding=library).status_code, 303)
            self.assertEqual(queue.call_args.kwargs["finding_ids"], [library])
        self.selection.assert_not_called()

    def test_top_scope_and_likely_real_button_need_no_provider(self):
        _, ident, _ = self.app_revision()
        button = self.page("shop").xpath("//form[@class='test-actions']//button")[0]
        self.assertIn("disabled", button.attrib)
        self.assertIs(self.selection.call_args.kwargs["standalone"], True)
        self.selection.return_value = [ident]
        button = self.page("shop").xpath("//form[@class='test-actions']//button")[0]
        self.assertNotIn("disabled", button.attrib)
        self.assertEqual(self.text(button), "Test likely-real 1")
        with patch("codevisor.web.app.enqueue_confirmation", return_value=True) as queue:
            self.selection.reset_mock()
            self.assertEqual(self.post("/studio/shop/confirm", scope="top", php="7.4").status_code, 303)
            self.assertIs(self.selection.call_args.kwargs["standalone"], True)
            self.assertEqual(queue.call_args.kwargs["finding_ids"], [ident])
            self.assertIsNone(queue.call_args.kwargs["php"])
            self.assertEqual(queue.call_args.args[2:], ("", ""))
            self.selection.return_value = []
            self.assertEqual(self.post("/studio/shop/confirm", scope="top").status_code, 409)
        note = self.text(self.page("shop").xpath("//p[@class='findings-note']")[0])
        self.assertIn("Dynamic tests of this application work without it.", note)
        with patch("codevisor.web.app.claude_connected",
                   return_value=[{"id": "claude_code", "label": "Sonnet", "model": "m"}]):
            note = self.text(self.page("shop").xpath("//p[@class='findings-note']")[0])
            self.assertIn("checks send the code", note)
            self.assertNotIn("tests send", note)

    def test_plugin_revision_keeps_the_wordpress_test(self):
        folder = self.plugin()
        ident = next(iter(self.findings(folder).values()))
        page = self.page("plug", f"&finding={ident}")
        self.assertIs(self.selection.call_args.kwargs["standalone"], False)
        self.assertFalse(page.xpath("//form[@class='confirm-actions']"))
        self.assertFalse(page.xpath("//form[@class='test-actions']"))
        self.assertIn("only for revisions reviewed with Claude", self.text(page))
        self.assertIn("then choose Claude for this revision", self.text(page))
        with patch("codevisor.web.app.enqueue_confirmation", return_value=True) as queue:
            response = self.post("/studio/plug/confirm", finding=ident)
            self.assertEqual(response.status_code, 409)
            self.assertIn(b"reviewed with Claude", response.data)
            queue.assert_not_called()
        with patch("codevisor.web.app.confirm_provider", return_value=("claude_code", "claude-test")):
            form = self.page("plug", f"&finding={ident}").xpath("//form[@class='confirm-actions']")[0]
            self.assertIn("Claude writes a test plan", form.xpath(".//button")[0].get("title"))
            self.assertIn("older WordPress", form.xpath(".//select[@name='php']")[0].get("title"))

    def record(self, result, reason, **fields):
        return {"state": "done", "result": result, "reason": reason, "detail": "", "attempts": 1, "rejections": [],
                "spec": PAGE_SPEC, "environment": PAGE_ENVIRONMENT, "observations": [], "evidence_path": None,
                "run_id": RUN, "model": "", "duration_ms": 5, "updated": 0, "sandbox": None, "schema": None, **fields}

    def saved_test(self, record, attempts=(), name="shop"):
        """The page of one finding with this confirmation record and these transcripts."""
        if not (self.root / name).exists():
            self.app_revision() if name == "shop" else self.plugin()
        ids = self.findings(self.root / name)
        ident = ids[("sqli", "shop/index.php")] if name == "shop" else next(iter(ids.values()))
        document = {"schema": 1, "findings": {ident: record}, "job": {}}
        with patch("codevisor.web.app.read_confirmation", lambda folder, ids=None: document), \
                patch("codevisor.web.app.read_transcripts", lambda folder: {ident: {"attempts": list(attempts)}}):
            page = self.page(name, f"&finding={ident}")
        self.row = page.xpath(f"//*[@id='finding-list']//article[@data-finding='{ident}']")[0]
        return page.xpath("//section[@class='confirm-section']")[0]

    def attempt(self, result="confirmed", reason="oracle_observed", oracle=None, **transcript):
        return {"attempt": 1, "run_id": RUN, "result": result, "reason": reason, "detail": "", "model": "",
                "transcript": {"spec": PAGE_SPEC, "oracle": oracle, "values": {"MARKER": "cvm1"}, **transcript}}

    def database(self, section):
        """The database evidence outside the list of attempts."""
        return [self.text(item) for item in section.xpath("./ul[@class='confirm-database']/li")]

    def badge(self, element):
        return self.text(element.xpath(".//*[@data-confirm]")[0])

    def test_new_reason_texts(self):
        for reason, expected in (
                ("site_not_ready", "cannot start in the sandbox until its settings are complete. See the project"),
                ("no_request", "The test could not build a request from the code."),
                ("condition_unmet", "so the code did not run. This is not a safety verdict."),
                ("statement_refused", "the database refused it. This is not a confirmation and not a safety verdict."),
                ("page_crashed", "PHP fatal error before the test could observe anything. This is not a safety")):
            record = self.record("not_testable", reason, spec=None, environment=None)
            self.assertIn(expected, self.text(self.saved_test(record)), reason)

    def test_reason_texts_of_a_page_test_name_no_plugin_or_claude(self):
        cases = (("not_reproduced", "control_matched", "A control request gave the same result", "plugin"),
                 ("not_testable", "unsupported_environment", "No PHP and database environment", "WordPress"),
                 ("not_testable", "spec_rejected", "The request that the test built from the code", "Claude"))
        for result, reason, expected, absent in cases:
            for spec in (PAGE_SPEC, None):
                section = self.saved_test(self.record(result, reason, spec=spec))
                sentence = self.text(section.xpath("./p")[0])
                self.assertIn(expected, sentence)
                self.assertNotIn(absent, sentence)
            # A record of a WordPress test keeps its words, also after the owner changed the type.
            wordpress = self.record(result, reason, spec={"template": "wp_ajax"}, environment={"wordpress": "6.9"})
            self.assertIn(absent, self.text(self.saved_test(wordpress).xpath("./p")[0]), reason)
            self.assertIn(absent, self.text(self.saved_test(wordpress, name="plug").xpath("./p")[0]), reason)

    def test_refused_request_of_a_page_test_names_no_claude(self):
        record = self.record("not_testable", "spec_rejected", spec=None, environment=None, attempts=2,
                             rejections=["The page test needs a field."])
        attempt = {"attempt": 1, "run_id": None, "result": "not_testable", "reason": "spec_rejected", "model": "",
                   "transcript": {"spec": PAGE_SPEC}}
        text = self.text(self.saved_test(record, [attempt]))
        self.assertIn("the request was refused before the sandbox started", text)
        for absent in ("Claude", "WordPress", "plugin", "plan by"):
            self.assertNotIn(absent, text)

    def test_confirmed_as_shipped(self):
        oracle = {"kind": "query_accepted", "database": {
            "neutral": {"sql": "SELECT 1", "connection": 3, "accepted": True, "error": None},
            "marker": {"sql": "SELECT 2 -- cvm1", "connection": 4, "accepted": True, "error": None}}}
        record = self.record("confirmed", "oracle_observed", schema=SUPPLIED, sandbox=OPEN)
        section = self.saved_test(record, [self.attempt(oracle=oracle, schema=SUPPLIED)])
        self.assertEqual(self.badge(section), "Confirmed as shipped")
        self.assertEqual(self.badge(self.row), "Confirmed as shipped")
        self.assertEqual(self.database(section), ["Neutral request: accepted by the database SELECT 1",
                                                  "Marker request: accepted by the database SELECT 2 -- cvm1"])
        used = section.xpath("./details[@class='confirm-transcript']")[0]
        self.assertIn("Attempt 1 · Confirmed as shipped", self.text(used))
        self.assertEqual(len(used.xpath(".//ul[@class='confirm-database']/li")), 2)
        self.assertEqual(dict(zip(section.xpath(".//dl[@class='confirm-env']/dt/text()"),
                                  section.xpath(".//dl[@class='confirm-env']/dd/text()"))),
                         {"PHP": "8.2", "PHP chosen by": "from the SQL file", "MariaDB": "11.4", "SQL mode": "empty",
                          "SQL file": "shop/database.sql"})
        text = self.text(section)
        for expected in ("Request GET · check query_accepted", "Written by the program from the request of this test",
                         "Test plan (built from the code)", "The request that the program built from the code",
                         "The application this test ran on stays up", "Open site"):
            self.assertIn(expected, text)
        for absent in ("Claude", "WordPress", "plugin", "Plugin", "plan by", "Template", "The test could not control"):
            self.assertNotIn(absent, text)

    def test_confirmed_after_schema_repair_with_additions(self):
        repaired = {"database": "repaired", "additions": ADDITIONS[:2], "guessed_type": True}
        record = self.record("confirmed", "oracle_observed", schema=repaired,
                             environment={**PAGE_ENVIRONMENT, "sql_mode": None, "php_source": "operator"})
        section = self.saved_test(record, [self.attempt(schema=repaired)])
        self.assertEqual(self.badge(section), "Confirmed after schema repair")
        self.assertEqual(self.badge(self.row), "Confirmed after schema repair")
        text = self.text(section)
        self.assertIn("This finding needs 2 additions to the supplied database", text)
        self.assertFalse(section.xpath(".//details[@class='schema-needs'][@open]"))
        for expected in ("Table orders needed at shop/index.php:10", "Column orders.total", "guessed column",
                         "Attempt 1 · Confirmed after schema repair", "you chose it"):
            self.assertIn(expected, text)
        self.assertNotIn("SQL mode", text)
        # The next run keeps the version that the owner chose.
        with patch("codevisor.web.app.confirm_provider", return_value=None):
            self.saved_test(record)

    def test_run_again_keeps_the_php_version_of_the_owner(self):
        record = self.record("not_reproduced", "oracle_silent",
                             environment={**PAGE_ENVIRONMENT, "php_source": "operator", "php": "7.4.33"})
        section = self.saved_test(record)
        form = section.getparent().xpath(".//form[@class='confirm-actions']")[0]
        self.assertEqual(form.xpath(".//option[@selected]/@value"), ["7.4"])

    def test_refused_statement_and_unmet_condition(self):
        oracle = {"database": {
            "neutral": None,
            "marker": {"sql": "SELECT '\"", "connection": 4, "accepted": False,
                       "error": {"code": 1064, "message": "syntax error near"}}}}
        record = self.record("not_testable", "statement_refused")
        section = self.saved_test(record, [self.attempt("not_testable", "statement_refused", oracle)])
        self.assertEqual(self.database(section), ["Neutral request: No statement of this finding was seen.",
                                                  "Marker request: refused: error 1064 syntax error near SELECT '\""])
        spec = {**PAGE_SPEC, "conditions": [{"path": "shop/index.php", "line": 3, "text": "$_SESSION['user'] <b>"}]}
        section = self.saved_test(self.record("not_testable", "condition_unmet", spec=spec))
        self.assertIn("The test could not control these conditions", self.text(section))
        items = section.xpath("./ul[@class='confirm-conditions']/li")
        self.assertEqual([self.text(item) for item in items], ["shop/index.php:3 $_SESSION['user'] <b>"])
        self.assertFalse(items[0].xpath(".//b"))

    def test_a_request_that_was_not_sent_has_no_empty_details(self):
        section = self.saved_test(self.record("not_testable", "condition_unmet", spec=None, environment={},
                                              evidence_path=None))
        self.assertNotIn("Sandbox details", self.text(section))

    def test_additions_of_a_test_without_a_result_are_not_called_needed(self):
        repaired = {"database": "repaired", "additions": ADDITIONS[:1], "guessed_type": False}
        text = self.text(self.saved_test(self.record("not_testable", "condition_unmet", schema=repaired)))
        self.assertIn("The test made 1 addition to its copy of the supplied database Table orders", text)
        self.assertNotIn("This finding needs", text)

    def test_database_evidence_is_escaped_and_cut(self):
        oracle = {"database": {
            "neutral": {"sql": "<img src=s>" + "a" * 5000, "accepted": True},
            "marker": {"sql": "x", "accepted": False, "error": {"code": 1, "message": "<img src=m>" + "b" * 900}}}}
        section = self.saved_test(self.record("confirmed", "oracle_observed"), [self.attempt(oracle=oracle)])
        self.assertFalse(section.xpath(".//img"))
        neutral, marker = self.database(section)
        self.assertIn("<img src=s>", neutral)
        self.assertIn("(cut here)", neutral)
        self.assertLess(len(neutral), 2200)
        self.assertIn("<img src=m>", marker)
        self.assertLess(len(marker), 400)

    def test_malformed_page_records(self):
        for database in (None, 5, [], "x", {}, {"neutral": 5, "marker": []}, {"neutral": {"sql": 5, "accepted": True}},
                         {"neutral": {"sql": "x", "accepted": "yes"}}):
            section = self.saved_test(self.record("confirmed", "oracle_observed"),
                                      [self.attempt(oracle={"database": database})])
            self.assertEqual(self.database(section), [], database)
        for error in (None, "x", {}, {"code": "1", "message": "m"}, {"code": 1, "message": 2}):
            oracle = {"database": {"marker": {"sql": "q", "accepted": False, "error": error}}}
            section = self.saved_test(self.record("confirmed", "oracle_observed"), [self.attempt(oracle=oracle)])
            self.assertEqual(self.database(section), ["Marker request: refused q"], error)
        for conditions in (None, 5, "x", [5, {}, {"path": 1, "line": 1, "text": "t"},
                                          {"path": "a.php", "line": "1", "text": "t"},
                                          {"path": "a.php", "line": 1, "text": None}]):
            section = self.saved_test(self.record("not_testable", "condition_unmet",
                                                  spec={**PAGE_SPEC, "conditions": conditions}))
            self.assertNotIn("could not control", self.text(section), conditions)
        for fields in ({"spec": "x", "environment": "x"}, {"spec": {"template": "script_page"}, "environment": []},
                       {"environment": {"url_path": "", "php": 8, "sql_mode": [], "sql_file": None}}):
            self.saved_test(self.record("not_testable", "no_request", **fields))
        # Only an empty SQL mode is a value. Other empty entries are left out.
        section = self.saved_test(self.record("not_testable", "no_request",
                                              environment={**PAGE_ENVIRONMENT, "sql_file": "", "mariadb": ""}))
        self.assertEqual(section.xpath(".//dl[@class='confirm-env']/dt/text()"), ["PHP", "PHP chosen by", "SQL mode"])

    def test_confirmed_without_a_valid_schema_has_no_database_label(self):
        for schema in (None, "x", {"database": "supplied"}, {**SUPPLIED, "database": "other"}):
            section = self.saved_test(self.record("confirmed", "oracle_observed", schema=schema),
                                      [self.attempt(schema=schema)])
            self.assertEqual(self.badge(section), "Confirmed", schema)
            self.assertEqual(self.badge(self.row), "Confirmed", schema)
            self.assertNotIn("as shipped", self.text(section))
            self.assertNotIn("schema repair", self.text(section))

    def test_old_revision_and_record_render_as_before(self):
        folder = self.plugin()
        (folder / PROJECT_NAME).unlink()
        record = {"state": "done", "result": "not_reproduced", "reason": "control_matched", "attempts": 2,
                  "rejections": ["bad"], "model": "claude-test", "run_id": "r",
                  "spec": {"template": "wp_ajax", "role": "anonymous", "oracle": {"kind": "query_log"},
                           "manual": {"setup": [], "steps": ["s"], "vulnerable_if": "v", "safe_if": "n"}},
                  "environment": {"wordpress": "6.9", "php": "8.3", "php_source": "plugin"}}
        attempt = {"attempt": 1, "run_id": "r", "result": "not_reproduced", "model": "claude-test",
                   "transcript": {"spec": {}, "oracle": {"kind": "query_log", "found": False}}}
        section = self.saved_test(record, [attempt], name="plug")
        text = self.text(section)
        for expected in ("plugin's ordinary use", "Written by Claude with the test plan", "plan by claude-test",
                         "Test plan (from Claude)", "The test plan Claude wrote", "Claude wrote 2 test plans",
                         "Template wp_ajax · role anonymous", "PHP chosen byplugin", "WordPress6.9"):
            self.assertIn(expected, text)
        for absent in ("Database evidence", "could not control", "built from the code"):
            self.assertNotIn(absent, text)


class LoginStudioTests(TestCase):
    setUp = SiteStudioTests.setUp
    session = SiteStudioTests.session
    revision = SiteStudioTests.revision
    shop = SiteStudioTests.shop
    plugin = SiteStudioTests.plugin
    post = SiteStudioTests.post
    page = SiteStudioTests.page
    panel = SiteStudioTests.panel
    settings = SiteStudioTests.settings
    text = SiteStudioTests.text
    saved = SiteStudioTests.saved
    write_site = SiteStudioTests.write_site
    URL_ = "/studio/shop/project"
    STEP = {"method": "POST", "path": "login.php", "params": [{"name": "email", "value": "{{LOGIN_EMAIL}}"},
        {"name": "password", "value": "{{LOGIN_PASSWORD}}"}]}
    FIELDS = "email={{LOGIN_EMAIL}}\r\n\r\npassword={{LOGIN_PASSWORD}}\r\n"

    def send(self, **data):
        return self.post(self.URL_, choice="standalone", **data)

    def step(self, number=0, path="login.php", fields=None, method="POST"):
        return {"login_method_%d" % number: method, "login_path_%d" % number: path,
                "login_fields_%d" % number: self.FIELDS if fields is None else fields}

    def rows(self):
        found = []
        for box in self.settings("shop").xpath(".//fieldset[@class='site-login-step']"):
            found.append((box.xpath("string(.//select/option[@selected])"), box.xpath(".//input")[0].get("value"),
                          box.xpath("string(.//textarea)")))
        return found

    def test_steps_are_saved_shown_and_removed(self):
        folder = self.shop()
        empty = ("POST", "", "")
        self.assertEqual(self.rows(), [empty, empty])
        self.assertEqual(self.send(**self.step(), **self.step(1, path="")).status_code, 303)
        self.assertEqual(read_record(folder)["settings"]["login"], [self.STEP])
        self.assertEqual(self.rows(), [("POST", "login.php", "email={{LOGIN_EMAIL}}\npassword={{LOGIN_PASSWORD}}"), empty])
        # A request without the login fields keeps the steps.
        self.assertEqual(self.send().status_code, 303)
        self.assertIn("login", read_record(folder)["settings"])
        self.assertEqual(self.send(**self.step(path="", fields="")).status_code, 303)
        self.assertNotIn("login", read_record(folder)["settings"])

    def test_the_first_equals_sign_splits(self):
        folder = self.shop()
        self.send(**self.step(fields="token = a=b \nempty=", method="GET"))
        self.assertEqual(read_record(folder)["settings"]["login"][0]["params"],
                         [{"name": "token", "value": "a=b"}, {"name": "empty", "value": ""}])

    def test_six_steps_show_no_empty_step(self):
        self.shop()
        data = {}
        for number in range(6):
            data.update(self.step(number))
        self.assertEqual(self.send(**data).status_code, 303)
        self.assertEqual(len(self.rows()), 6)

    def test_bad_steps_are_refused(self):
        folder = self.shop()
        before = self.saved(folder)
        seven = {}
        for number in range(7):
            seven.update(self.step(number))
        for data, part in ((seven, b"1 to 6"), (self.step(path="http://evil.test/a.php"), b"needs a page"),
                           (self.step(fields="password=" + PASSWORD), b"Do not enter a password"),
                           (self.step(fields="email"), b"name=value"),
                           (self.step(fields="a={{OTHER}}"), b"unknown placeholder")):
            response = self.send(**data)
            self.assertEqual(response.status_code, 409, data)
            self.assertIn(part, response.data)
            self.assertNotIn(PASSWORD.encode(), response.data)
        self.assertEqual(self.saved(folder), before)

    def test_only_the_owner_with_the_token_and_a_bounded_form(self):
        folder = self.shop()
        before = self.saved(folder)
        data = {"choice": "standalone", **self.step()}
        self.assertEqual(self.client.post(self.URL_, data=data).status_code, 403)
        other = self.session("someone-else")
        self.assertEqual(other.post(self.URL_, data={**data, "request_token": TOKEN}).status_code, 403)
        self.assertEqual(self.send(**self.step(fields="a=" + "x" * PROJECT_FORM_LIMIT)).status_code, 413)
        self.assertEqual(self.saved(folder), before)

    def test_values_are_escaped(self):
        self.shop()
        self.send(**self.step(fields='a="></textarea><script>x</script>'))
        page = self.client.get("/studio/shop?view=findings").data
        self.assertNotIn(b"<script>x</script>", page)
        self.assertEqual(self.rows()[0][2], 'a="></textarea><script>x</script>')

    def test_the_settings_explain_the_placeholders(self):
        self.shop()
        section = self.settings("shop").xpath(".//section[@id='login-steps']")[0]
        for expected in ("Do not enter a real password", *("{{%s}} %s" % item
                                                            for item in confirm_protocol.LOGIN_PLACEHOLDERS.items())):
            self.assertIn(expected, self.text(section))

    def test_a_plugin_and_a_revision_without_its_upload_have_no_login_section(self):
        self.plugin()
        self.assertFalse(self.settings("plug").xpath(".//textarea"))
        folder = self.shop()
        (folder / PROJECT_NAME).unlink()
        (folder / "upload.zip").unlink()
        self.assertFalse(self.page("shop").xpath("//*[@id='site-settings']"))

    def test_a_finding_that_needs_steps_opens_the_settings_at_them(self):
        folder = self.shop()
        ident = json.loads((folder / ".findings.json").read_bytes())["findings"][0]["id"]
        for reason, linked in (("login_failed", True), ("login_unknown", True), ("no_request", False)):
            record = {"state": "done", "result": "not_testable", "reason": reason}
            document = {"schema": 1, "findings": {ident: record}, "job": {}}
            with patch("codevisor.web.app.read_confirmation", lambda folder, ids=None: document):
                page = self.page("shop", f"&finding={ident}")
            self.assertEqual(bool(page.xpath("//a[@href='#login-steps'][@data-sheet='site-settings']")), linked)
            self.assertTrue(page.xpath("//dialog[@id='site-settings']//*[@id='login-steps']"))

    def test_the_registered_login_and_the_values_of_the_run(self):
        from codevisor.web.studio import confirm_manual_view, confirm_sandbox_view
        login = {"role": "registered", "user": "cvm_tester@example.com", "password": "a" * 24}
        sandbox = {**OPEN, "logins": [login]}
        view = confirm_sandbox_view({"sandbox": sandbox}, set())
        self.assertEqual(view["logins"], [login])
        values = {name: "v-" + name for name in confirm_protocol.LOGIN_PLACEHOLDERS}
        steps = ["Open {{SITE_URL}}shop/login.php"] + ["{{%s}}" % name for name in values]
        manual = confirm_manual_view({"manual": {"setup": steps, "steps": [], "vulnerable_if": "v", "safe_if": "s"}},
                                     [{"ran": True, "run_values": values}], view)
        # The pages name the URL folder, so it appears one time.
        self.assertEqual(manual["setup"], ["Open " + URL + "shop/login.php", *values.values()])
        folder = self.shop()
        ident = json.loads((folder / ".findings.json").read_bytes())["findings"][0]["id"]
        record = {"state": "done", "result": "confirmed", "reason": "oracle_observed", "sandbox": sandbox}
        document = {"schema": 1, "findings": {ident: record}, "job": {}}
        with patch("codevisor.web.app.read_confirmation", lambda folder, ids=None: document):
            box = self.page("shop", f"&finding={ident}").xpath("//details[@class='sandbox-logins']")[0]
        self.assertEqual([self.text(cell) for cell in box.xpath(".//tbody/tr/td")][:2],
                         ["Registered by the test", login["user"]])

    def test_login_chip_only_for_a_standalone_application(self):
        folder = self.shop()
        path = folder / ".findings.json"
        report = json.loads(path.read_bytes())
        report["findings"][0]["reachability"]["exposure"] = "authenticated"
        path.write_text(json.dumps(report))
        ident = report["findings"][0]["id"]
        chips = self.page("shop", f"&finding={ident}").xpath("//*[@id='finding-list']//span[@class='chip']/text()")
        self.assertEqual(chips, ["login needed"])
        self.assertTrue(self.page("shop", "&exposure=authenticated").xpath("//*[@id='finding-list']//a[@class='file-link']"))
        folder = self.plugin()
        path = folder / ".findings.json"
        report = json.loads(path.read_bytes())
        for item in report["findings"]:
            item["reachability"]["exposure"] = "authenticated"
        path.write_text(json.dumps(report))
        self.assertNotIn("login needed", self.text(self.page("plug")))
