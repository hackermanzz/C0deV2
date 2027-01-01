"""Project and site records of standalone applications, and the start job against a fake broker on a Unix socket."""

import io
import json
import logging
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import time
import types
import unittest
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest.mock import Mock, patch
from zipfile import ZipFile

from codevisor.analysis import sql_statements  # imported before Case replaces project_type
from codevisor.pipeline.revision_store import RevisionStore
from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox import finding_confirm, site_sandbox
from codevisor.sandbox.site_sandbox import (PROJECT_NAME, SITE_NAME, effective_type, enqueue_site, open_site,
                                            project_for, read_site, record_project, save_choice, saved_login,
                                            saved_setup_files, site_plan)

OWNER = "site-owner"
SECRET = "s3cret-database-password"
MEMBERS = {"shop/index.php": "<?php echo 1;", "shop/db/shop.sql": "CREATE TABLE a(id int);",
           "shop/readme.txt": "x", "shop/style.css": "a{}", "shop/logo.png": "png", "shop/.htaccess": "x"}
CANDIDATE = {"path": "shop/db/shop.sql", "tables": 1, "matched": 1, "bytes": 20, "server": "10.4.32-MariaDB",
             "php": "8.2.12", "sql_mode": "NO_ENGINE_SUBSTITUTION"}
APP = {"unsupported": None, "api": "mysqli", "web_root": "shop", "url_path": "shop", "siblings": False,
       "connection": {"state": "resolved", "values": {"user": "root", "password": SECRET, "name": "shopping"},
                      "env": {"DB_PASS": "password"}, "reason": "", "locations": []},
       "sql": {"state": "found", "file": "shop/db/shop.sql", "reason": "", "candidates": [CANDIDATE]}}
SANDBOX = {"state": "open", "url": "http://cvm-1234abcd.localhost:50123/", "logins": [], "path": "shop/"}


LOGIN = [{"method": "POST", "path": "login.php", "params": [{"name": "email", "value": "{{LOGIN_EMAIL}}"},
        {"name": "password", "value": "{{LOGIN_PASSWORD}}"}]}]


def copy(value):
    return json.loads(json.dumps(value))


class Detector:
    """Stands in for analysis/project_type.py."""

    def __init__(self, kind="standalone", app=APP, plugin=None):
        self.kind, self.app, self.plugin = kind, app, plugin
        self.calls = []
        self.error = None

    def detect_project(self, members, name, standalone=False):
        self.calls.append((members, name, standalone))
        if self.error:
            raise self.error
        app = self.app if self.kind == "standalone" or standalone else None
        return {"type": self.kind, "reason": "Because.", "evidence": [], "plugin": self.plugin, "app": copy(app)}

    @staticmethod
    def nearest_php(version):
        return version.rsplit(".", 1)[0] if version.count(".") == 2 else version


def read_members(data, wanted=None):
    with ZipFile(io.BytesIO(data)) as archive:
        return {name: archive.read(name) if wanted is None or wanted(name) else None for name in archive.namelist()}


class Case(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.detector = Detector()
        module = types.ModuleType("codevisor.analysis.project_type")
        module.detect_project = self.detector.detect_project
        module.nearest_php = self.detector.nearest_php
        for patcher in (patch.dict(sys.modules, {module.__name__: module}),
                        patch.object(site_sandbox, "read_members", read_members)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.folder = self.root / ("shop-" + "a" * 32)
        self.folder.mkdir()
        self.archive = self.folder / "shop.zip"
        with ZipFile(self.archive, "w") as bundle:
            for name, content in MEMBERS.items():
                bundle.writestr(name, content)
        self.digest = sha256(self.archive.read_bytes()).hexdigest()
        self.write(cp.UPLOAD_NAME, {"schema": 1, "file": "shop.zip", "sha256": self.digest})
        (self.folder / ".owner").write_text(OWNER, encoding="utf-8")
        self.store = RevisionStore(self.root)

    def write(self, name, document):
        (self.folder / name).write_text(json.dumps(document), encoding="utf-8")

    def record(self, **changes):
        return {"schema": 1, "archive_sha256": self.digest,
                "detected": {"type": "standalone", "reason": "r", "evidence": [], "plugin": None},
                "app": copy(APP), "choice": "automatic", "settings": {}, **changes}

    def saved(self):
        return json.loads((self.folder / PROJECT_NAME).read_bytes())


class RecordTests(Case):
    def test_upload_records_the_detection_and_reads_only_the_needed_members(self):
        record_project(str(self.folder), str(self.archive))
        record = self.saved()
        self.assertEqual((record["choice"], record["archive_sha256"], record["settings"]),
                         ("automatic", self.digest, {}))
        self.assertNotIn("app", record["detected"])
        self.assertEqual(record["app"], APP)
        members, name, standalone = self.detector.calls[0]
        self.assertEqual((name, standalone), ("shop.zip", False))
        self.assertIsNone(members["shop/logo.png"])
        for member in ("shop/index.php", "shop/db/shop.sql", "shop/readme.txt", "shop/style.css", "shop/.htaccess"):
            self.assertIsNotNone(members[member], member)
        if os.name == "posix":
            self.assertEqual((self.folder / PROJECT_NAME).stat().st_mode & 0o777, 0o600)

    def test_a_php_upload_is_one_member(self):
        single = self.folder / "page.php"
        single.write_bytes(b"<?php ?>")
        record_project(self.folder, single)
        self.assertEqual(self.detector.calls[0][0], {"page.php": b"<?php ?>"})

    def test_a_detection_problem_never_raises_and_logs_only_the_type(self):
        self.detector.error = RuntimeError(SECRET)
        with self.assertLogs(site_sandbox.log, logging.WARNING) as logs:
            record_project(self.folder, self.archive)
            self.assertIsNone(project_for(self.store, self.folder, OWNER))
        self.assertFalse((self.folder / PROJECT_NAME).exists())
        self.assertNotIn(SECRET, "\n".join(logs.output))
        self.assertIn("RuntimeError", logs.output[0])

    def test_old_revision_is_detected_once(self):
        record = project_for(self.store, self.folder, OWNER)
        self.assertEqual(record, self.saved())
        self.assertEqual(project_for(self.store, self.folder, OWNER), record)
        self.assertEqual(len(self.detector.calls), 1)

    def test_changed_or_missing_upload_and_other_owner(self):
        self.assertIsNone(project_for(self.store, self.folder, "other"))
        self.assertFalse((self.folder / PROJECT_NAME).exists())
        self.archive.write_bytes(b"tampered")
        self.assertIsNone(project_for(self.store, self.folder, OWNER))
        self.archive.unlink()
        self.assertIsNone(project_for(self.store, self.folder, OWNER))
        self.assertEqual(self.detector.calls, [])

    def test_a_record_of_another_upload_or_a_corrupt_record_is_replaced(self):
        for content in (json.dumps(self.record(archive_sha256="0" * 64, choice="wordpress_plugin")), "not json",
                        "[1]", json.dumps(self.record(choice="nonsense"))):
            (self.folder / PROJECT_NAME).write_text(content, encoding="utf-8")
            record = project_for(self.store, self.folder, OWNER)
            self.assertEqual((record["choice"], record["archive_sha256"]), ("automatic", self.digest), content[:40])
            self.assertEqual(record, self.saved())
        self.assertEqual(len(self.detector.calls), 4)

    def test_valid_choice_keeps_the_detected_part(self):
        before = project_for(self.store, self.folder, OWNER)
        record = save_choice(self.store, self.folder, OWNER, "standalone")
        self.assertEqual(effective_type(record), "standalone")
        self.assertEqual(record, self.saved())
        self.assertEqual((record["choice"], record["detected"], record["app"]),
                         ("standalone", before["detected"], before["app"]))
        self.assertEqual(len(self.detector.calls), 1)

    def test_refused_choices_save_nothing(self):
        project_for(self.store, self.folder, OWNER)
        before = (self.folder / PROJECT_NAME).read_bytes()
        for owner, choice in ((OWNER, "nonsense"), (OWNER, "wordpress_plugin"), ("other", "standalone")):
            with self.assertRaises(ValueError):
                save_choice(self.store, self.folder, owner, choice)
        self.assertEqual((self.folder / PROJECT_NAME).read_bytes(), before)

    def test_plugin_choice_needs_a_header(self):
        self.detector.kind, self.detector.plugin = "wordpress_plugin", {"name": "P", "version": "1"}
        record = save_choice(self.store, self.folder, OWNER, "wordpress_plugin")
        self.assertEqual(effective_type(record), "wordpress_plugin")

    def test_standalone_choice_examines_the_application_when_needed(self):
        self.detector.kind = "unsupported"
        record = save_choice(self.store, self.folder, OWNER, "standalone")
        self.assertEqual(record["app"], APP)
        self.assertEqual(record["detected"]["type"], "unsupported")
        self.assertEqual([call[2] for call in self.detector.calls], [False, True])

    def test_settings(self):
        database = {"host": "localhost", "port": 3306, "user": "u", "name": "shop"}
        # An absent password keeps the detected one, and later the saved one.
        record = save_choice(self.store, self.folder, OWNER, "standalone", {"database": database})
        self.assertEqual(record["settings"]["database"], {**database, "password": SECRET})
        save_choice(self.store, self.folder, OWNER, "standalone", {"database": {**database, "password": "new"}})
        record = save_choice(self.store, self.folder, OWNER, "standalone",
                             {"database": {**database, "password": None}})
        self.assertEqual(record["settings"]["database"]["password"], "new")
        record = save_choice(self.store, self.folder, OWNER, "standalone", {"sql_file": ""})
        self.assertEqual(record["settings"], {"database": {**database, "password": "new"}, "sql_file": ""})
        record = save_choice(self.store, self.folder, OWNER, "standalone", {"sql_file": CANDIDATE["path"]})
        self.assertEqual(record["settings"]["sql_file"], CANDIDATE["path"])
        before = self.saved()
        for bad in ({"sql_file": "shop/other.sql"}, {"database": {**database, "password": SECRET, "host": "8.8.8.8"}},
                    {"database": {**database, "password": SECRET + "\n"}}, {"database": "x"}, {"other": 1}, []):
            with self.assertRaises(ValueError) as raised:
                save_choice(self.store, self.folder, OWNER, "standalone", bad)
            self.assertNotIn(SECRET, str(raised.exception))
        self.assertEqual(self.saved(), before)


class LoginStepTests(Case):
    def save(self, steps, owner=OWNER):
        return save_choice(self.store, self.folder, owner, "standalone", {"login": steps})

    def test_valid_steps_are_saved_kept_and_removed(self):
        self.assertIsNone(saved_login(self.save(LOGIN) and None))
        self.assertEqual(saved_login(self.saved()), LOGIN)
        save_choice(self.store, self.folder, OWNER, "standalone", {"sql_file": ""})
        self.assertEqual(self.saved()["settings"]["login"], LOGIN)
        self.save(None)
        self.assertNotIn("login", self.saved()["settings"])

    def test_bad_steps_save_nothing(self):
        self.save(LOGIN)
        before = self.saved()
        step = LOGIN[0]
        typed = {**step, "params": [{"name": "password", "value": SECRET}]}
        for bad, part in (([step] * 7, "1 to 6"), ([{**step, "path": "http://evil.test/x.php"}], "page"),
                          ([typed], "Do not enter a password"), ([{**step, "method": "PUT"}], "not complete"),
                          ([{**step, "path": "login.php?password=" + SECRET}], "Do not put a password"),
                          ([{**step, "params": [{"name": "a", "value": "x" * 513}]}], "not usable"), ([], "1 to 6")):
            with self.assertRaisesRegex(ValueError, part) as raised:
                self.save(bad)
            self.assertNotIn(SECRET, str(raised.exception))
        self.assertEqual(self.saved(), before)

    def test_only_the_owner_saves(self):
        self.save(LOGIN)
        before = self.saved()
        with self.assertRaises(ValueError):
            self.save(None, owner="someone-else")
        self.assertEqual(self.saved(), before)

    def test_old_and_changed_records(self):
        self.assertIsNone(saved_login(None))
        self.assertIsNone(saved_login(self.record()))
        self.assertIsNone(saved_login(self.record(settings={"login": "x"})))
        self.assertIsNone(saved_login(self.record(settings={"login": [{**LOGIN[0], "path": "/etc"}]})))

    def test_the_start_plan_has_no_steps(self):
        plain = site_plan(self.record())
        with_steps = site_plan(self.record(settings={"login": LOGIN}))
        self.assertEqual(with_steps, plain)
        self.assertNotIn("LOGIN_EMAIL", json.dumps(with_steps))


class SetupFileTests(Case):
    FILE = {"path": "inc/config.php", "text": "<?php $a = 1;\n"}

    def save(self, files):
        return save_choice(self.store, self.folder, OWNER, "standalone", {"setup_files": files})

    def test_valid_files_are_saved_kept_and_removed(self):
        self.save([self.FILE])
        save_choice(self.store, self.folder, OWNER, "standalone", {"sql_file": ""})
        self.assertEqual(saved_setup_files(self.saved()), [self.FILE])
        self.save(None)
        self.assertNotIn("setup_files", self.saved()["settings"])

    def test_bad_files_save_nothing(self):
        self.save([self.FILE])
        before = self.saved()
        for bad, part in (([{**self.FILE, "path": path}], "path") for path in
                          ("", "/etc/passwd", "../x.php", "a/../../x", "a\\b", "C:/x", "a//b", "x" * 301)):
            with self.assertRaisesRegex(ValueError, part):
                self.save(bad)
        for bad, part in (([self.FILE] * 2, "same path"), ([{**self.FILE, "text": ""}], "needs text"),
                          ([{**self.FILE, "text": "a\0b"}], "needs text"), ([], "at most 3"), ("x", "at most 3"),
                          ([{**self.FILE, "text": "x" * (64 * 1024 + 1)}], "larger than 64 KB"),
                          ([{**self.FILE, "path": "a%d.php" % number} for number in range(4)], "at most 3"),
                          ([{**self.FILE, "text": "\ud800"}], "cannot be saved")):
            with self.assertRaisesRegex(ValueError, part):
                self.save(bad)
        self.assertEqual(self.saved(), before)

    def test_the_start_plan_has_the_archive_paths(self):
        root = APP["web_root"] + "/" if APP["web_root"] else ""
        plan, problems = site_plan(self.record(settings={"setup_files": [self.FILE]}))
        self.assertEqual((problems, plan["setup_files"]), ([], [{**self.FILE, "path": root + self.FILE["path"]}]))
        self.assertNotIn("setup_files", site_plan(self.record())[0])
        # An unusable record of an earlier or changed version does not stop the start.
        self.assertNotIn("setup_files", site_plan(self.record(settings={"setup_files": [{"path": "/x"}]}))[0])


class SavedDatabaseTests(Case):
    SAVED = {"sha256": "a" * 64, "bytes": 2048, "time": 1798768000}

    def save(self, saved):
        return save_choice(self.store, self.folder, OWNER, "standalone", {"saved_database": saved})

    def test_saved_kept_and_removed(self):
        self.save(self.SAVED)
        record = save_choice(self.store, self.folder, OWNER, "standalone", {"sql_file": ""})
        self.assertEqual(record["settings"]["saved_database"], self.SAVED)
        for bad in ({**self.SAVED, "sha256": "x"}, {**self.SAVED, "bytes": 0}, {"sha256": "a" * 64}, "x"):
            with self.assertRaises(ValueError):
                self.save(bad)
        self.assertEqual(site_plan(self.saved())[0]["saved_database"], "a" * 64)
        self.assertNotIn("saved_database", self.save(None)["settings"])
        self.assertNotIn("saved_database", site_plan(self.saved())[0])


class PlanTests(Case):
    def plan(self, php=None, app=None, **changes):
        record = self.record(**changes)
        record["app"].update(app or {})
        return site_plan(record, php)

    def refused(self, fragment, php=None, app=None, **changes):
        plan, problems = self.plan(php, app, **changes)
        self.assertIsNone(plan)
        self.assertIn(fragment, " ".join(problems))
        self.assertNotIn(SECRET, " ".join(problems))

    def test_php_minimum_and_sample_configuration(self):
        copied = {"from": "c-sample.php", "to": "c.php"}
        plan, _ = self.plan(app={"php_minimum": "8.4", "config_copy": copied})
        self.assertEqual((plan["php"], plan["php_source"], plan["config_copy"]), ("8.4", "composer", copied))
        self.assertEqual(self.plan("8.1", app={"php_minimum": "8.4"})[0]["php_source"], "operator")
        self.assertNotIn("config_copy", self.plan()[0])

    def test_resolved_plan(self):
        plan, problems = self.plan()
        self.assertEqual(problems, [])
        self.assertIsNone(cp.validate_app(plan))
        self.assertEqual(plan["database"], {"host": "localhost", "port": 3306, "user": "root", "password": SECRET,
                                            "name": "shopping"})
        self.assertEqual((plan["env"], plan["sql_file"], plan["sql_mode"], plan["sql_server"]),
                         ({"DB_PASS": "password"}, CANDIDATE["path"], CANDIDATE["sql_mode"], CANDIDATE["server"]))

    def test_php_version_and_its_source(self):
        plan = self.plan("7.4")[0]
        self.assertEqual((plan["php"], plan["php_source"]), ("7.4", "operator"))
        plan = self.plan()[0]
        self.assertEqual((plan["php"], plan["php_source"]), ("8.2", "sql file"))
        plan = self.plan(settings={"sql_file": ""})[0]
        self.assertEqual((plan["php"], plan["php_source"], plan["sql_file"], plan["sql_mode"]),
                         ("8.3", "default", None, None))
        self.refused("PHP versions", php="5.6")

    def test_problems(self):
        detected = {"type": "wordpress_plugin", "reason": "r", "evidence": [], "plugin": None}
        self.refused("Standalone app", detected=detected)
        self.assertEqual(self.plan(detected=detected, choice="standalone")[1], [])
        self.refused("Standalone app", choice="wordpress_plugin")
        self.assertIsNone(site_plan(self.record(app=None))[0])
        self.refused("PostgreSQL is not supported.", app={"unsupported": "PostgreSQL is not supported."})
        self.refused("PHP pages", app={"web_root": None})
        self.refused("web root", app={"web_root": "../x"})
        ask = {**APP["connection"], "state": "ask", "values": {}}
        self.refused("Enter the database host", app={"connection": ask})
        own = {"host": "localhost", "port": 3306, "user": "u", "password": "", "name": "shop"}
        self.assertEqual(self.plan(app={"connection": ask}, settings={"database": own})[0]["database"], own)
        partial = {**APP["connection"], "values": {"user": "root"}}
        self.refused("Enter the database settings", app={"connection": partial})
        remote = {**APP["connection"], "values": {"host": "10.0.0.1", "user": "u", "name": "n"}}
        self.refused("fixed IP address", app={"connection": remote})
        sql = {**APP["sql"], "state": "ask", "file": None}
        self.refused("Select the SQL file", app={"sql": sql})
        self.assertIsNone(self.plan(app={"sql": sql}, settings={"sql_file": ""})[0]["sql_file"])
        chosen = self.plan(app={"sql": sql}, settings={"sql_file": CANDIDATE["path"]})[0]
        self.assertEqual(chosen["sql_file"], CANDIDATE["path"])

    def test_settings_read_from_the_environment(self):
        env = {"DB_HOST": "host", "DB_PORT": "port", "DB_USER": "user", "DB_PASS": "password", "DB_NAME": "name"}
        connection = {**APP["connection"], "values": {}, "env": env}
        plan = self.plan(app={"connection": connection})[0]
        self.assertEqual(plan["database"], {"host": "localhost", "port": 3306, "user": "app", "password": "",
                                            "name": "app"})
        self.assertEqual(plan["env"], env)
        # A value in the code wins over the default, and the owner's settings win over both.
        partly = {**connection, "values": {"user": "root", "name": "shop"}, "env": {"DB_PASS": "password"}}
        plan = self.plan(app={"connection": partly})[0]
        self.assertEqual((plan["database"]["user"], plan["database"]["password"]), ("root", ""))
        own = {"host": "db", "port": 3310, "user": "u", "password": "p", "name": "n"}
        for state in ("resolved", "ask"):
            plan = self.plan(app={"connection": {**connection, "state": state}}, settings={"database": own})[0]
            self.assertEqual((plan["database"], plan["env"]), (own, env), state)
        self.refused("Enter the database host", app={"connection": {**connection, "state": "ask"}})
        # A field that neither the code nor the environment names is still a question.
        self.refused("Enter the database settings", app={"connection": {**partly, "values": {}}})

    def test_an_environment_name_that_cannot_be_set(self):
        connection = {**APP["connection"], "env": {"LD_PRELOAD": "password"}}
        plan, problems = self.plan(app={"connection": connection})
        self.assertIsNone(plan)
        self.assertIn("LD_PRELOAD", problems[0])
        self.assertNotIn(SECRET, " ".join(problems))

    def test_no_sql_and_no_database_do_not_block(self):
        none = {"state": "none", "file": None, "reason": "", "candidates": []}
        plan = self.plan(app={"sql": none})[0]
        self.assertIsNone(plan["sql_file"])
        self.assertIsNotNone(plan["database"])
        connection = {**APP["connection"], "state": "none", "values": {}}
        plan, problems = self.plan(app={"connection": connection})
        self.assertEqual((problems, plan["database"], plan["env"], plan["sql_file"]), ([], None, {}, None))


REAL_APPLICATION = {
    "site/config.php": "<?php\n$con = mysqli_connect(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASS'), "
                       "getenv('DB_NAME'));\n",
    "site/index.php": "<?php\ninclude 'config.php';\n$id = (int) $_GET['id'];\nmysqli_query($con, \"SELECT * FROM items WHERE id = $id\");\n",
    "site/schema.sql": "CREATE TABLE items (id int);\n",
}


class RealDetectionTests(unittest.TestCase):
    """The upload of a small application through the real detector and archive reader, up to the start plan."""

    def test_upload_to_start_plan(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root) / ("site-" + "a" * 32)
            folder.mkdir()
            archive = folder / "site.zip"
            with ZipFile(archive, "w") as bundle:
                for name, content in REAL_APPLICATION.items():
                    bundle.writestr(name, content)
            (folder / cp.UPLOAD_NAME).write_text(json.dumps(
                {"schema": 1, "file": "site.zip", "sha256": sha256(archive.read_bytes()).hexdigest()}))
            (folder / ".owner").write_text(OWNER, encoding="utf-8")
            record_project(folder, archive)
            record = project_for(RevisionStore(Path(root)), folder, OWNER)
            self.assertEqual(effective_type(record), "standalone", record["detected"])
            plan, problems = site_plan(record)
            self.assertEqual(problems, [])
            self.assertEqual((plan["web_root"], plan["sql_file"]), ("site", "site/schema.sql"))
            self.assertEqual(plan["env"], {"DB_HOST": "host", "DB_USER": "user", "DB_PASS": "password",
                                           "DB_NAME": "name"})
            self.assertEqual((plan["database"]["user"], plan["database"]["name"]), ("app", "app"))


class Broker(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path):
        self.connected = True
        self.starts, self.closes, self.order = [], [], []
        self.start_script = lambda body: (200, open_result(body["run_id"]))
        self.close_script = lambda body: (200, {"closed": True, "removed": 3})
        super().__init__(path, Handler)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, status, data):
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.send_json(200, {"connected": self.server.connected})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        server = self.server
        server.order.append(self.path)
        if self.path == "/confirm/start":
            server.starts.append(body)
            self.send_json(*server.start_script(body))
        elif self.path == "/confirm/close":
            server.closes.append(body["run_id"])
            self.send_json(*server.close_script(body))
        else:
            self.send_json(404, {})


def open_result(run_id):
    return cp.make_start_result(run_id, "open", environment={"php": "8.2"}, sandbox=SANDBOX, setup_log="imported")


@unittest.skipUnless(hasattr(socketserver, "UnixStreamServer"), "Unix sockets")
class JobTests(Case):
    def setUp(self):
        super().setUp()
        directory = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, directory, True)
        self.sock = os.path.join(directory, "b.sock")
        self.server = Broker(self.sock)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (self.server.shutdown(), self.server.server_close()))
        for name in ("RETRY_DELAY", "HELPER_WAIT"):
            patcher = patch.object(finding_confirm, name, 0)
            patcher.start()
            self.addCleanup(patcher.stop)

    def open(self, php=None):
        return open_site(self.folder, OWNER, php, socket_path=self.sock)

    def failed(self, reason):
        self.assertEqual(self.open(), "failed")
        site = read_site(self.folder)
        self.assertEqual((site["state"], site["reason"], site["sandbox"]), ("failed", reason, None))
        self.assertTrue(site["detail"])
        return site

    def test_open(self):
        states = []
        self.server.start_script = lambda body: states.append(read_site(self.folder)["state"]) \
            or (200, open_result(body["run_id"]))
        with self.assertNoLogs(level=logging.DEBUG):
            self.assertEqual(self.open("8.1"), "open")
        self.assertEqual(states, ["running"])
        body = self.server.starts[0]
        self.assertIsNone(cp.validate_start_request(body))
        self.assertEqual((body["revision"], body["archive"], body["archive_sha256"], body["app"]["php"]),
                         (self.folder.name, "shop.zip", self.digest, "8.1"))
        site = read_site(self.folder)
        self.assertEqual((site["state"], site["run_id"], site["reason"], site["environment"], site["setup_log"]),
                         ("open", body["run_id"], None, {"php": "8.2"}, "imported"))
        self.assertEqual(site["sandbox"], {**SANDBOX, "run_id": body["run_id"]})
        self.assertNotIn(SECRET, (self.folder / SITE_NAME).read_text(encoding="utf-8"))
        self.assertTrue(site["finished"] >= site["started"])

    def test_statements_repair_and_report(self):
        self.assertEqual(self.open(), "open")
        check = self.server.starts[0]["schema_check"]
        self.assertEqual(set(check), {"statements", "creates", "omitted", "repair"})
        self.assertIs(check["repair"], False)
        self.assertIsNone(read_site(self.folder)["schema_report"])
        report = {"complete": True, "reason": "", "repaired": True, "checked": 1, "not_checked": 0, "problems": [],
                  "additions": [{"table": "cart", "column": None, "at": [{"path": "a.php", "line": 1}]}], "broken": []}
        self.server.start_script = lambda body: (200, {**open_result(body["run_id"]), "schema": report})
        self.assertEqual(open_site(self.folder, OWNER, socket_path=self.sock, repair=True), "open")
        self.assertIs(self.server.starts[1]["schema_check"]["repair"], True)
        self.assertEqual(read_site(self.folder)["schema_report"], report)
        self.assertIs(read_site(self.folder)["sandbox"]["repaired"], True)
        # A new start that fails before the service answers keeps the mark of the repaired sandbox.
        self.server.connected = False
        self.assertEqual(self.open(), "failed")
        site = read_site(self.folder)
        self.assertEqual((site["schema_report"], site["sandbox"]["repaired"]), (None, True))

    def test_statements_that_cannot_be_read(self):
        with patch.object(sql_statements, "collect_statements", side_effect=RuntimeError("secret")), \
                self.assertLogs(site_sandbox.log, logging.WARNING) as logs:
            self.assertEqual(self.open(), "open")
            self.assertNotIn("schema_check", self.server.starts[0])
            self.assertEqual(open_site(self.folder, OWNER, socket_path=self.sock, repair=True), "failed")
        self.assertNotIn("secret", "".join(logs.output))
        self.assertEqual(read_site(self.folder)["reason"], "schema_repair_failed")
        self.assertEqual(len(self.server.starts), 1)

    def test_statements_fit_in_the_request(self):
        many = {"statements": [{"path": "a.php", "line": 1, "sql": "\u00e9" * 8000, "reason": None}] * 50,
                "creates": [], "omitted": 2}
        with patch.object(sql_statements, "collect_statements", return_value=many):
            self.assertEqual(self.open(), "open")
        body = self.server.starts[0]
        self.assertIsNone(cp.validate_start_request(body))
        self.assertEqual(len(body["schema_check"]["statements"]) + body["schema_check"]["omitted"], 52)
        self.assertGreater(body["schema_check"]["omitted"], 2)

    def test_each_failure_of_the_transport_and_the_service(self):
        for status, reason in ((503, "busy"), (404, "helper_unavailable"), (400, "invalid_response"),
                               (502, "sandbox_failed")):
            self.server.start_script = lambda body, status=status: (status, {})
            with patch.object(site_sandbox, "CONFIRM_TIMEOUT", 0):
                self.failed(reason)
        self.server.start_script = lambda body: (200, {"state": "open"})
        self.failed("invalid_response")
        self.server.start_script = lambda body: (200, cp.make_start_result(
            body["run_id"], "failed", "sql_import_failed", "Line 3.", setup_log="ERROR"))
        site = self.failed("sql_import_failed")
        self.assertEqual((site["detail"], site["setup_log"], site["run_id"]),
                         ("Line 3.", "ERROR", self.server.starts[-1]["run_id"]))
        for status, reason in ((-1, "timeout"), (0, "helper_unavailable")):
            with patch.object(finding_confirm, "_call", lambda *args, status=status, **kw: (status, None)):
                self.failed(reason)

    def test_failures_before_the_service_is_asked(self):
        self.server.connected = False
        self.failed("helper_unavailable")
        self.server.connected = True
        with patch.dict(os.environ, {"CODEVISOR_CLOUD_SOCKET": ""}):
            self.assertEqual(open_site(self.folder, OWNER), "failed")
        self.write(PROJECT_NAME, self.record(choice="wordpress_plugin"))
        self.assertIn("Standalone app", self.failed("unsupported_environment")["detail"])
        self.archive.write_bytes(b"tampered")
        self.failed("digest_mismatch")
        self.assertEqual(self.server.order, [])

    def test_second_start_ends_the_first_sandbox_first(self):
        self.assertEqual(self.open(), "open")
        first = read_site(self.folder)["run_id"]
        self.assertEqual(self.open(), "open")
        self.assertEqual(self.server.closes, [first])
        self.assertEqual(self.server.order, ["/confirm/start", "/confirm/close", "/confirm/start"])
        self.assertEqual(finding_confirm.read_closed_sandboxes(self.folder), {first})
        self.assertEqual(read_site(self.folder)["state"], "open")

    def test_an_earlier_sandbox_that_cannot_be_closed_keeps_its_link_when_the_start_fails(self):
        self.assertEqual(self.open(), "open")
        first = read_site(self.folder)["run_id"]
        self.server.close_script = lambda body: (200, {"closed": False, "removed": 0})
        self.server.start_script = lambda body: (502, {})
        self.assertEqual(self.open(), "failed")
        site = read_site(self.folder)
        self.assertEqual((site["state"], site["run_id"], site["sandbox"]["run_id"]), ("failed", first, first))

    def test_a_busy_service_is_asked_again_to_close(self):
        self.assertEqual(self.open(), "open")
        answers = iter([(503, {}), (200, {"closed": True, "removed": 1})])
        self.server.close_script = lambda body: next(answers)
        self.assertEqual(self.open(), "open")
        self.assertEqual(len(self.server.closes), 2)

    def test_revision_deleted_while_starting_closes_the_new_sandbox(self):
        def start(body):
            shutil.rmtree(self.folder)
            return 200, open_result(body["run_id"])

        self.server.start_script = start
        with self.assertLogs(site_sandbox.log, logging.WARNING) as logs:
            self.assertEqual(self.open(), "stale")
        self.assertEqual(self.server.closes, [self.server.starts[0]["run_id"]])
        self.assertNotIn(SECRET, "\n".join(logs.output))

    def test_owner_changes(self):
        with self.assertLogs(site_sandbox.log, logging.WARNING):
            self.assertEqual(open_site(self.folder, "other", socket_path=self.sock), "stale")
        self.assertEqual(self.server.order, [])
        self.assertFalse((self.folder / SITE_NAME).exists())

        def start(body):
            (self.folder / ".owner").write_text("other", encoding="utf-8")
            return 200, open_result(body["run_id"])

        self.server.start_script = start
        with self.assertLogs(site_sandbox.log, logging.WARNING):
            self.assertEqual(self.open(), "stale")
        self.assertEqual(self.server.closes, [self.server.starts[0]["run_id"]])


class SiteRecordTests(Case):
    def site(self, state, **fields):
        self.write(SITE_NAME, {"schema": 1, "state": state, "updated": time.time(), **fields})
        return read_site(self.folder)

    def test_missing_and_corrupt_records(self):
        self.assertIsNone(read_site(self.folder))
        for content in ("x", "[]", json.dumps({"schema": 2, "state": "open"}),
                        json.dumps({"schema": 1, "state": "?"})):
            (self.folder / SITE_NAME).write_text(content, encoding="utf-8")
            self.assertIsNone(read_site(self.folder), content)

    def test_ended_and_old_records(self):
        run_id = "cd" * 16
        self.assertEqual(self.site("open", run_id=run_id)["state"], "open")
        self.assertEqual(self.site("queued")["state"], "queued")
        for state in ("queued", "running"):
            old = self.site(state, updated=time.time() - site_sandbox.JOB_TIMEOUT - 1)
            self.assertEqual((old["state"], old["reason"]), ("failed", "timeout"))
        finding_confirm.mark_sandbox_closed(self.store, self.folder.name, OWNER, run_id)
        self.assertEqual(self.site("open", run_id=run_id)["state"], "ended")
        self.assertEqual(self.site("running", run_id=run_id)["state"], "running")

    def test_enqueue(self):
        queue = Mock()
        link = {"run_id": "cd" * 16, "sandbox": SANDBOX}
        self.site("open", **link)
        with patch.object(site_sandbox, "site_active", return_value=False):
            self.assertTrue(enqueue_site(self.folder, OWNER, "8.1", queue=queue))
        site = read_site(self.folder)
        # The queued record keeps the link to the sandbox that the job has to end.
        self.assertEqual((site["state"], site["run_id"], site["sandbox"]), ("queued", link["run_id"], SANDBOX))
        args, kwargs = queue.enqueue_call.call_args
        self.assertIs(args[0], open_site)
        self.assertEqual((kwargs["args"], kwargs["kwargs"], kwargs["job_id"]),
                         ((str(self.folder), OWNER), {"php": "8.1"}, site_sandbox.site_job_id(self.folder.name)))
        self.assertTrue(kwargs["job_id"].startswith("site-"))
        with patch.object(site_sandbox, "site_active", return_value=False):
            enqueue_site(self.folder, OWNER, repair=True, queue=queue)
        self.assertEqual(queue.enqueue_call.call_args.kwargs["kwargs"], {"repair": True})

    def test_enqueue_refused(self):
        queue = Mock()
        with patch.object(site_sandbox, "site_active", return_value=True):
            self.assertFalse(enqueue_site(self.folder, OWNER, queue=queue))
        with patch.object(site_sandbox, "site_active", return_value=False), self.assertLogs(site_sandbox.log):
            self.assertFalse(enqueue_site(self.folder, "other", queue=queue))
        queue.enqueue_call.assert_not_called()
        self.assertIsNone(read_site(self.folder))
        queue.enqueue_call.side_effect = OSError("redis")
        with patch.object(site_sandbox, "site_active", return_value=False), self.assertLogs(site_sandbox.log):
            self.assertFalse(enqueue_site(self.folder, OWNER, queue=queue))
        self.assertEqual(read_site(self.folder)["state"], "failed")


if __name__ == "__main__":
    unittest.main()
