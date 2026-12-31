"""Saved projects stay available after a browser or stack restart, until the owner deletes them."""

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from codevisor.pipeline.revision_store import RevisionStore, publish_owner
from codevisor.web.app import app
from tests.http_support import request_headers


START_WEB = Path(__file__).resolve().parents[1] / "docker" / "start-web.sh"


class PersistentSessionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True, "ISOLATED_WORKER": False})
        config.start()
        self.addCleanup(config.stop)
        self.browser = app.test_client()

    def publish(self, client, name):
        with client.session_transaction() as session:
            owner = session["owner"]
        (self.root / name).mkdir()
        publish_owner(self.root / name, owner)

    def test_the_cookie_outlives_the_browser_and_opens_the_same_projects(self):
        response = self.browser.get("/")
        cookie = self.browser.get_cookie("session")
        self.assertGreater(cookie.expires, datetime.now(timezone.utc) + timedelta(days=364))
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        self.publish(self.browser, "saved-project")

        reopened = app.test_client()
        reopened.set_cookie("session", cookie.value)
        self.assertIn(b"saved-project", reopened.get("/").data)
        self.assertNotIn(b"saved-project", app.test_client().get("/").data)

    def test_a_page_upgrades_a_session_from_before_this_change_and_a_poll_sends_no_cookie(self):
        with self.browser.session_transaction() as session:
            session["owner"] = "earlier-owner"
        self.assertIsNone(self.browser.get_cookie("session").expires)
        self.browser.get("/")
        self.assertIsNotNone(self.browser.get_cookie("session").expires)
        with self.browser.session_transaction() as session:
            self.assertEqual(session["owner"], "earlier-owner")
        self.assertNotIn("Set-Cookie", self.browser.get("/connect/status").headers)

    def test_the_shared_owner_setting_shows_all_browsers_the_same_projects(self):
        request_headers(self.browser)
        self.publish(self.browser, "earlier-project")
        self.assertEqual(RevisionStore(self.root).share(), ["earlier-project"])
        self.assertNotIn(b"earlier-project", self.browser.get("/").data)

        visitor = app.test_client()
        with patch.dict(app.config, {"SHARED_OWNER": True}):
            self.assertIn(b"earlier-project", self.browser.get("/").data)
            self.assertIn(b"earlier-project", visitor.get("/").data)
            self.assertIsNotNone(visitor.get_cookie("session").expires)
            self.assertNotIn("Set-Cookie", visitor.get("/connect/status").headers)
            self.assertEqual(app.test_client().post("/projects/delete-all").status_code, 403)
        self.assertNotIn(b"earlier-project", visitor.get("/").data)

    def test_delete_all_removes_only_the_projects_of_this_browser(self):
        visitor = app.test_client()
        headers = request_headers(self.browser)
        request_headers(visitor)
        for name in ("first", "second"):
            self.publish(self.browser, name)
        self.publish(visitor, "other")
        self.assertIn(b"Delete all projects", self.browser.get("/").data)

        self.assertEqual(self.browser.post("/projects/delete-all").status_code, 403)
        self.assertTrue((self.root / "first").is_dir())
        self.assertEqual(self.browser.post("/projects/delete-all", headers=headers).status_code, 302)
        self.assertFalse((self.root / "first").exists())
        self.assertFalse((self.root / "second").exists())
        self.assertTrue((self.root / "other").is_dir())
        self.assertNotIn(b"Delete all projects", self.browser.get("/").data)


@unittest.skipIf(os.name == "nt", "The start script runs in the Linux image.")
class SessionKeyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.key_file = self.root / "secret-key"
        server = self.root / "gunicorn"
        server.write_text("#!/bin/sh\nprintf %s \"$SECRET_KEY\"\n")
        server.chmod(0o755)

    def start(self, key=""):
        env = {**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}", "SECRET_KEY": key,
               "CODEVISOR_KEY_FILE": str(self.key_file)}
        return subprocess.run(["sh", str(START_WEB)], env=env, capture_output=True, text=True)

    def test_a_generated_key_is_private_and_stays_the_same(self):
        first = self.start().stdout
        self.assertGreaterEqual(len(first), 32)
        self.assertEqual(self.start().stdout, first)
        self.assertEqual(self.key_file.stat().st_mode & 0o777, 0o600)

    def test_a_supplied_key_is_kept_for_a_start_without_one(self):
        self.start()
        self.assertEqual(self.start("k" * 40).stdout, "k" * 40)
        self.assertEqual(self.start().stdout, "k" * 40)

    def test_a_short_key_stops_the_start_and_keeps_the_saved_key(self):
        saved = self.start().stdout
        self.assertEqual(self.start("short").returncode, 2)
        self.assertEqual(self.start().stdout, saved)


if __name__ == "__main__":
    unittest.main()
