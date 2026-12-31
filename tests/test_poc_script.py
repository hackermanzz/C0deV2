"""The PoC library against a real HTTP server on the loopback address: a small WordPress-like and plain PHP-like site."""

import contextlib
import copy
import html
import http.server
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

from codevisor.sandbox import confirm_harness
from codevisor.sandbox import poc_script

TOKEN = "0123456789"
PASSWORD = "secret-Passw0rd"
COOKIE = "sessionvalue1234567890"
WP_LOGIN = [{"method": "POST", "path": "wp-login.php", "params": [
    {"name": "log", "value": "{{LOGIN_NAME}}"}, {"name": "pwd", "value": "{{LOGIN_PASSWORD}}"}]}]
REGISTER = [
    {"method": "POST", "path": "register.php", "params": [{"name": "email", "value": "{{LOGIN_EMAIL}}"},
                                                         {"name": "password", "value": "{{LOGIN_PASSWORD}}"}]},
    {"method": "POST", "path": "login.php", "params": [{"name": "email", "value": "{{LOGIN_EMAIL}}"},
                                                      {"name": "password", "value": "{{LOGIN_PASSWORD}}"}]}]


class Handler(http.server.BaseHTTPRequestHandler):
    """The behaviour is in server.pages: {path: function(request) -> (status, headers, body)}."""

    def serve(self):
        parts = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("content-length") or 0)
        request = {"method": self.command, "path": parts.path, "query": dict(urllib.parse.parse_qsl(parts.query)),
                   "text": self.rfile.read(length).decode(), "headers": self.headers,
                   "cookie": self.headers.get("cookie") or ""}
        request["body"] = dict(urllib.parse.parse_qsl(request["text"]))
        self.server.hits.append(request)
        page = self.server.pages.get(parts.path)
        status, headers, body = page(request) if page else (404, [], "missing")
        self.send_response(status)
        if not any(name.lower() == "content-type" for name, _ in headers):
            self.send_header("Content-Type", "text/html; charset=utf-8")
        for name, value in headers:
            self.send_header(name, value)
        data = body.encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        with contextlib.suppress(ConnectionError):  # the script stops reading at its cap
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = serve

    def log_message(self, *args):
        pass


def start_server(test):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.pages, server.hits = {}, []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return server


def wp_pages(prefix=""):
    """wp-login.php with the test cookie and a hidden field, and the REST token page."""
    def login(request):
        if request["method"] == "GET":
            return 200, [("Set-Cookie", "wordpress_test_cookie=check; path=/")], (
                '<form><input name=log><input name=pwd><input type=hidden name=testcookie value=1></form>')
        body = request["body"]
        if body.get("pwd") == PASSWORD and body.get("testcookie") == "1" \
                and "wordpress_test_cookie" in request["cookie"]:
            return 302, [("Set-Cookie", "wordpress_logged_in=%s; path=/" % COOKIE), ("Location", "/wp-admin/")], ""
        return 200, [], "wrong password"

    def ajax(request):
        if "wordpress_logged_in" in request["cookie"]:
            return 200, [], TOKEN
        return 400, [], "0"

    return {prefix + "/wp-login.php": login, prefix + "/wp-admin/admin-ajax.php": ajax}


def plan(check="html_marker", method="GET", query=None, **over):
    defaults = {"html_marker": {"q": "{{MARKER_TAG}}"}, "redirect": {"to": "{{MARKER_URL}}"},
                "file_read": {"file": "{{MARKER_FILE}}"}, "differential_content": {"id": "{{POST_ID}}"}}
    inputs = {"file_read": ["MARKER_FILE", "EXPECT"], "differential_content": ["POST_ID", "EXPECT"]}.get(check, [])
    return dict({"schema": 1, "finding": "F" + "0" * 16, "class": "xss", "title": "A title", "platform": "standalone",
                 "software": "Standalone application", "tested": "PHP 8.3", "role": "anonymous", "login": None,
                 "rest_token": False, "page_token": None,
                 "request": {"method": method, "path": "page.php",
                             "query": defaults[check] if query is None else query, "body": None, "json": None},
                 "check": check, "inputs": inputs, "preconditions": []}, **over)


def wp_plan(**over):
    return plan(platform="wordpress", role="subscriber", login={"registers": False, "steps": WP_LOGIN}, **over)


class FakeInput(io.StringIO):
    def __init__(self, tty, text=""):
        super().__init__(text)
        self.tty = tty

    def isatty(self):
        return self.tty


class PocCase(unittest.TestCase):
    def setUp(self):
        self.server = start_server(self)
        self.target = "http://127.0.0.1:%d/" % self.server.server_port
        patcher = mock.patch.dict(os.environ, {"no_proxy": "127.0.0.1"})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("POC_PASSWORD", None)

    def page(self, function, path="/page.php"):
        self.server.pages[path] = function

    def echo(self, name="q", escape=False, kind="text/html"):
        def page(request):
            value = request["query"].get(name) or request["body"].get(name) or ""
            return 200, [("Content-Type", kind)], "<p>%s</p>" % (html.escape(value) if escape else value)
        self.page(page)

    def run_poc(self, data, *arguments, password=None, tty=False, answer="", target=None):
        output = io.StringIO()
        environment = {} if password is None else {"POC_PASSWORD": password}
        arguments = ["--target", target or self.target, *arguments]
        with mock.patch.object(poc_script, "PLAN", data), mock.patch.dict(os.environ, environment), \
                mock.patch.object(sys, "stdin", FakeInput(tty, answer)), contextlib.redirect_stdout(output), \
                mock.patch("builtins.input", lambda prompt: answer):
            code = poc_script.main(arguments)
        return code, output.getvalue()

    def assertResult(self, result, code, output):
        self.assertEqual((code, output.splitlines()[-1]),
                         ({"reproduced": 0, "not reproduced": 1, "error": 2}[result], "RESULT: " + result), output)


class Checks(PocCase):
    def test_html_marker(self):
        self.echo()
        code, output = self.run_poc(plan())
        self.assertResult("reproduced", code, output)
        control, marker = self.server.hits
        self.assertNotEqual(control["query"]["q"], marker["query"]["q"])
        self.assertRegex(marker["query"]["q"], r"^<cvm-([0-9a-f]{16})></cvm-\1>$")
        self.assertEqual(marker["headers"]["user-agent"], "codevisor-poc")
        for number in range(1, 7):
            self.assertIn("[%d/6]" % number, output)
        self.assertIn("nothing to remove", output)

    def test_html_marker_not_reproduced(self):
        for options, words in (({"escape": True}, "escaped"), ({"kind": "application/json"}, "not HTML"),
                               ({"name": "other"}, "not in the answer")):
            self.echo(**options)
            code, output = self.run_poc(plan())
            self.assertResult("not reproduced", code, output)
            self.assertIn(words, output)

    def test_control_that_already_shows_the_marker(self):
        tag = "<cvm-0000000000000000></cvm-0000000000000000>"
        answer = {"status": 200, "headers": {}, "body": tag}
        self.assertFalse(poc_script.check_result(plan(), {"MARKER_TAG": tag}, answer, answer)[0])
        self.page(lambda request: (200, [], "the secret"))
        code, output = self.run_poc(plan("file_read"), "--file", "/tmp/a", "--expect", "secret")
        self.assertResult("not reproduced", code, output)
        self.assertIn("control answer already", output)

    def test_redirect_is_read_and_not_followed(self):
        other = start_server(self)
        self.page(lambda request: (302, [("Location", request["query"]["to"])], ""))
        code, output = self.run_poc(plan("redirect"))
        self.assertResult("reproduced", code, output)
        away = "http://127.0.0.1:%d/x" % other.server_port
        self.page(lambda request: (302, [("Location", away)], ""))
        code, output = self.run_poc(plan("redirect"))
        self.assertResult("not reproduced", code, output)
        self.assertEqual(other.hits, [])
        self.assertEqual(len(self.server.hits), 4)
        self.page(lambda request: (200, [("Location", request["query"]["to"])], ""))
        self.assertResult("not reproduced", *self.run_poc(plan("redirect")))

    def test_file_read(self):
        self.page(lambda request: (200, [], "root:x:0" if request["query"]["file"] == "/etc/passwd" else "none"))
        code, output = self.run_poc(plan("file_read"), "--file=/etc/passwd", "--expect=root:x:")
        self.assertResult("reproduced", code, output)
        self.assertRegex(self.server.hits[0]["query"]["file"], r"^/etc/passwd\.[0-9a-f]{8}$")
        self.assertResult("not reproduced", *self.run_poc(plan("file_read"), "--file=/etc/passwd", "--expect=absent"))

    def test_differential_content_without_expect_in_request_has_no_control(self):
        self.page(lambda request: (200, [], "private text of post %s" % request["query"]["id"]))
        code, output = self.run_poc(plan("differential_content"), "--post-id", "7", "--expect", "post 7")
        self.assertResult("reproduced", code, output)
        self.assertEqual(len(self.server.hits), 1)
        self.assertResult("not reproduced", *self.run_poc(plan("differential_content"), "--post-id=8",
                                                          "--expect=post 7"))

    def test_differential_content_with_expect_in_request(self):
        data = plan("differential_content", query={"s": "{{EXPECT}}"}, inputs=["EXPECT"])
        self.page(lambda request: (200, [], "found: hidden words" if request["query"]["s"] == "hidden words" else ""))
        code, output = self.run_poc(data, "--expect", "hidden words")
        self.assertResult("reproduced", code, output)
        control, marker = self.server.hits
        self.assertRegex(control["query"]["s"], r"^cvm[0-9a-f]{16}$")
        self.assertEqual(marker["query"]["s"], "hidden words")
        self.page(lambda request: (200, [], "nothing"))
        self.assertResult("not reproduced", *self.run_poc(data, "--expect", "hidden words"))
        self.echo("s")  # the page repeats its input
        code, output = self.run_poc(data, "--expect", "hidden words")
        self.assertResult("not reproduced", code, output)
        self.assertIn("repeats its input", output)


class Target(PocCase):
    def test_subfolder(self):
        self.page(lambda request: (200, [], request["query"]["q"]), "/shop/app/page.php")
        code, output = self.run_poc(plan(), target=self.target + "shop/app")
        self.assertResult("reproduced", code, output)
        self.assertEqual({hit["path"] for hit in self.server.hits}, {"/shop/app/page.php"})

    def test_a_path_cannot_leave_the_origin(self):
        session = poc_script.Session("http://host:81/folder")
        for path in ("//evil.example/x", "http://evil.example/", "@evil.example", "\\\\evil.example", ""):
            parts = urllib.parse.urlsplit(session.url(path))
            self.assertEqual((parts.scheme, parts.netloc), ("http", "host:81"), path)
            self.assertTrue(parts.path.startswith("/folder/"), path)

    def test_bad_target(self):
        for target in ("ftp://host/", "host/folder", "http://user:pw@host/", "http://host/?a=1", "http://host:x/",
                       "http://[", "http://host/a b"):
            code, output = self.run_poc(plan(), target=target)
            self.assertResult("error", code, output)
        self.assertEqual(self.server.hits, [])

    def test_body_cap(self):
        self.page(lambda request: (200, [], "a" * poc_script.MAX_BODY + request["query"]["q"]))
        code, output = self.run_poc(plan())
        self.assertResult("not reproduced", code, output)
        self.assertIn("%d characters" % poc_script.MAX_BODY, output)

    def test_nobody_listens(self):
        self.assertResult("error", *self.run_poc(plan(), target="http://127.0.0.1:1/"))

    def test_hostile_bytes_are_not_printed_raw(self):
        nasty = "\x1b]0;x\x07"
        self.page(lambda request: (302, [("Location", nasty), ("Set-Cookie", "a\x1bb=1")], nasty))
        code, output = self.run_poc(plan("redirect", title="t\x1b[2J", preconditions=["p\x1b"]))
        self.assertResult("not reproduced", code, output)
        self.assertNotIn("\x1b", output)
        self.page(lambda request: (200, [("Content-Type", "text/\x1bplain")], request["query"]["q"]))
        code, output = self.run_poc(plan())
        self.assertNotIn("\x1b", output)


class Login(PocCase):
    def setUp(self):
        super().setUp()
        self.server.pages.update(wp_pages())
        self.echo()

    def test_wordpress_login_and_rest_token(self):
        data = wp_plan(rest_token=True, method="POST")
        code, output = self.run_poc(data, "--user", "bob", "--yes", password=PASSWORD)
        self.assertResult("reproduced", code, output)
        requests = [hit for hit in self.server.hits if hit["path"] == "/page.php"]
        self.assertEqual([hit["headers"]["x-wp-nonce"] for hit in requests], [TOKEN, TOKEN])
        self.assertIn("wordpress_logged_in=" + COOKIE, requests[0]["cookie"])
        self.assertIn("'wordpress_logged_in'", output)
        for secret in (PASSWORD, COOKIE, TOKEN):
            self.assertNotIn(secret, output)

    def test_wrong_password(self):
        code, output = self.run_poc(wp_plan(), "--user=bob", password="not-it-at-all")
        self.assertResult("error", code, output)
        self.assertIn("The login failed", output)
        self.assertNotIn("not-it-at-all", output)
        self.assertNotIn("/page.php", [hit["path"] for hit in self.server.hits])

    def test_missing_account_data_sends_nothing(self):
        for arguments, password in (([], PASSWORD), (["--user=bob"], None), (["--user=bob", "--login-step=2"], "x")):
            self.assertResult("error", *self.run_poc(wp_plan(), *arguments, password=password))
        self.assertEqual(self.server.hits, [])

    def test_password_prompt(self):
        with mock.patch("getpass.getpass", return_value=PASSWORD):
            self.assertResult("reproduced", *self.run_poc(wp_plan(), "--user=bob", tty=True))


class Registration(PocCase):
    def setUp(self):
        super().setUp()
        self.echo()
        self.accounts = {}

        def register(request):
            if request["method"] == "GET":
                return 200, [], ('<form><input name=email><input name=password>'
                                 '<input type=hidden name=csrf value="a&amp;b"></form>')
            if request["body"].get("csrf") == "a&b":
                self.accounts[request["body"]["email"]] = request["body"]["password"]
            return 200, [], "ok"

        def login(request):
            body = request["body"]
            if body.get("email") and self.accounts.get(body["email"]) == body.get("password"):
                return 200, [("Set-Cookie", "PHPSESSID=%s" % COOKIE)], "in"
            return 200, [], '<form><input name=email><input name=password></form>'

        self.page(register, "/register.php")
        self.page(login, "/login.php")
        self.data = plan(role="registered", login={"registers": True, "steps": REGISTER})

    def posts(self):
        return [hit["path"] for hit in self.server.hits if hit["method"] == "POST"]

    def test_generated_account(self):
        code, output = self.run_poc(self.data, "--yes")
        self.assertResult("reproduced", code, output)
        (email, password), = self.accounts.items()
        self.assertRegex(email, r"^cvm_[a-z]{8}@example\.com$")
        cleanup = output.split("[6/6]")[1]
        self.assertIn(password, cleanup)
        self.assertIn(email, cleanup)
        self.assertEqual(output.count(password), 1)
        self.assertNotIn(COOKIE, output)
        self.assertIn("does not prove", output)

    def test_login_step_of_an_existing_account(self):
        self.accounts["ann@site.test"] = PASSWORD
        code, output = self.run_poc(self.data, "--user=ann@site.test", "--login-step=2", password=PASSWORD)
        self.assertResult("reproduced", code, output)  # a GET request and an existing account need no --yes
        self.assertEqual(self.posts(), ["/login.php"])
        self.assertNotIn("account to remove", output)
        self.assertNotIn(PASSWORD, output)
        self.assertIn("nothing to remove", output)

    def test_login_step_out_of_range(self):
        for number in ("0", "3", "x"):
            self.assertResult("error", *self.run_poc(self.data, "--user=ann", "--login-step", number, password="x"))
        self.assertEqual(self.server.hits, [])

    def test_no_cookie_fails_and_still_reports_the_account(self):
        self.page(lambda request: (200, [], "no"), "/login.php")
        code, output = self.run_poc(self.data, "--yes")
        self.assertResult("error", code, output)
        self.assertIn("no cookie", output)
        self.assertIn("account to remove", output)

    def test_no_terminal_and_no_yes_sends_nothing(self):
        for data in (self.data, plan(method="POST")):
            code, output = self.run_poc(data)
            self.assertResult("error", code, output)
            self.assertIn("--yes", output)
        self.assertEqual(self.server.hits, [])

    def test_answer_at_the_terminal(self):
        self.assertResult("error", *self.run_poc(plan(method="POST"), tty=True, answer="n"))
        self.assertEqual(self.server.hits, [])
        code, output = self.run_poc(plan(method="POST"), tty=True, answer="y")
        self.assertResult("reproduced", code, output)
        self.assertIn("sent, can have stored data: 'POST ", output)
        self.assertIn("markers to search for: cvm", output)


class PageToken(PocCase):
    NONCE = "a1b2c3d4e5"
    SOURCE = {"path": "form.php", "kind": "field", "name": "nonce", "object": None}

    def setUp(self):
        super().setUp()
        self.page(lambda request: (200, [], '<input name=nonce value=%s>' % self.NONCE), "/form.php")
        self.page(lambda request: (200, [], request["body"]["q"] if request["body"].get("nonce") == self.NONCE else "-"))
        self.data = plan(method="POST", query={}, page_token=self.SOURCE)
        self.data["request"]["body"] = {"q": "{{MARKER_TAG}}", "nonce": "{{TOKEN}}"}

    def test_token_of_a_page(self):
        code, output = self.run_poc(self.data, "--yes")
        self.assertResult("reproduced", code, output)
        self.assertEqual([hit["path"] for hit in self.server.hits], ["/form.php", "/page.php", "/page.php"])
        self.assertNotIn(self.NONCE, output)

    def test_token_in_the_query_is_not_printed(self):
        self.page(lambda request: (302, [("Location", "/x?n=" + request["query"]["nonce"])], ""))
        data = plan("redirect", method="POST", query={"nonce": "{{TOKEN}}", "to": "{{MARKER_URL}}"},
                    page_token=self.SOURCE)
        code, output = self.run_poc(data, "--yes")
        self.assertResult("not reproduced", code, output)
        self.assertNotIn(self.NONCE, output)

    def test_token_page_option(self):
        self.page(lambda request: (200, [], '<input name=nonce value=%s>' % self.NONCE), "/other/page")
        code, output = self.run_poc(self.data, "--yes", "--token-page", "other/page?x=1")
        self.assertResult("reproduced", code, output)
        self.assertEqual(self.server.hits[0]["query"], {"x": "1"})

    def test_page_without_the_token(self):
        code, output = self.run_poc(self.data, "--yes", "--token-page=gone.php")
        self.assertResult("error", code, output)
        self.assertIn("--token-page", output)
        self.assertEqual([hit["method"] for hit in self.server.hits], ["GET"])

    def test_bad_token_page(self):
        for path in ("/a", "http://evil/a", "a//b", "../a", "file:a"):
            self.assertResult("error", *self.run_poc(self.data, "--yes", "--token-page=" + path))
        self.assertEqual(self.server.hits, [])


class Options(PocCase):
    def test_missing_inputs_send_nothing(self):
        for check, arguments, option in (("file_read", ["--file=/a"], "--expect"),
                                         ("file_read", ["--expect=x"], "--file"),
                                         ("differential_content", ["--expect=x"], "--post-id"),
                                         ("differential_content", ["--expect=x", "--post-id=a1"], "--post-id")):
            code, output = self.run_poc(plan(check), *arguments)
            self.assertResult("error", code, output)
            self.assertIn(option, output)
        self.assertEqual(self.server.hits, [])

    def test_usage_errors(self):
        for arguments in (["--password=x"], ["--unknown"], ["--post-id"]):
            self.assertResult("error", *self.run_poc(plan(), *arguments))
        with mock.patch.object(poc_script, "PLAN", plan()), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(poc_script.main([]), 2)
        self.assertIn("--target", output.getvalue())
        self.assertEqual(self.server.hits, [])

    def test_no_plan(self):
        self.assertIsNone(poc_script.PLAN)
        self.assertResult("error", *self.run_poc(None))

    def test_show_plan(self):
        with mock.patch.object(poc_script, "PLAN", plan()), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(poc_script.main(["--show-plan"]), 0)
        self.assertEqual(json.loads(output.getvalue()), plan())
        self.assertEqual(self.server.hits, [])

    def test_the_file_runs_alone(self):
        source = Path(poc_script.__file__).read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r"^PLAN = None$", source, re.MULTILINE)), 1)
        self.assertEqual(source.count("PLAN = None"), 1)
        self.echo()
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder, "poc.py")
            script.write_text(source.replace("\nPLAN = None\n", "\nPLAN = %r\n" % plan()), encoding="utf-8")
            done = subprocess.run([sys.executable, "-I", str(script), "--target", self.target], capture_output=True,
                                  text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=folder)
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        self.assertEqual(done.stdout.splitlines()[-1], "RESULT: reproduced")


class HiddenFields(unittest.TestCase):
    def test_the_harness_uses_the_same_function(self):
        self.assertIs(confirm_harness.hidden_fields, poc_script.hidden_fields)


if __name__ == "__main__":
    unittest.main()
