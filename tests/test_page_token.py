"""Page tokens (nonces): how a PoC reads one, and how a confirmed test finds the page that shows it."""

import json
import subprocess
import unittest
from pathlib import Path

from codevisor.sandbox import confirm_harness as harness
from codevisor.sandbox import confirm_protocol
from codevisor.sandbox.poc_script import find_token
from tests.test_confirm_harness import FakeSandbox, RUN, finding, make_spec

NONCE = "0123456789"
OTHER = "abcdefabcd"
FIXTURE = Path(__file__).parent / "fixtures" / "confirm" / "cvm-nonce-xss"


def source(kind, name="nonce", owner=None, path=""):
    return {"path": path, "kind": kind, "name": name, "object": owner}


class FindToken(unittest.TestCase):
    def test_field(self):
        for page in ('<input type="hidden" name="nonce" value="%s">', "<input value='%s' id=x name=nonce />",
                     '<form><input value="%s"\nname="nonce"></form>'):
            self.assertEqual(find_token(page % NONCE, source("field")), NONCE, page)
        for page in ('<input name="other" value="%s">' % NONCE, '<input name="nonce" value="%sa">' % NONCE,
                     '<script>"<input name=nonce value=%s>"</script>' % NONCE, ""):
            self.assertIsNone(find_token(page, source("field")), page)

    def test_script(self):
        for page in ('var a = {"nonce":"%s"};', "x = {nonce: '%s'}", 'var nonce = "%s";', "nonce=%s;"):
            self.assertEqual(find_token(page % NONCE, source("script")), NONCE, page)
        for page in ('{"mynonce":"%s"}', '{"nonce":"%sf"}', '{"nonce":"x%s"}'):
            self.assertIsNone(find_token(page % NONCE, source("script")), page)

    def test_script_objects_with_the_same_key(self):
        page = 'var first = {"nonce":"%s"}; var second = {"nonce":"%s"};' % (OTHER, NONCE)
        self.assertEqual(find_token(page, source("script", owner="second")), NONCE)
        self.assertEqual(find_token(page, source("script", owner="first")), OTHER)
        self.assertIsNone(find_token(page, source("script", owner="third")))

    def test_query(self):
        for separator in ("?", "&", "&amp;", "&#038;"):
            page = '<a href="x.php%snonce=%s">go</a>' % (separator, NONCE)
            self.assertEqual(find_token(page, source("query")), NONCE, separator)
        self.assertIsNone(find_token('<a href="x.php?anonce=%s">' % NONCE, source("query")))

    def test_hostile_names_are_text(self):
        self.assertIsNone(find_token("aaaa " + NONCE, source("script", name=".*")))


class AdminLinks(unittest.TestCase):
    def test_links_that_can_change_something_are_left_out(self):
        page = "".join('<a href="%s">x</a>' % link for link in (
            "edit.php", "http://wp/wp-admin/options.php?page=cvm#top", "plugins.php?action=deactivate&p=1",
            "a.php?_wpnonce=1", "a.php?page=x&amp;action2=go", "a.php?my_nonce=1", "../wp-login.php",
            "http://elsewhere/wp-admin/a.php", "/index.php", "javascript:void(0)", "http://["))
        self.assertEqual(harness.admin_links(page, "http://wp"),
                         ["wp-admin/options.php?page=cvm", "wp-admin/edit.php"])


class Sandbox(FakeSandbox):
    """A FakeSandbox with a nonce for each action, pages by path, and the shortcodes of the plugin."""

    def __init__(self, pages=None, tags=()):
        super().__init__(self.answer)
        self.pages, self.tags, self.published = pages or {}, list(tags), {}

    def answer(self, request):
        if request["path"] in ("/wp-admin/admin-ajax.php", "/wp-admin/admin-post.php"):
            value = (request["body"] or {}).get("q") or request["query"].get("q") or ""
            return {"status": 200, "headers": {"content-type": "text/html"}, "body": value, "error": None}
        path = request["path"][1:]
        if request["query"]:
            path += "?" + "&".join("%s=%s" % item for item in request["query"].items())
        return {"status": 200, "headers": {}, "body": self.pages.get(path, ""), "error": None}

    def wp_eval(self, php, payload=None):
        if php is harness.PHP_SHORTCODES:
            return "@@CVM@@" + json.dumps(self.tags)
        if php is harness.PHP_FIXTURES:
            rows = []
            for item in payload["fixtures"]:
                number = 40 + len(self.published)
                self.published[number] = item["value"]
                rows.append({"kind": item["kind"], "id": number, "path": "/?p=%d" % number})
            return "@@CVM@@" + json.dumps(rows)
        if php is harness.PHP_SESSIONS:
            return "@@CVM@@" + json.dumps({item["role"]: {
                "cookies": {"login": "cookie"} if item["user"] else [],
                "nonces": {action: NONCE for action in item["actions"]} or []} for item in payload["sessions"]})
        return super().wp_eval(php, payload)

    def fetched(self):
        return [request for request in self.requests if request["label"] == "page-token"]


def run(sandbox, **over):
    spec = make_spec(**{"nonce": {"action": "cvm_save", "param": "nonce"},
                        "params": [{"name": "q", "value": "{{MARKER_TAG}}", "location": "body"}], **over})
    return harness.run_test(sandbox, spec, finding(), RUN)


class Discovery(unittest.TestCase):
    def assertFound(self, outcome, expected):
        self.assertEqual((outcome["result"], outcome["transcript"].get("page_token")), ("confirmed", expected),
                         outcome["observations"])
        if expected:
            confirm_protocol.validate_transcript(outcome["transcript"])
        note = [item["text"] for item in outcome["observations"] if item["label"] == "Page token"]
        self.assertEqual(len(note), 1)
        self.assertNotIn(NONCE, note[0])
        self.assertNotIn(NONCE, json.dumps(outcome["transcript"].get("page_token")))

    def test_field_on_the_start_page(self):
        sandbox = Sandbox({"": '<input type=hidden name=nonce value=%s>' % NONCE})
        self.assertFound(run(sandbox), dict(source("field"), shortcode=None))
        self.assertEqual(len(sandbox.fetched()), 1)
        self.assertEqual(sandbox.fetched()[0]["method"], "GET")

    def test_script_object(self):
        page = '<script>var a = {"nonce":"%s"}; var cvm = {"ajax":"x","nonce":"%s"};</script>' % (OTHER, NONCE)
        self.assertFound(run(Sandbox({"": page})), dict(source("script", owner="cvm"), shortcode=None))

    def test_link(self):
        page = '<a href="/x.php?a=1&#038;_wpnonce=%s">x</a>' % NONCE
        self.assertFound(run(Sandbox({"": page})), dict(source("query", "_wpnonce"), shortcode=None))

    def test_admin_page_of_a_logged_in_role(self):
        sandbox = Sandbox({
            "wp-admin/": '<a href="edit.php">a</a><a href="admin.php?page=cvm">b</a>'
                         '<a href="x.php?action=delete">c</a><a href="../wp-login.php?action=logout">d</a>',
            "wp-admin/admin.php?page=cvm": "var s = {nonce:'%s'}" % NONCE})
        self.assertFound(run(sandbox, role="subscriber"),
                         dict(source("script", owner="s", path="wp-admin/admin.php?page=cvm"), shortcode=None))
        paths = [request["path"] for request in sandbox.fetched()]
        self.assertEqual(paths, ["/", "/wp-admin/", "/wp-admin/admin.php", "/wp-admin/edit.php"])
        self.assertFalse([request for request in sandbox.fetched() if "action" in request["query"]])
        self.assertEqual(sandbox.fetched()[-1]["cookies"], {"login": "cookie"})

    def test_anonymous_does_not_open_wp_admin(self):
        sandbox = Sandbox()
        self.assertFound(run(sandbox), None)
        self.assertEqual([request["path"] for request in sandbox.fetched()], ["/"])

    def test_only_on_a_shortcode_page(self):
        sandbox = Sandbox({"?p=41": '<input name=nonce value="%s">' % NONCE}, ["first", "second", "bad]tag"])
        outcome = run(sandbox)
        self.assertFound(outcome, dict(source("field", path="?p=41"), shortcode="second"))
        self.assertEqual(sorted(sandbox.published.values()), ["[first]", "[second]"])
        self.assertIn("shortcodes", outcome["transcript"]["scripts"])

    def test_post_of_the_tested_shortcode_names_it(self):
        sandbox = Sandbox({"?p=41": "nonce: '%s'" % NONCE})
        sandbox.handler = lambda request: sandbox.answer(request) if request["label"] == "page-token" else {
            "status": 200, "headers": {"content-type": "text/html"}, "error": None,
            "body": sandbox.published[int(request["query"]["p"])].split('"')[1]}
        spec = make_spec(template="shortcode_render", action=None, method="GET", shortcode="cvm_echo", role="subscriber",
                         nonce={"action": "cvm_save", "param": "nonce"},
                         params=[{"name": "text", "value": "{{MARKER_TAG}}", "location": "attribute"}])
        outcome = harness.run_test(sandbox, spec, finding(kind="shortcode", hook="cvm_echo"), RUN)
        self.assertEqual(outcome["transcript"]["page_token"]["shortcode"], "cvm_echo", outcome["detail"])

    def test_request_limit(self):
        links = "".join('<a href="p.php?page=%d">x</a>' % number for number in range(60))
        sandbox = Sandbox({"wp-admin/": links}, ["tag%d" % number for number in range(30)])
        self.assertFound(run(sandbox, role="subscriber"), None)
        self.assertEqual(len(sandbox.fetched()), 2 + harness.MAX_ADMIN_LINKS + harness.MAX_SHORTCODE_PAGES)
        self.assertLessEqual(len(sandbox.fetched()), harness.MAX_TOKEN_REQUESTS)

    def test_a_failure_does_not_change_the_result(self):
        for error in (RuntimeError(NONCE), subprocess.TimeoutExpired("docker", 1)):
            sandbox = Sandbox()

            def handler(request, sandbox=sandbox, error=error):
                if request["label"] == "page-token":
                    raise error
                return sandbox.answer(request)

            sandbox.handler = handler
            self.assertFound(run(sandbox), None)

    def test_no_search_without_a_confirmed_result_or_a_nonce(self):
        for over in ({"nonce": None}, {"params": [{"name": "other", "value": "{{MARKER_TAG}}", "location": "body"}]}):
            sandbox = Sandbox({"": "nonce: '%s'" % NONCE})
            outcome = run(sandbox, **over)
            self.assertEqual(sandbox.fetched(), [], outcome["result"])
            self.assertNotIn("page_token", outcome["transcript"])

    def test_the_fixture(self):
        expected = json.loads((FIXTURE / "expected.json").read_text())
        for variant in expected["variants"].values():
            self.assertIn("check_ajax_referer", (FIXTURE / variant["file"]).read_text())
        self.assertIsNone(confirm_protocol.validate_spec(expected["spec"], expected["finding"]))
        page = '<script>var cvmNonceXss = {"ajax_url":"http:\\/\\/wp\\/a","nonce":"%s"};</script>' % NONCE
        found = harness.token_source(page, "?p=1", NONCE)
        self.assertEqual({key: found[key] for key in ("kind", "name", "object")},
                         {key: expected["page_token"][key] for key in ("kind", "name", "object")})


class Transcript(unittest.TestCase):
    def test_validation(self):
        good = dict(source("script", owner="a", path="wp-admin/x.php?page=1"), shortcode="t")
        confirm_protocol.validate_transcript({"page_token": good})
        for bad in (None, {}, dict(good, extra=1), dict(good, kind="cookie"), dict(good, path="/x"),
                    dict(good, path="a" * 301), dict(good, path="a\nb"), dict(good, path=None), dict(good, name="a b"),
                    dict(good, name=None), dict(good, object="a.b"), dict(good, shortcode="a]")):
            with self.assertRaises(ValueError, msg=bad):
                confirm_protocol.validate_transcript({"page_token": bad})


if __name__ == "__main__":
    unittest.main()
