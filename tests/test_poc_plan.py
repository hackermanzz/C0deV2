"""The contract of a downloadable proof of concept: plan validation, rendering, run requests and results."""

import ast
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codevisor.sandbox import poc_plan

RUN_ID = "a" * 32
ACCOUNT = {"user": "cvm_subscriber", "password": "ab" * 12}
HOSTILE = ['"""', "'''", "\\", "\\\\n", "\n__import__('os').system('id')\n", '"""\n__import__("os")\n"""',
           "x\r\ny\tz", "\u00fc \u4e2d \U0001f600", "'}\nimport os\n#", "{}%s\\N{DASH}", "A" * 512]


def plan(**over):
    value = {"schema": 1, "finding": "F" + "0" * 16, "class": "xss", "title": "Reflected XSS", "platform": "wordpress",
             "software": "Demo 1.0", "tested": "WordPress 6.8.1, PHP 8.3", "role": "anonymous", "login": None,
             "rest_token": False, "check": "html_marker", "inputs": [], "preconditions": [], "page_token": None,
             "request": {"method": "POST", "path": "wp-admin/admin-ajax.php", "query": {},
                         "body": {"action": "a", "q": "{{MARKER_TAG}}"}, "json": None}}
    value.update(over)
    return value


def logged_in(**over):
    return plan(role="subscriber", login={"registers": False, "steps": copy.deepcopy(poc_plan.WORDPRESS_LOGIN)},
                **over)


def with_request(**over):
    value = plan()
    value["request"].update(over)
    return value


def literal(text):
    """The PLAN literal of a rendered file, and the file's statements without it."""
    body = ast.parse(text).body
    found = [node for node in body if isinstance(node, ast.Assign)
             and [getattr(target, "id", None) for target in node.targets] == ["PLAN"]]
    assert len(found) == 1
    value = ast.literal_eval(found[0].value)
    found[0].value = ast.Constant(None)
    return value, [ast.dump(node) for node in body]


class ValidatePlan(unittest.TestCase):
    def test_good_plans(self):
        self.assertIsNone(poc_plan.validate_plan(plan()))
        self.assertIsNone(poc_plan.validate_plan(logged_in()))
        self.assertIsNone(poc_plan.validate_plan(plan(platform="standalone", role="registered", login={
            "registers": True, "steps": [{"method": "POST", "path": "register.php",
                                          "params": [{"name": "u", "value": "{{LOGIN_NAME}}"}]}]})))
        for check, value, inputs in (("redirect", "{{MARKER_URL}}", []),
                                     ("file_read", "{{MARKER_FILE}}", ["MARKER_FILE", "EXPECT"]),
                                     ("differential_content", "{{POST_ID}}", ["POST_ID", "EXPECT"]),
                                     ("differential_content", "{{EXPECT}}", ["EXPECT"])):
            request = dict(plan()["request"], body={"q": value})
            self.assertIsNone(poc_plan.validate_plan(plan(check=check, inputs=inputs, request=request)), check)

    def test_expect_is_a_placeholder_only_for_differential_content(self):
        for check, value in (("html_marker", "{{MARKER_TAG}}"), ("redirect", "{{MARKER_URL}}"),
                             ("file_read", "{{MARKER_FILE}}")):
            inputs = ["MARKER_FILE", "EXPECT"] if check == "file_read" else []
            request = dict(plan()["request"], body={"q": value, "e": "{{EXPECT}}"})
            self.assertIsNotNone(poc_plan.validate_plan(plan(check=check, inputs=inputs, request=request)), check)

    def test_bad_plans_give_a_sentence(self):
        bad = [None, [], "x", {}, plan(schema=2), plan(schema=True), plan(finding="F1"), plan(finding=None),
               plan(title="a\u202eb"), plan(title="x" * 201), plan(software=3), plan(tested="a\nb"),
               plan(platform="other"), plan(role="registered"), plan(role="root"), plan(role="subscriber"),
               plan(login={"registers": False, "steps": poc_plan.WORDPRESS_LOGIN}), plan(rest_token=True),
               plan(rest_token=0), plan(check="query_log"), plan(inputs=["EXPECT"]), plan(inputs=None),
               plan(preconditions=["a"] * 21), plan(preconditions=["x" * 401]), plan(preconditions="a"),
               plan(extra=1), plan(role="subscriber", login={"registers": False, "steps": []}),
               plan(role="subscriber", login={"registers": 0, "steps": poc_plan.WORDPRESS_LOGIN}),
               with_request(method="DELETE"), with_request(method=["GET"]), with_request(method="GET"),
               with_request(json={"a": "1"}), with_request(body={"q": "no marker"}), with_request(query=None),
               with_request(query=[]), with_request(body={"q": 1}), with_request(body={"q": "{{MARKER_TAG}}\x00"}),
               with_request(body={"q": "{{MARKER_TAG}}\u202e"}), with_request(body={"q": "{{MARKER_TAG}}" + "a" * 512}),
               with_request(body={"q": "{{MARKER_TAG}}{{MARKER_SQL}}"}), with_request(body={"q\n": "{{MARKER_TAG}}"}),
               with_request(body={"a b": "{{MARKER_TAG}}"}),
               with_request(body=dict({"q%d" % n: "" for n in range(60)}, m="{{MARKER_TAG}}"))]
        for value in bad:
            problem = poc_plan.validate_plan(value)
            self.assertIsInstance(problem, str, value)
            with self.assertRaises(ValueError):
                poc_plan.render(value)

    def test_path_attacks(self):
        for path in ("/x.php", "//evil.test/x", "http://evil.test/", "https:x", "javascript:alert(1)", "../x",
                     "a/../b", "a/%2e%2e/b", "a/%2E/b", ".", "a//b", "a?x=1", "a#f", "a\\b", "a b", "a\r\nb", "a\x00",
                     "\u00fc", "a{{MARKER}}", "x" * 401, None, 3):
            self.assertIsNotNone(poc_plan.validate_plan(with_request(path=path)), repr(path))
        for path in ("", "shop/find.php", "wp-json/a/v1/b", "a%20b/c.php", "2026/01/post/"):
            self.assertIsNone(poc_plan.validate_plan(with_request(path=path)), path)

    def test_a_large_plan_is_refused(self):
        big = {"q%d" % n: "\u4e2d" * 512 for n in range(20)}
        self.assertIn("large", poc_plan.validate_plan(with_request(query=big)))


class Render(unittest.TestCase):
    def test_hostile_values_stay_inside_the_literal(self):
        clean = literal(poc_plan.render(plan()))[1]
        for text in HOSTILE:
            value = plan(title=text[:200] if poc_plan.clean_text(text[:200], 200) else "t",
                         preconditions=[text[:400]] if poc_plan.clean_text(text[:400], 400) else [],
                         request={"method": "POST", "path": "a.php", "query": {}, "json": None,
                                  "body": {"m": "{{MARKER_TAG}}", "v": text}})
            rendered = poc_plan.render(value)
            found, statements = literal(rendered)
            self.assertEqual(found, value, repr(text))
            self.assertEqual(statements, clean, "only the plan differs from another file")
            start = rendered.index("\nPLAN = ")
            added = len(rendered) - len(poc_plan.SCRIPT.read_text(encoding="utf-8"))
            self.assertTrue(rendered[start:start + added + len("\nPLAN = None\n")].isascii(), repr(text))

    def test_the_same_plan_gives_the_same_bytes(self):
        value = plan()
        other = dict(reversed(list(copy.deepcopy(value).items())))
        self.assertEqual(poc_plan.render(value), poc_plan.render(other))
        self.assertEqual(poc_plan.script_digest(value),
                         hashlib.sha256(poc_plan.render(value).encode("utf-8")).hexdigest())
        self.assertNotEqual(poc_plan.script_digest(value), poc_plan.script_digest(logged_in()))

    def test_the_library_needs_one_plan_line(self):
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / "s.py"
            for source in ('"""Doc."""\n', "a = 1\nPLAN = None\nPLAN = None\nb = 2\n"):
                script.write_text(source, encoding="utf-8")
                with patch.object(poc_plan, "SCRIPT", script), self.assertRaises(ValueError):
                    poc_plan.render(plan())


def run_request(value=None, **over):
    value = value or plan()
    return dict({"run_id": RUN_ID, "plan": value, "values": {}, "account": None, "folder": "", "script": None},
                **over)


SOURCE = {"path": "wp-admin/admin.php?page=x", "kind": "script", "name": "nonce", "object": "myAjax"}


def token_plan(source=SOURCE, value="{{TOKEN}}"):
    request = dict(plan()["request"], body={"q": "{{MARKER_TAG}}", "_wpnonce": value})
    return plan(request=request, page_token=source)


class Token(unittest.TestCase):
    def test_source_and_placeholder_come_together(self):
        self.assertIsNone(poc_plan.validate_plan(token_plan()))
        for path in ("", "?page=x", "shop/", "a.php?u=a:b"):
            self.assertIsNone(poc_plan.validate_plan(token_plan(dict(SOURCE, path=path))), path)
        self.assertIsNone(poc_plan.validate_plan(token_plan(dict(SOURCE, kind="field", object=None))))
        self.assertIsNotNone(poc_plan.validate_plan(token_plan(None)))
        self.assertIsNotNone(poc_plan.validate_plan(token_plan(value="x")))
        self.assertNotIn("TOKEN", poc_plan.needed_inputs(token_plan()["request"], "html_marker"))
        rendered = poc_plan.render(token_plan())
        self.assertEqual(literal(rendered)[0], token_plan())

    def test_hostile_sources(self):
        bad = ["x", [], {}, dict(SOURCE, extra=1), dict(SOURCE, kind="header"), dict(SOURCE, kind=None),
               dict(SOURCE, name=""), dict(SOURCE, name="a b"), dict(SOURCE, name="x" * 65), dict(SOURCE, name=1),
               dict(SOURCE, object="1a"), dict(SOURCE, object="a.b"), dict(SOURCE, object="a" * 65),
               dict(SOURCE, object=1), dict(SOURCE, kind="query")]
        bad += [dict(SOURCE, path=path) for path in (
            "/x", "//evil/", "http://evil/", "https:x", "javascript:x", "../x", "a/../b", "a/%2e%2e/b", "a?u=//evil",
            "a?u=..", "a#f", "a\\b", "a b", "a\n", "a\x00", "\u00fc", "{{TOKEN}}", "x" * 301, None, 3)]
        for source in bad:
            self.assertIsInstance(poc_plan.validate_plan(token_plan(source)), str, source)


class Script(unittest.TestCase):
    def test_limits(self):
        for good in ("print(1)\n", "a" * poc_plan.SCRIPT_LIMIT, "\u4e2d" * 1000 + "\r\n\t"):
            self.assertIsNone(poc_plan.script_problem(good))
            self.assertIsNone(poc_plan.validate_poc_request(run_request(script=good)))
        for bad in ("", " \n\t", "a\x00b", "a\ud800", "a" * (poc_plan.SCRIPT_LIMIT + 1),
                    "\u4e2d" * (poc_plan.SCRIPT_LIMIT // 3 + 1), 1, b"x", ["x"]):
            self.assertIsInstance(poc_plan.script_problem(bad), str, repr(bad)[:40])
            self.assertIsInstance(poc_plan.validate_poc_request(run_request(script=bad)), str)

    def test_a_script_without_a_plan(self):
        own = dict(run_request(script="x = 1"), plan=None)
        self.assertIsNone(poc_plan.validate_poc_request(own))
        self.assertIsNone(poc_plan.validate_poc_request(dict(own, folder="shop/")))
        for change in ({"script": None}, {"script": ""}, {"values": {"EXPECT": "x"}}, {"account": ACCOUNT},
                       {"folder": "../"}, {"folder": "http://evil/"}, {"plan": {}}, {"plan": False}):
            self.assertIsInstance(poc_plan.validate_poc_request(dict(own, **change)), str, change)

    def test_a_request_that_json_escapes_make_too_large(self):
        script = "\x01" * poc_plan.SCRIPT_LIMIT
        self.assertIsNone(poc_plan.script_problem(script))
        self.assertIn("too large", poc_plan.validate_poc_request(run_request(script=script)))


class Requests(unittest.TestCase):
    def test_good_requests(self):
        self.assertIsNone(poc_plan.validate_poc_request(run_request()))
        self.assertIsNone(poc_plan.validate_poc_request(run_request(logged_in(), account=ACCOUNT)))
        standalone = plan(platform="standalone")
        self.assertIsNone(poc_plan.validate_poc_request(run_request(standalone, folder="shop/")))
        read = plan(check="file_read", inputs=["MARKER_FILE", "EXPECT"],
                    request=dict(plan()["request"], body={"f": "{{MARKER_FILE}}"}))
        values = {"MARKER_FILE": "/tmp/a.txt", "EXPECT": "-rf"}
        self.assertIsNone(poc_plan.validate_poc_request(run_request(read, values=values)))
        for bad in ({"MARKER_FILE": "a.txt", "EXPECT": "x"}, {"MARKER_FILE": "/a\x00", "EXPECT": "x"},
                    {"MARKER_FILE": "/a", "EXPECT": ""}, {"MARKER_FILE": "/a", "EXPECT": "x\n"},
                    {"MARKER_FILE": "/a", "EXPECT": "x" * 513}, {"MARKER_FILE": "/a"},
                    {"MARKER_FILE": "/a", "EXPECT": "x", "POST_ID": "1"}, {"MARKER_FILE": "/a", "EXPECT": 1}):
            self.assertIsNotNone(poc_plan.validate_poc_request(run_request(read, values=bad)), bad)

    def test_bad_requests(self):
        post = plan(check="differential_content", inputs=["POST_ID", "EXPECT"],
                    request=dict(plan()["request"], body={"id": "{{POST_ID}}"}))
        bad = [None, {}, dict(run_request(), extra=1), run_request(run_id="x"), run_request(plan(schema=9)),
               run_request(values={"EXPECT": "x"}), run_request(post, values={"POST_ID": "1 OR", "EXPECT": "x"}),
               run_request(account=ACCOUNT), run_request(logged_in()),
               run_request(logged_in(), account={"user": "admin", "password": "ab" * 12}),
               run_request(logged_in(), account={"user": "cvm_a", "password": "x"}),
               run_request(folder="shop/"), run_request(plan(platform="standalone"), folder="../"),
               run_request(plan(platform="standalone"), folder="a/b/"), run_request(folder=None)]
        for value in bad:
            self.assertIsInstance(poc_plan.validate_poc_request(value), str, value)


class Results(unittest.TestCase):
    def test_make_and_validate(self):
        result = poc_plan.make_poc_result(RUN_ID, "reproduced", "x" * 30000, "0" * 64, 5)
        self.assertEqual(len(result["output"]), poc_plan.POC_OUTPUT)
        self.assertEqual(poc_plan.validate_poc_result(json.loads(json.dumps(result)), RUN_ID), result)
        self.assertEqual(poc_plan.make_poc_result(RUN_ID, "missing")["script_sha256"], None)
        note = {"method": "GET", "url": "http://wp/", "headers": [["A", "b"]], "body": "", "body_cut": False, "status": 200,
                "response_headers": [], "response": "x" * 4096, "response_cut": False, "error": "", "ms": 1}
        notes = poc_plan.make_poc_result(RUN_ID, "finished", requests=[note, {"id": 1}, "x", {**note, "status": "200"}])["requests"]
        self.assertEqual(notes, [note, {**note, "status": None}])
        for limit in (poc_plan.REQUESTS_LIMIT, poc_plan.SAVED_REQUESTS):
            many = poc_plan.clean_requests([{**note, "response": "\u00e9" * 50000}] * 40, limit)
            self.assertEqual(len(many), 25)
            self.assertLessEqual(len(json.dumps(many)), limit)
            self.assertTrue(all(item["response"] and item["response_cut"] for item in many))
            self.assertEqual(poc_plan.clean_requests(many, limit), many)
        self.assertEqual(poc_plan.clean_requests([{**note, "body": "x" * 16000}] * 25, 40000)[0]["body"], "x" * 16000)
        with self.assertRaises(ValueError):
            poc_plan.validate_poc_result({**result, "requests": [{**note, "extra": "x"}]}, RUN_ID)
        for code in (0, 1, -9, 255):
            self.assertEqual(poc_plan.make_poc_result(RUN_ID, "finished", exit_code=code)["exit_code"], code)
        missing = {key: value for key, value in result.items() if key != "exit_code"}
        for bad in (None, missing, dict(result, exit_code=256), dict(result, exit_code=True),
                    dict(result, exit_code="0"), dict(result, state="ok"), dict(result, run_id="b" * 32),
                    dict(result, output=None),
                    dict(result, output="x" * 20001), dict(result, script_sha256="z"), dict(result, duration_ms=-1),
                    dict(result, duration_ms=1.5), dict(result, extra=1)):
            with self.assertRaises(ValueError, msg=bad):
                poc_plan.validate_poc_result(bad, RUN_ID)


if __name__ == "__main__":
    unittest.main()
