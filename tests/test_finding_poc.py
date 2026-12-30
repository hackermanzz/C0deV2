"""The web side of the proof of concept: building a plan from a test record, editing, storing and running it."""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from codevisor.pipeline.revision_store import RevisionStore, publish_owner
from codevisor.sandbox import confirm_harness as harness
from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox import finding_poc, poc_plan

RUN_ID = "a" * 32
TOKEN = "cvm00112233445566"
FIXTURES = Path(__file__).parent / "fixtures" / "confirm"
ENVIRONMENT = {"wordpress": "6.8.1", "php": "8.3", "mariadb": "11.4",
               "plugin": {"name": "Demo", "version": "1.2", "slug": "demo"}}
LOGINS = [{"role": role, "user": "cvm_" + role, "password": "ab" * 12} for role in ("administrator", "subscriber")]
SESSION = {"cookies": {"wordpress_logged_in_x": "secret"}, "nonces": {"wp_rest": "0123456789"}}


def fixture(name, change=None):
    """(finding, spec) of a hand-written test fixture that the protocol accepts."""
    document = json.loads(next((FIXTURES / name).glob("vulnerable/*.json"), FIXTURES / name / "expected.json")
                          .read_text(encoding="utf-8"))
    finding, spec = dict(document["finding"], title="Title"), document["spec"]
    if change:
        change(finding, spec)
    problem = cp.validate_spec(spec, finding)
    assert problem is None, problem
    return finding, spec


def wordpress(spec, permalink=None, pretty=False, post_id="7"):
    """(record, transcript) of a confirmed test, with the request that the harness really builds."""
    values = dict(harness.build_values(TOKEN), POST_ID=post_id)
    anonymous = spec["role"] == "anonymous"
    session = {"cookies": {}, "nonces": {}} if anonymous else SESSION
    request = harness.build_request(SimpleNamespace(pretty_permalinks=pretty), spec, values, session, "marker",
                                    (int(post_id), permalink))
    control = dict(request, label="control", path="/elsewhere")
    record = {"result": "confirmed", "spec": spec, "environment": ENVIRONMENT, "access": None,
              "sandbox": {"state": "open", "url": "http://cvm-0123abcd.localhost:5000/", "logins": LOGINS,
                          "run_id": RUN_ID}}
    requests = [{"label": "control", "request": control}, {"label": "marker", "request": harness.redact(request)}]
    return record, {"spec": spec, "values": {key: str(value) for key, value in values.items()}, "requests": requests}


def build(name, change=None, **options):
    finding, spec = fixture(name, change)
    record, transcript = wordpress(spec, **options)
    return finding_poc.build_poc(finding, record, transcript), record, transcript


def set_(key, value):
    return lambda finding, spec: spec.__setitem__(key, value)


class Built(unittest.TestCase):
    def check(self, built):
        self.assertIsNone(built["reason"])
        self.assertIsNone(poc_plan.validate_plan(built["plan"]))
        ast_ok = poc_plan.render(built["plan"])
        self.assertIn("PLAN = {", ast_ok)
        request = finding_poc.poc_request(RUN_ID, built["plan"], built["values"], built["account"], built["folder"])
        self.assertIsNone(poc_plan.validate_poc_request(request))
        return built["plan"]


class Wordpress(Built):
    def test_ajax_post(self):
        built = build("cvm-xss")[0]
        plan = self.check(built)
        self.assertEqual(plan["request"], {"method": "POST", "path": "wp-admin/admin-ajax.php", "query": {},
                                           "body": {"q": "{{MARKER_TAG}}", "action": plan["request"]["body"]["action"]},
                                           "json": None})
        self.assertEqual((plan["role"], plan["login"], plan["inputs"], plan["rest_token"]),
                         ("anonymous", None, [], False))
        self.assertEqual((plan["software"], plan["tested"]), ("Demo 1.2", "WordPress 6.8.1, PHP 8.3, MariaDB 11.4"))
        self.assertEqual((built["values"], built["account"], built["folder"]), ({}, None, ""))

    def test_ajax_get_redirect(self):
        plan = self.check(build("cvm-redirect")[0])
        self.assertEqual((plan["request"]["method"], plan["request"]["body"], plan["check"]),
                         ("GET", None, "redirect"))
        self.assertEqual(plan["request"]["query"]["url"], "{{MARKER_URL}}")

    def test_admin_post_with_a_role(self):
        def change(finding, spec):
            finding["entries"][0].update(kind="admin_post", hook="admin_post_cvm_x")
            spec.update(template="admin_post", action="cvm_x", role="subscriber")
        built = build("cvm-xss", change)[0]
        plan = self.check(built)
        self.assertEqual(plan["request"]["path"], "wp-admin/admin-post.php")
        self.assertEqual(plan["login"], {"registers": False, "steps": poc_plan.WORDPRESS_LOGIN})
        self.assertEqual(built["account"], {"user": "cvm_subscriber", "password": "ab" * 12})
        self.assertIn("subscriber", plan["preconditions"][0])

    def test_file_read(self):
        built, _, transcript = build("cvm-file-read")
        plan = self.check(built)
        self.assertEqual(plan["inputs"], ["MARKER_FILE", "EXPECT"])
        self.assertEqual(built["values"], {"MARKER_FILE": transcript["values"]["MARKER_FILE"], "EXPECT": TOKEN})

    def test_differential_content_looks_for_the_protected_text(self):
        built = build("cvm-protected-search")[0]
        plan = self.check(built)
        self.assertEqual(plan["request"]["body"]["q"], "{{EXPECT}}")
        self.assertNotIn("{{MARKER}}", json.dumps(plan["request"]))
        self.assertEqual((plan["inputs"], built["values"]), (["EXPECT"], {"EXPECT": TOKEN}))
        self.assertIn("the text of --expect", " ".join(plan["preconditions"]))

    def rest(self, pretty):
        def change(finding, spec):
            finding["class"] = "xss"
            spec["oracle"] = {"kind": "html_marker", "compare_role": None, "observe": None}
            spec["params"][0]["value"] = "{{MARKER_TAG}}"
        built = build("cvm-rest-authz", change, pretty=pretty)[0]
        return self.check(built)

    def test_rest_with_pretty_and_plain_permalinks(self):
        plan = self.rest(True)
        self.assertEqual((plan["request"]["path"], plan["request"]["query"]), ("wp-json/cvm/v1/save", {}))
        self.assertEqual(plan["request"]["json"], {"value": "{{MARKER_TAG}}"})
        self.assertEqual((plan["rest_token"], plan["role"]), (True, "subscriber"))
        plan = self.rest(False)
        self.assertEqual((plan["request"]["path"], plan["request"]["query"]),
                         ("index.php", {"rest_route": "/cvm/v1/save"}))

    def shortcode(self, location, **options):
        def change(finding, spec):
            spec["params"][0]["location"] = location
        return build("cvm-shortcode-xss", change, **options)[0]

    def test_shortcode_with_a_query_marker(self):
        plan = self.check(self.shortcode("query", permalink="/2026/01/cvm-fixture/"))
        self.assertEqual((plan["request"]["path"], plan["request"]["query"]),
                         ("2026/01/cvm-fixture/", {"text": "{{MARKER_TAG}}"}))
        self.assertIn("shortcode [", " ".join(plan["preconditions"]))
        for permalink in (None, "/?p=7"):
            plan = self.check(self.shortcode("query", permalink=permalink))
            self.assertEqual((plan["request"]["path"], plan["request"]["query"]),
                             ("", {"p": "7", "text": "{{MARKER_TAG}}"}))

    def test_shortcode_with_an_attribute_marker(self):
        self.assertEqual(self.shortcode("attribute")["reason"], "needs_content")

    def test_reasons(self):
        for name in ("cvm-sqli", "cvm-ssrf", "cvm-unserialize", "cvm-file-write", "cvm-authz", "cvm-csrf"):
            self.assertEqual(build(name)[0]["reason"], "server_proof", name)
        nonce = set_("nonce", {"action": "a", "param": "_wpnonce"})

        def logged(finding, spec):
            spec["role"] = "subscriber"
            nonce(finding, spec)
        self.assertEqual(build("cvm-xss", logged)[0]["reason"], "needs_token")
        finding, spec = fixture("cvm-xss")
        record, transcript = wordpress(spec)
        for result in ("not_reproduced", "not_testable", None):
            built = finding_poc.build_poc(finding, dict(record, result=result), transcript)
            self.assertEqual(built, {"plan": None, "values": None, "account": None, "folder": None,
                                     "reason": "not_confirmed"})
        for reason in ("not_confirmed", "server_proof", "needs_token", "needs_content", "no_record"):
            self.assertTrue(finding_poc.REASONS[reason])

    def test_malformed_records_give_no_record(self):
        finding, spec = fixture("cvm-xss")
        record, transcript = wordpress(spec)
        marker = transcript["requests"][1]["request"]
        transcripts = [None, {}, [], "x", {"requests": []}, {"requests": None}, {"requests": [1]},
                       {"requests": transcript["requests"][:1]},
                       {"requests": [{"label": "marker", "request": None}]},
                       {"requests": [{"label": "marker", "request": dict(marker, path=3)}]},
                       {"requests": [{"label": "marker", "request": dict(marker, path="http://evil/")}]},
                       {"requests": [{"label": "marker", "request": dict(marker, path="//evil/x")}]}]
        for value in transcripts:
            self.assertEqual(finding_poc.build_poc(finding, record, value)["reason"], "no_record", value)
        for bad_spec in (None, [], {}, {"oracle": None}, dict(spec, params=None), dict(spec, params=[1]),
                         dict(spec, template="other")):
            built = finding_poc.build_poc(finding, dict(record, spec=bad_spec), transcript)
            self.assertEqual(built["reason"], "no_record", bad_spec)
        self.assertEqual(finding_poc.build_poc({}, record, transcript)["reason"], "no_record")
        self.assertEqual(finding_poc.build_poc(finding, None, transcript)["reason"], "not_confirmed")

    def test_hostile_text_from_the_upload_is_made_plain(self):
        finding, spec = fixture("cvm-xss")
        finding["title"] = 'a\u202e"""\n__import__("os")\x00' + "b" * 500
        record, transcript = wordpress(spec)
        record["environment"] = dict(ENVIRONMENT, plugin={"name": "n\u2066\nm", "version": None})
        plan = self.check(finding_poc.build_poc(finding, record, transcript))
        self.assertTrue(plan["title"].startswith('a """ __import__("os") b'))
        self.assertLessEqual(len(plan["title"]), 200)
        self.assertEqual(plan["software"], "n m")


ENTRY = {"id": "E1", "kind": "script", "hook": None, "route": None, "methods": None, "unauthenticated": True,
         "path": "shop/find.php"}


def step(path):
    return {"method": "POST", "path": path, "params": [{"name": "u", "value": "{{LOGIN_NAME}}"},
                                                       {"name": "password", "value": "{{LOGIN_PASSWORD}}"}]}


def page(url_path="shop", with_login=False, steps=None, method="POST"):
    finding = {"id": "F" + "0" * 16, "class": "xss", "title": "Page", "entries": [ENTRY], "sink": {}}
    login = None
    if with_login:
        login = {"keys": ["user"], "plans": [{"source": "owner", "steps": [step("shop/other.php")]},
                                             {"source": "code", "steps": steps or [step("shop/register.php"),
                                                                                   step("shop/login.php?a=1")]}]}
    spec = {"template": "script_page", "entry_id": "E1", **copy.deepcopy(cp.PAGE_FIXED), "method": method,
            "params": [{"name": "q", "value": "{{MARKER_TAG}}", "location": "body" if method == "POST" else "query"},
                       {"name": "id", "value": "{{NEW_VALUE}}", "location": "query"}],
            "oracle": {"kind": "html_marker", "compare_role": None, "observe": None, "baseline": None,
                       "statement": None},
            "rationale": "Send the marker to the page.", "login": login,
            "conditions": [{"text": "$a == 1", "path": "shop/find.php", "line": 3}],
            "manual": {"setup": [], "steps": ["Open {{SITE_URL}}.", "Search for {{MARKER}}."],
                       "vulnerable_if": "It is there.", "safe_if": "It is not there."}}
    problem = cp.validate_spec(spec, finding)
    assert problem is None, problem
    path = "/%s%sfind.php" % (url_path, "/" if url_path else "")
    request = {"label": "marker", "method": method, "path": path, "query": {"id": "21"}, "body": None, "json": None}
    record = {"result": "confirmed", "spec": spec, "sandbox": None,
              "environment": {"php": "8.2", "mariadb": "11.4", "url_path": url_path},
              "access": {"without_login": "not_reproduced", "with_login": "confirmed", "source": "code"}
              if with_login else None}
    return finding, record, {"values": {"MARKER": TOKEN}, "requests": [{"label": "marker", "request": request}]}


class Page(Built):
    def test_without_login_in_a_url_folder(self):
        built = finding_poc.build_poc(*page())
        plan = self.check(built)
        self.assertEqual(plan["request"], {"method": "POST", "path": "find.php", "query": {"id": "{{NEW_VALUE}}"},
                                           "body": {"q": "{{MARKER_TAG}}"}, "json": None})
        self.assertEqual((plan["platform"], plan["role"], plan["login"], plan["software"], plan["tested"]),
                         ("standalone", "anonymous", None, "Standalone application", "PHP 8.2, MariaDB 11.4"))
        self.assertEqual(built["folder"], "shop/")
        self.assertIn("$a == 1 (shop/find.php line 3)", plan["preconditions"][0])
        root = finding_poc.build_poc(*page(url_path="", method="GET"))
        self.assertEqual((self.check(root)["request"]["path"], root["folder"]), ("find.php", ""))

    def test_with_login_uses_the_steps_that_worked(self):
        built = finding_poc.build_poc(*page(with_login=True))
        plan = self.check(built)
        self.assertEqual((plan["role"], plan["login"]["registers"], built["account"]), ("registered", True, None))
        self.assertEqual([item["path"] for item in plan["login"]["steps"]], ["register.php", "login.php?a=1"])
        self.assertEqual((plan["request"]["path"], built["folder"]), ("find.php", "shop/"))

    def test_a_step_outside_the_folder_keeps_all_paths(self):
        for steps in ([step("register.php")], [step("shop/")]):
            built = finding_poc.build_poc(*page(with_login=True, steps=steps))
            plan = self.check(built)
            self.assertEqual((plan["request"]["path"], built["folder"]), ("shop/find.php", ""))
            self.assertEqual(plan["login"]["steps"], steps)
            self.assertIn("address of the server, not of the folder shop", plan["preconditions"][0])

    def test_a_login_record_that_does_not_fit(self):
        finding, record, transcript = page(with_login=True)
        record["access"]["source"] = None
        self.assertEqual(finding_poc.build_poc(finding, record, transcript)["reason"], "no_record")


class Edit(unittest.TestCase):
    def base(self, name="cvm-xss"):
        return build(name)[0]["plan"]

    def test_values_method_path_and_role(self):
        base = self.base()
        saved = copy.deepcopy(base)
        keys = list(base["request"]["body"])
        plan = finding_poc.edit_plan(base, {"field_body_%d" % keys.index("q"): "x\r\n{{MARKER_TAG}}", "path": "a.php",
                                            "field_body_9": "no", "name": "no", "role": "editor"})
        self.assertEqual(base, saved)
        self.assertEqual(plan["request"]["body"], dict(base["request"]["body"], q="x\n{{MARKER_TAG}}"))
        self.assertEqual((plan["request"]["path"], plan["role"], plan["login"]["registers"], plan["rest_token"]),
                         ("a.php", "editor", False, False))
        self.assertIn("editor", plan["preconditions"][0])
        back = finding_poc.edit_plan(plan, {"role": "anonymous"})
        self.assertEqual((back["login"], back["preconditions"]), (None, base["preconditions"]))
        self.assertEqual(finding_poc.edit_plan(base, {}), base)

    def test_get_moves_the_body_into_the_query(self):
        base = self.base()
        plan = finding_poc.edit_plan(base, {"method": "GET"})
        self.assertEqual((plan["request"]["query"], plan["request"]["body"]), (base["request"]["body"], None))

    def test_inputs_follow_the_values(self):
        base = self.base("cvm-protected-search")
        index = list(base["request"]["body"]).index("q")
        plan = finding_poc.edit_plan(base, {"field_body_%d" % index: "{{POST_ID}}"})
        self.assertEqual(plan["inputs"], ["POST_ID", "EXPECT"])

    def test_invalid_values_raise_a_sentence(self):
        base = self.base()
        index = list(base["request"]["body"]).index("q")
        for form in ({"path": "http://evil/"}, {"path": "/x"}, {"method": "DELETE"}, {"role": "root"},
                     {"field_body_%d" % index: "nothing"}, {"field_body_%d" % index: "{{EXPECT}}{{MARKER_TAG}}"},
                     {"field_body_%d" % index: "{{MARKER_TAG}}\x00"}):
            with self.assertRaises(ValueError, msg=form):
                finding_poc.edit_plan(base, form)

    def test_standalone_ignores_the_role(self):
        base = finding_poc.build_poc(*page())["plan"]
        self.assertEqual(finding_poc.edit_plan(base, {"role": "administrator"}), base)


class Storage(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name) / "demo-0123"
        self.folder.mkdir()
        publish_owner(self.folder, "owner")
        self.store = RevisionStore(Path(directory.name))
        self.base = build("cvm-xss")[0]["plan"]
        self.ident = self.base["finding"]

    def save(self, base=None, owner="owner", ident=None, **parts):
        finding_poc.save_poc(self.store, self.folder.name, owner, ident or self.ident, base or self.base, **parts)

    def entry(self):
        return finding_poc.read_pocs(self.folder).get(self.ident)

    def test_save_and_read(self):
        self.assertEqual(finding_poc.read_pocs(self.folder), {})
        self.assertEqual(finding_poc.current_plan(self.base, None), (self.base, False))
        edited = finding_poc.edit_plan(self.base, {"method": "PUT"})
        check = {"state": "reproduced", "output": "o", "script_sha256": "0" * 64, "run_id": RUN_ID,
                 "duration_ms": 1, "time": 2.0}
        self.save(plan=edited)
        self.save(check=check)
        self.assertEqual(finding_poc.current_plan(self.base, self.entry()), (edited, True))
        self.assertEqual(finding_poc.current_check(self.base, self.entry()), check)
        self.save(plan=None)
        self.assertEqual(finding_poc.current_plan(self.base, self.entry()), (self.base, False))
        self.assertEqual(finding_poc.current_check(self.base, self.entry()), check, "a reset keeps the last run")

    def test_a_new_base_drops_the_old_entry(self):
        self.save(plan=finding_poc.edit_plan(self.base, {"method": "PUT"}), check={"state": "error"})
        other = dict(self.base, title="Another test")
        self.assertEqual(finding_poc.current_plan(other, self.entry()), (other, False))
        self.assertIsNone(finding_poc.current_check(other, self.entry()))
        self.save(base=other, check={"state": "timeout"})
        self.assertIsNone(self.entry()["plan"])

    def test_bad_files_and_entries(self):
        path = self.folder / finding_poc.POCS_NAME
        for text in ("x", "[]", '{"schema": 2, "findings": {}}', '{"schema": 1, "findings": []}'):
            path.write_text(text)
            self.assertEqual(finding_poc.read_pocs(self.folder), {}, text)
        digest_entry = {"base": finding_poc._base_digest(self.base), "plan": {"schema": 1}, "check": {"state": "x"}}
        for entry in (None, [], "x", {}, digest_entry):
            self.assertEqual(finding_poc.current_plan(self.base, entry), (self.base, False), entry)
            self.assertIsNone(finding_poc.current_check(self.base, entry), entry)
        path.unlink()
        path.symlink_to("/etc/hostname")
        self.assertEqual(finding_poc.read_pocs(self.folder), {})
        with self.assertRaises(PermissionError):
            self.save(plan=None)

    def test_only_the_owner_saves_and_old_entries_leave_first(self):
        with self.assertRaises(PermissionError):
            self.save(owner="other", plan=None)
        with patch.object(finding_poc, "POCS_FILE_LIMIT", 250):
            for number in range(1, 4):
                self.save(ident="F%016d" % number, plan=None)
        found = finding_poc.read_pocs(self.folder)
        self.assertIn("F%016d" % 3, found)
        self.assertNotIn("F%016d" % 1, found)


class Run(unittest.TestCase):
    def test_statuses(self):
        request = finding_poc.poc_request(RUN_ID, build("cvm-xss")[0]["plan"], {"EXPECT": "unused"},
                                          {"user": "cvm_a", "password": "x"}, "")
        self.assertEqual((request["values"], request["account"]), ({}, None))
        result = poc_plan.make_poc_result(RUN_ID, "reproduced", "RESULT: reproduced", "0" * 64, 3)
        for reply, expected in (((200, result), result), ((200, {"state": "reproduced"}), "failed"),
                                ((200, dict(result, run_id="b" * 32)), "failed"), ((503, None), "busy"),
                                ((404, None), "unavailable"), ((0, None), "unavailable"), ((-1, None), "failed"),
                                ((502, None), "failed")):
            with patch.object(finding_poc, "_call", return_value=reply) as call:
                self.assertEqual(finding_poc.run_poc("/s", request), expected, reply)
            self.assertEqual(call.call_args[0], ("/s", "POST", "/confirm/poc", request, {},
                                                 cp.CONFIRM_MAX_RESPONSE, 80))
        self.assertEqual(finding_poc.run_poc(None, request), "unavailable")


if __name__ == "__main__":
    unittest.main()
