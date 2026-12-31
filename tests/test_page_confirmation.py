"""Tests of plain PHP pages in a standalone application: the spec, the database evidence, the harness and the
sandbox service. The IDs are those of docs/prompts/standalone-sandbox.md, section 7."""

import copy
import hashlib
import io
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path

from codevisor.sandbox import confirm_harness as harness
from codevisor.sandbox import confirm_oracles as oracles
from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox import confirm_sandbox as cs
from codevisor.sandbox import connect_confirm as cc

RUN_ID = "a" * 32
TOKEN = "cvm00112233445566"
ENTRY = {"id": "E1", "kind": "script", "hook": None, "route": None, "methods": None, "unauthenticated": True}
APP = {"php": "8.2", "php_source": "default", "web_root": "shop", "url_path": "shop", "siblings": False,
       "database": {"host": "localhost", "port": 3306, "user": "u", "password": "p", "name": "d"}, "env": {},
       "sql_file": None, "sql_mode": None, "sql_server": None}
TEXTS = [["SELECT id FROM items WHERE label='", "'"]]
STATEMENT = {"path": "shop/find.php", "line": 4, "sql": "SELECT id FROM items WHERE label='1'", "reason": None}


def finding(kind="sqli", path="shop/find.php"):
    return {"id": "F" + "0" * 16, "class": kind, "rule": "r", "title": "t", "entries": [dict(ENTRY, path=path)],
            "sink": {"path": path, "line": 4, "name": "mysqli_query"}}


def spec(kind="sqli", texts=TEXTS, **over):
    marker = "{{MARKER_VALUE}}" if kind == "sqli" else "{{MARKER_TAG}}"
    return {"template": "script_page", "entry_id": "E1", **copy.deepcopy(cp.PAGE_FIXED), "method": "GET",
            "params": [{"name": "q", "value": marker, "location": "query"}],
            "oracle": {"kind": cp.PAGE_ORACLES[kind][0], "compare_role": None, "observe": None, "baseline": None,
                       "statement": {"path": "shop/find.php", "line": 4, "texts": texts} if kind == "sqli" else None},
            "rationale": "Send the marker to the page.", "conditions": [], "login": None,
            "manual": {"setup": [], "steps": ["Open {{SITE_URL}}shop/find.php.", "Search for {{MARKER}}."],
                       "vulnerable_if": "It is there.", "safe_if": "It is not there."}, **over}


def sent(sql, connection=7, command="Query"):
    return "\t\t%6d %s\t%s\n" % (connection, command, sql)


def refused(sql, code=1146, message="Table 'd.items' doesn't exist", connection=7, end="\n"):
    return "2026-12-23 13:30:22 %d u[u] @ localhost [] `d` ERROR %d: %s : %s %s" % (connection, code, message, sql, end)


class ProtocolTests(unittest.TestCase):
    def test_good_specs(self):
        for kind in ("sqli", "xss"):
            self.assertIsNone(cp.validate_spec(spec(kind), finding(kind)))
        array = spec(params=[{"name": "filter[a b][]", "value": "{{MARKER_VALUE}}", "location": "body"},
                             {"name": "save", "value": "", "location": "body"},
                             {"name": "p", "value": "1", "location": "query"}], method="POST")
        self.assertIsNone(cp.validate_spec(array, finding()))

    def test_C3_unsafe_path_unknown_template_or_other_entry_is_refused(self):
        for path in ("../x.php", "/etc/x.php", "shop/../../x.php", "C:/x.php", "shop\\x.php", "shop/x.txt", "", None,
                     "shop//x.php", "shop/x.php\n"):
            self.assertIn("path", cp.validate_spec(spec(), finding(path=path)), path)
        self.assertIsNotNone(cp.validate_spec(spec(template="page"), finding()))
        plain = {key: value for key, value in spec(template="page").items() if key not in ("conditions", "login")}
        self.assertIn("template", cp.validate_spec(plain, finding()))
        self.assertIn("entry_id", cp.validate_spec(spec(entry_id="E2"), finding()))
        other = finding()
        other["entries"][0]["kind"] = "shortcode"
        self.assertIn("entry_id", cp.validate_spec(spec(), other))

    def test_a_page_spec_has_nothing_from_wordpress(self):
        for key, value in (("role", "administrator"), ("action", "x"), ("route", "/x"), ("nonce", {"action": "a", "param": "b"}),
                           ("fixtures", [{}]), ("screenshots", [{}]), ("php", "8.2"), ("shortcode", "x")):
            self.assertIsNotNone(cp.validate_spec(spec(**{key: value}), finding()), key)
        self.assertIsNotNone(cp.validate_spec(dict(spec(), path="shop/other.php"), finding()))

    def test_fields(self):
        good = {"name": "q", "value": "{{MARKER_VALUE}}", "location": "query"}
        extra = {"name": "x", "value": "1", "location": "query"}
        self.assertIsNone(cp.validate_spec(spec(params=[good, extra]), finding()))
        self.assertIsNone(cp.validate_spec(spec(params=[good, dict(extra, value="{{NEW_VALUE}}")]), finding()))
        for params in ([], [extra], [good, dict(extra, value="{{MARKER_VALUE}}")], [good, dict(extra, value="{{MARKER}}")],
                       [dict(good, value="x{{MARKER_VALUE}}")], [dict(good, value="{{MARKER_TAG}}")], [good, good], [good, extra, extra],
                       [dict(good, name="a b")], [dict(good, name="a.b")], [dict(good, name="q[")], [dict(good, location="body")],
                       [dict(good, location="attribute")], [good, dict(extra, value="a\x00")],
                       [good] + [dict(extra, name="x%d" % n) for n in range(cp.MAX_PAGE_PARAMS)]):
            self.assertIsNotNone(cp.validate_spec(spec(params=params), finding()), params)
        self.assertIsNotNone(cp.validate_spec(spec(method="PUT"), finding()))

    def test_the_check_belongs_to_the_class_and_names_the_statement(self):
        def oracle(**over):
            return dict(spec()["oracle"], **over)
        self.assertIsNotNone(cp.validate_spec(spec(oracle=oracle(kind="query_log")), finding()))
        self.assertIsNotNone(cp.validate_spec(spec(oracle=oracle(kind="html_marker", statement=None)), finding()))
        self.assertIsNotNone(cp.validate_spec(spec(oracle=oracle(statement=None)), finding()))
        for texts in ([], [[]], [[" ", "x"]], [["a", 1]], [["x" * 8001]], [["a"]] * 9, "x"):
            self.assertIsNotNone(cp.validate_spec(spec(texts=texts), finding()), texts)
        page = spec("xss")
        page["oracle"]["statement"] = spec()["oracle"]["statement"]
        self.assertIsNotNone(cp.validate_spec(page, finding("xss")))

    def test_conditions_and_manual(self):
        good = {"path": "shop/find.php", "line": 3, "text": "$n > 0"}
        self.assertIsNone(cp.validate_spec(spec(conditions=[good]), finding()))
        for bad in ([dict(good, line=0)], [dict(good, path="../x")], [dict(good, text="")], [good] * 13, None):
            self.assertIsNotNone(cp.validate_spec(spec(conditions=bad), finding()), bad)
        manual = dict(spec()["manual"], safe_if="{{POST_ID}}")
        self.assertIn("POST_ID", cp.validate_spec(spec(manual=manual), finding()))

    def test_C9_a_page_has_no_test_in_a_plugin_and_the_model_does_not_get_the_template(self):
        report = {"id": "F" + "0" * 16, "class": "sqli", "reachability": {"entries": [
            dict(ENTRY), {"id": "E2", "kind": "wp_ajax_nopriv", "hook": "wp_ajax_nopriv_x"}, dict(ENTRY, id="E3", assumed=True)]}}
        self.assertEqual([item["id"] for item in cp.testable_entries(report)], ["E2"])
        self.assertEqual([item["id"] for item in cp.testable_entries(report, True)], ["E1"])
        self.assertEqual((cp.oracles_for(report), cp.oracles_for(report, True)), (("query_log",), ("query_accepted",)))
        self.assertFalse(cp.is_testable(dict(report, **{"class": "csrf"}), True))
        self.assertNotIn("script_page", json.dumps(cp.spec_schema()))
        self.assertNotIn("query_accepted", json.dumps(cp.spec_schema()))
        self.assertNotIn("path", cp.finding_digest(report)["entries"][0])
        page = cp.finding_digest(report, {"id": "E1", "path": "a/b.php"})
        self.assertEqual([(item["id"], item["path"]) for item in page["entries"]], [("E1", "a/b.php")])

    def test_run_request(self):
        base = {"run_id": RUN_ID, "revision": "shop-" + "b" * 32, "archive": "shop.zip", "archive_sha256": "c" * 64,
                "finding": finding(), "spec": spec(), "app": APP}
        check = {"statements": [STATEMENT], "creates": [], "omitted": 0, "repair": False}
        self.assertIsNone(cp.validate_run_request(base))
        self.assertIsNone(cp.validate_run_request(dict(base, schema_check=check, keep=True)))
        self.assertEqual(cp.validate_run_request({k: v for k, v in base.items() if k != "app"}), "keys")
        self.assertEqual(cp.validate_run_request(dict(base, php="8.2")), "keys")
        self.assertIn("PHP", cp.validate_run_request(dict(base, app=dict(APP, php="5.6"))))
        self.assertIn("needs a database", cp.validate_run_request(dict(base, app=dict(APP, database=None))))
        self.assertIsNone(cp.validate_run_request(dict(base, app=dict(APP, database=None), finding=finding("xss"),
                                                       spec=spec("xss"))))
        self.assertIsNotNone(cp.validate_run_request(dict(base, schema_check=dict(check, omitted=-1))))
        # The statements of a large application fit. The other parts keep the old limit.
        many = dict(check, statements=[dict(STATEMENT, line=n + 1, sql="SELECT 1 " + "x" * 900) for n in range(200)])
        self.assertIsNone(cp.validate_run_request(dict(base, schema_check=many)))
        huge = dict(check, statements=[dict(STATEMENT, line=n + 1, sql="SELECT 1 " + "x" * 900) for n in range(1200)])
        self.assertEqual(cp.validate_run_request(dict(base, schema_check=huge)), "size")
        long = dict(finding(), title="x" * (65 * 1024))
        self.assertEqual(cp.validate_run_request(dict(base, finding=long)), "size")


class StatementTests(unittest.TestCase):
    def test_a_refused_statement_is_found_by_connection_and_text(self):
        log = sent("SELECT 1", 7) + sent("SELECT\n 2 ", 8) + sent("SELECT 1", 9) + sent("x", 7, "Init DB") + sent("SELECT 3", 7, "Prepare")
        rows = oracles.read_statements(log, refused("SELECT 1", connection=9))
        self.assertEqual([(row["sql"], row["connection"], bool(row["error"])) for row in rows],
                         [("SELECT 1", 7, False), ("SELECT\n 2", 8, False), ("SELECT 1", 9, True)])
        self.assertEqual(rows[2]["error"], {"code": 1146, "message": "Table 'd.items' doesn't exist"})

    def test_log_entry_with_a_time(self):
        rows = oracles.read_statements("261223 13:17:32\t     3 Connect\tu@x on d\n261223 13:17:32\t     3 Query\tselect 1\n", "")
        self.assertEqual([row["sql"] for row in rows], ["select 1"])

    def test_a_cut_error_entry_has_no_line_end(self):
        long = "SELECT 1 FROM a WHERE b='" + "x" * 2000 + "'"
        errors = refused(long[:1000], end="") + refused("SELECT 5", connection=8)
        rows = oracles.read_statements(sent(long) + sent("SELECT 5", 8) + sent("SELECT 6", 8), errors)
        self.assertEqual([bool(row["error"]) for row in rows], [True, True, False])

    def test_a_refused_prepare_and_a_second_statement(self):
        rows = oracles.read_statements(sent("SELECT 1; SELECT 2 FROM nope"), refused("SELECT 2 FROM nope") + refused("SELECT ? FROM nope", connection=8))
        self.assertEqual([(row["sql"], row["error"]["code"]) for row in rows],
                         [("SELECT 1; SELECT 2 FROM nope", 1146), ("SELECT ? FROM nope", 1146)])

    def test_a_message_with_the_separator(self):
        rows = oracles.read_statements(sent("SELECT ' : '"), refused("SELECT ' : '", 1064, "near 'a : b'"))
        self.assertEqual([row["error"]["code"] for row in rows], [1064])

    def test_the_statement_of_the_finding(self):
        match = lambda parts, sql: oracles.is_statement([parts], sql)
        self.assertTrue(match(["SELECT a  FROM t\n WHERE b='", "'"], "SELECT a FROM t WHERE b='x'"))
        self.assertTrue(match(["UPDATE t SET a='", "',b='", "' WHERE id='", "'"], "UPDATE t SET a='1',b='2' WHERE id=''"))
        self.assertFalse(match(["UPDATE t SET a='", "',b='", "' WHERE id='", "'"], "UPDATE t SET a='1' WHERE id=''"))
        self.assertFalse(match(["SELECT a FROM t WHERE b='", "'"], "SELECT c FROM t WHERE b='x'"))
        self.assertFalse(match(["SELECT a FROM t WHERE b='", "'"], "SELECT a FROM t WHERE b='x' LIMIT 1"))
        self.assertFalse(match(["SELECT a FROM t WHERE b='", "'"], "SELECT a FROM t WHERE b='"))
        self.assertTrue(match(["SELECT 1"], "SELECT 1"))
        self.assertFalse(match(["SELECT 1"], "SELECT 1 "  "+ 1"))
        self.assertTrue(match(["SELECT a FROM t WHERE id=", ""], "SELECT a FROM t WHERE id=5"))

    def test_the_place_of_the_value(self):
        for sql, place in (("a='5'", "'"), ('a="x5"', '"'), ("a=5", ""), ("a=`5`", "`"), ("a /* 5 */", "comment"), ("a=6", None),
                           ("a='it''s 5'", "'"), ("a='\\' 5'", "'")):
            self.assertEqual(oracles.value_place(sql, "5"), place, sql)


def observed(neutral, marked, errors=("", ""), texts=TEXTS):
    return {"marker": TOKEN, "values": {}, "statement": {"path": "shop/find.php", "line": 4, "texts": texts},
            "neutral": {"value": "111", "statements": oracles.read_statements(neutral, errors[0])},
            "attack": {"value": "222", "statements": oracles.read_statements(marked, errors[1])}}


def select(value):
    return "SELECT id FROM items WHERE label='%s'" % value


class QueryAcceptedTests(unittest.TestCase):
    RAW = select("222'/*%s*/'" % TOKEN)

    def decide(self, *args, **kwargs):
        decision = oracles.decide("query_accepted", observed(*args, **kwargs))
        self.assertIn(decision[1], cp.REASONS[decision[0]])
        return decision

    def test_C4_only_the_raw_value_is_confirmed(self):
        self.assertEqual(self.decide(sent(select("111")), sent(self.RAW))[:2], oracles.CONFIRMED)
        for value in ("222\\'/*%s*/\\'" % TOKEN, "222''/*%s*/''" % TOKEN):
            self.assertEqual(self.decide(sent(select("111")), sent(select(value)))[:2], oracles.SILENT, value)
            self.assertEqual(self.decide(sent(select("111"), command="Execute"), sent(select(value), command="Execute"),
                                         texts=[["SELECT id FROM items WHERE label=", ""]])[:2], oracles.SILENT)
        number = [["SELECT id FROM items WHERE id=", ""]]
        self.assertEqual(self.decide(sent("SELECT id FROM items WHERE id=111"), sent("SELECT id FROM items WHERE id=222"),
                                     texts=number)[:2], oracles.SILENT)
        self.assertEqual(self.decide(sent("SELECT id FROM items WHERE id=111"),
                                     sent("SELECT id FROM items WHERE id=222/*%s*/" % TOKEN), texts=number)[:2], oracles.CONFIRMED)
        double = [['SELECT id FROM items WHERE label="', '"']]
        self.assertEqual(self.decide(sent('SELECT id FROM items WHERE label="111"'), sent(
            'SELECT id FROM items WHERE label="222"/*%s*/""' % TOKEN), texts=double)[:2], oracles.CONFIRMED)

    def test_C5_a_refused_statement_is_not_confirmed(self):
        both = (refused(select("111")), refused(self.RAW))
        result, reason, detail = self.decide(sent(select("111")), sent(self.RAW), both)
        self.assertEqual((result, reason), ("not_testable", "statement_refused"))
        self.assertIn("error 1146", detail)
        self.assertIn("left its place", detail)
        for errors in (("", refused(self.RAW)), (refused(select("111")), "")):
            self.assertEqual(self.decide(sent(select("111")), sent(self.RAW), errors)[:2], ("not_testable", "statement_refused"))
        # A prepared statement that the database refuses is only in the error log.
        self.assertEqual(self.decide("", "", both)[:2], ("not_testable", "statement_refused"))

    def test_value_in_the_name_of_a_table(self):
        def error(sql, message, code=1146):
            return refused(sql, code, message)
        plain, quoted = [["SELECT * FROM p_", "_s WHERE a=1"]], [["SELECT * FROM `p_", "` WHERE a=1"]]
        for texts, neutral, attack, missing, code in (
                (plain, "SELECT * FROM p_111_s WHERE a=1", "SELECT * FROM p_222/*%s*/_s WHERE a=1" % TOKEN, "Table 'd.p_222' doesn't exist", 1146),
                (quoted, "SELECT * FROM `p_111` WHERE a=1", "SELECT * FROM `p_222`/*%s*/.`222` WHERE a=1" % TOKEN, "Unknown database 'p_222'", 1049)):
            errors = (error(neutral, "Table 'd.p_111_s' doesn't exist"), error(attack, missing, code))
            self.assertEqual(self.decide(sent(neutral), sent(attack), errors, texts=texts)[:2], oracles.CONFIRMED, attack)
            syntax = (errors[0], error(attack, "You have an error in your SQL syntax near '222'", 1064))
            self.assertEqual(self.decide(sent(neutral), sent(attack), syntax, texts=texts)[:2], ("not_testable", "statement_refused"))
        safe = "SELECT * FROM `p_222``/*%s*/.``222` WHERE a=1" % TOKEN
        errors = (error("SELECT * FROM `p_111` WHERE a=1", "Table 'd.p_111' doesn't exist"), error(safe, "Table 'd.p_222' doesn't exist"))
        self.assertEqual(self.decide(sent("SELECT * FROM `p_111` WHERE a=1"), sent(safe), errors, texts=quoted)[:2],
                         ("not_testable", "statement_refused"))

    def test_an_error_of_another_statement_or_connection_changes_nothing(self):
        errors = (refused("SELECT nope"), refused("SELECT nope") + refused(self.RAW, connection=99))
        self.assertEqual(self.decide(sent(select("111")), sent(self.RAW), errors)[:2], oracles.CONFIRMED)

    def test_the_neutral_statement_must_be_accepted_and_have_the_value(self):
        self.assertEqual(self.decide("", sent(self.RAW))[:2], ("not_testable", "statement_refused"))
        self.assertEqual(self.decide(sent(select("other")), sent(self.RAW))[:2], ("not_testable", "statement_refused"))

    def test_another_statement_with_the_marker_is_not_evidence(self):
        other = "SELECT label FROM items WHERE label='222'/*%s*/''" % TOKEN
        safe = select("222\\'/*%s*/\\'" % TOKEN)
        self.assertEqual(self.decide(sent(select("111")), sent(other) + sent(safe))[:2], oracles.SILENT)
        self.assertEqual(self.decide(sent("SELECT 1"), sent(other))[:2], ("not_testable", "condition_unmet"))

    def test_a_value_in_a_comment_or_a_name_is_not_evidence(self):
        for form in ("SELECT id /* %s */ FROM items", "SELECT id FROM items -- %s"):
            texts = [form.split("%s")]
            decision = self.decide(sent(form % "111"), sent(form % ("222'/*%s*/'" % TOKEN)), texts=texts)
            self.assertNotEqual(decision[0], "confirmed", form)

    def test_a_line_comment_before_the_value_does_not_hide_it(self):
        texts = [["SELECT id -- the id\nFROM items WHERE label='", "'"]]
        sql = "SELECT id -- the id\nFROM items WHERE label='%s'"
        self.assertEqual(self.decide(sent(sql % "111"), sent(sql % ("222'/*%s*/'" % TOKEN)), texts=texts)[:2], oracles.CONFIRMED)

    def test_the_record_shows_both_statements(self):
        obs = observed(sent(select("111")), sent(self.RAW), ("", refused(self.RAW)))
        record = oracles.summarize("query_accepted", obs, oracles.query_accepted(obs))["database"]
        self.assertEqual(record["neutral"], {"sql": select("111"), "connection": 7, "accepted": True, "error": None})
        self.assertEqual((record["marker"]["accepted"], record["marker"]["error"]["code"]), (False, 1146))
        obs = observed("", "")
        self.assertEqual(oracles.summarize("query_accepted", obs, ("a", "b", "c"))["database"], {"neutral": None, "marker": None})
        self.assertNotIn("database", oracles.summarize("html_marker", {}, ("a", "b", "c")))


class FakeSite:
    """A page and its database. `page(values)` returns (response, [(sql, error or None)])."""

    def __init__(self, page, missing=()):
        self.page, self.missing = page, list(missing)
        self.requests, self.marks, self.asked, self.shots = [], 0, [], []
        self.log = self.errors = ""
        self.fatal, self.keep = b"", False

    def http(self, requests):
        request = requests[0]
        self.requests.append(request)
        response, statements = self.page(self, {**request["query"], **(request["body"] or {})})
        for sql, error in statements:
            self.log += sent(sql)
            if error:
                self.errors += refused(sql, *error)
        return [{"headers": {"content-type": "text/html"}, "body": "", "error": None, "status": 200, **response}]

    def mark_sql(self):
        self.marks += 1
        self.log = self.errors = ""

    def sql_record(self):
        return self.log, self.errors

    def add_missing(self, check, statements):
        self.asked.append(statements)
        added, self.missing = self.missing, []
        return added

    def read_file(self, path):
        return self.fatal if path == harness.PHP_ERROR_LOG else None

    def screenshot(self, item):
        self.shots.append(item)
        return {"status": 200, "path": "/", "png": None, "error": "none"}


CHECK = {"statements": [STATEMENT, dict(STATEMENT, line=9, sql="SELECT x FROM other WHERE y=1"),
                        dict(STATEMENT, line=11, sql=None, reason="unknown")], "creates": [], "omitted": 0, "repair": False}
ADDED = [{"table": "items", "column": None, "at": [{"path": "shop/find.php", "line": 4}]}]
ITEMS = (1146, "Table 'd.items' doesn't exist")


def run_page(site, page_spec=None, kind="sqli", check=CHECK):
    return harness.run_page_test(site, page_spec or spec(kind), finding(kind), RUN_ID, "/shop/find.php", check)


class HarnessTests(unittest.TestCase):
    def outcome(self, page, missing=(), **kwargs):
        self.site = FakeSite(page, missing)
        out = run_page(self.site, **kwargs)
        cp.make_result(RUN_ID, out["result"], out["reason"], out["detail"], observations=out["observations"],
                       schema=out.get("schema"), transcript=out["transcript"])
        return out

    @staticmethod
    def raw(site, values):
        return {}, [("SELECT 1", None), (select(values["q"]), None)]

    def test_requests(self):
        page = spec(method="POST", params=[{"name": "a[b]", "value": "{{MARKER_VALUE}}", "location": "body"},
                                           {"name": "save", "value": "1", "location": "body"},
                                           {"name": "step", "value": "2", "location": "query"}])
        self.outcome(lambda site, values: ({}, []), page_spec=page)
        control, marker = self.site.requests
        self.assertEqual((control["method"], control["path"], control["query"], control["cookies"]),
                         ("POST", "/shop/find.php", {"step": "2"}, {}))
        self.assertEqual(control["body"]["save"], "1")
        self.assertRegex(control["body"]["a[b]"], r"\A[0-9]{9}\Z")
        self.assertRegex(marker["body"]["a[b]"], r"\A[0-9]{9}'/\*cvm[0-9a-f]{16}\*/'\Z")
        self.assertNotEqual(control["body"]["a[b]"], marker["body"]["a[b]"][:9])

    def test_a_page_that_refuses_a_stored_value(self):
        """The neutral request stores a row. The marker request needs another e-mail address."""
        stored = set()

        def register(site, values):
            if values["mail"] in stored:
                return {"body": "already registered"}, []
            stored.add(values["mail"])
            return {}, [(select(values["q"]), None)]
        page = spec()
        page["params"].append({"name": "mail", "value": "{{NEW_VALUE}}", "location": "query"})
        self.assertEqual(self.outcome(register, page_spec=page)["result"], "confirmed")
        self.assertEqual([request["query"]["mail"] for request in self.site.requests], ["21", "22"])

    def test_raw_value_is_confirmed_as_shipped(self):
        out = self.outcome(self.raw)
        self.assertEqual((out["result"], out["schema"]), ("confirmed", {"database": "supplied", "additions": [], "guessed_type": False}))
        self.assertEqual(self.site.marks, 2)
        self.assertEqual(self.site.asked, [])
        self.assertIn("logs/01-neutral-query.log", out["evidence"])
        self.assertIn("logs/02-marker-sql-errors.log", out["evidence"])
        self.assertTrue(out["transcript"]["oracle"]["database"]["marker"]["accepted"])
        self.assertEqual(set(out["transcript"]["values"]), {"MARKER", "MARKER_TAG", "MARKER_VALUE", "NEW_VALUE"})
        self.assertEqual(out["transcript"]["values"]["MARKER_VALUE"], self.site.requests[1]["query"]["q"])

    def test_the_marker_fits_the_place_of_the_neutral_value(self):
        number = spec(texts=[["SELECT id FROM items WHERE id=", ""]])
        out = self.outcome(lambda site, values: ({}, [("SELECT id FROM items WHERE id=" + values["q"], None)]), page_spec=number)
        self.assertEqual(out["result"], "confirmed")
        self.assertRegex(self.site.requests[1]["query"]["q"], r"\A[0-9]{9}/\*cvm[0-9a-f]{16}\*/\Z")
        double = spec(texts=[['SELECT id FROM items WHERE a="', '"']])
        out = self.outcome(lambda site, values: ({}, [('SELECT id FROM items WHERE a="%s"' % values["q"], None)]), page_spec=double)
        self.assertEqual(out["result"], "confirmed")
        self.assertRegex(self.site.requests[1]["query"]["q"], r'\A[0-9]{9}"/\*cvm[0-9a-f]{16}\*/"\Z')

    def test_escaped_value_is_not_reproduced_and_changes_no_database(self):
        out = self.outcome(lambda site, values: ({}, [(select(values["q"].replace("'", "\\'")), None)]), ADDED)
        self.assertEqual((out["result"], out["reason"], self.site.asked), ("not_reproduced", "oracle_silent", []))

    @staticmethod
    def needs_items(site, values):
        return {}, [(select(values["q"]), ITEMS if site.missing else None)]

    def test_C5_repair_comes_only_after_the_supplied_database(self):
        out = self.outcome(self.needs_items, ADDED)
        self.assertEqual((out["result"], out["schema"]), ("confirmed", {"database": "repaired", "additions": ADDED, "guessed_type": False}))
        self.assertEqual(self.site.asked, [[STATEMENT]])
        self.assertEqual(len(self.site.requests), 4)
        self.assertEqual(len({request["query"]["q"][:9] for request in self.site.requests}), 4)
        texts = {item["label"]: item["text"] for item in out["observations"]}
        self.assertIn("error 1146", texts["Supplied database"])
        self.assertIn("table items", texts["Added to the database"])
        self.assertIn("Marker request after schema repair", [item["title"] for item in out["transcript"]["requests"]])

    def test_C5_without_an_addition_it_stays_refused(self):
        for kwargs in ({"missing": []}, {"missing": ADDED, "check": None}):
            out = self.outcome(lambda site, values: ({}, [(select(values["q"]), ITEMS)]), **kwargs)
            self.assertEqual((out["result"], out["reason"]), ("not_testable", "statement_refused"))
            self.assertEqual(out["schema"]["database"], "supplied")
        self.assertEqual(self.site.asked, [])

    def test_a_safe_page_stays_safe_after_repair(self):
        out = self.outcome(lambda site, values: ({}, [(select(values["q"].replace("'", "\\'")), ITEMS if site.missing else None)]), ADDED)
        self.assertEqual((out["result"], out["schema"]["database"]), ("not_reproduced", "repaired"))

    def test_only_a_missing_table_or_column_is_added(self):
        out = self.outcome(lambda site, values: ({}, [(select(values["q"]), (1406, "Data too long"))]), ADDED)
        self.assertEqual((out["reason"], self.site.asked), ("statement_refused", []))

    def test_a_missing_table_of_another_statement_is_not_added_when_the_page_sent_the_statement(self):
        other = ("SELECT x FROM other WHERE y=5", (1146, "Table 'd.other' doesn't exist"))
        out = self.outcome(lambda site, values: ({}, [other, (select(values["q"]), (1406, "Data too long"))]), ADDED)
        self.assertEqual((out["reason"], self.site.asked), ("statement_refused", []))

    def test_a_table_that_an_earlier_statement_needs_is_added(self):
        def page(site, values):
            if site.missing:
                return {}, [("SELECT x FROM other WHERE y=5", (1146, "Table 'd.other' doesn't exist"))]
            return self.raw(site, values)
        out = self.outcome(page, ADDED)
        self.assertEqual((out["result"], out["schema"]["database"]), ("confirmed", "repaired"))
        self.assertEqual(self.site.asked, [[CHECK["statements"][1]]])

    def test_a_decided_result_needs_no_addition(self):
        other = ("SELECT x FROM other WHERE y=5", (1146, "Table 'd.other' doesn't exist"))
        for body, result in (("<", "confirmed"), ("&lt;", "not_reproduced")):
            out = self.outcome(lambda site, values: ({"body": values["q"].replace("<", body)}, [other]), ADDED, kind="xss")
            self.assertEqual((out["result"], out["schema"]["database"], self.site.asked), (result, "supplied", []))

    def test_a_repair_that_never_ends_stops(self):
        site = FakeSite(lambda site, values: ({}, [(select(values["q"]), ITEMS)]))
        site.add_missing = lambda check, statements: site.asked.append(1) or [dict(ADDED[0], table="t%d" % len(site.asked))]
        self.assertEqual(run_page(site)["reason"], "statement_refused")
        self.assertEqual(len(site.asked), harness.MAX_REPAIRS)

    def test_a_statement_that_did_not_run_is_not_a_safe_result(self):
        condition = {"path": "shop/find.php", "line": 3, "text": "mysqli_num_rows($r) > 0"}
        out = self.outcome(lambda site, values: ({}, []), page_spec=spec(conditions=[condition]))
        self.assertEqual((out["result"], out["reason"]), ("not_testable", "condition_unmet"))
        self.assertIn("mysqli_num_rows($r) > 0", out["detail"])
        self.assertIn("shop/find.php line 3", out["detail"])
        self.assertEqual(self.outcome(lambda site, values: ({}, []))["reason"], "condition_unmet")

    def test_C8_a_fatal_error_is_not_a_safe_result(self):
        def crash(site, values):
            site.fatal += b"Uncaught Error: nope in /var/www/html/shop/find.php:3\n"
            return {}, []
        for kind in ("sqli", "xss"):
            out = self.outcome(crash, kind=kind)
            self.assertEqual((out["result"], out["reason"]), ("not_testable", "page_crashed"))
            self.assertIn("Uncaught Error: nope", out["detail"])
        out = self.outcome(lambda site, values: ({"status": 500}, []), kind="xss")
        self.assertEqual(out["reason"], "page_crashed")

        def late(site, values):
            site.fatal += b"Uncaught Error: late in x.php:9\n"
            return self.raw(site, values)
        self.assertEqual(self.outcome(late)["result"], "confirmed")

    def test_C6_html(self):
        def page(form, **response):
            return lambda site, values: ({"body": form(values["q"]), **response}, [])
        escape = lambda text: text.replace("<", "&lt;").replace(">", "&gt;")
        out = self.outcome(page(lambda q: "<p>" + q), kind="xss")
        self.assertEqual(out["result"], "confirmed")
        self.assertIn("marker present", out["observations"][1]["text"])
        self.assertEqual(self.outcome(page(escape), kind="xss")["reason"], "oracle_silent")
        self.assertEqual(self.outcome(page(lambda q: q, headers={"content-type": "application/json"}), kind="xss")["result"], "not_reproduced")
        site = FakeSite(None)
        kept = []

        def stored(_, values):  # the control response already has the marker
            kept.append(values["q"])
            return {"body": run.marker_values["MARKER_TAG"]}, []
        site.page = stored
        run = harness.PageRun(site, spec("xss"), finding("xss"), RUN_ID, "/x.php", None)
        self.assertEqual(run.execute()[:2], oracles.CONTROL)

    def test_a_page_that_does_not_show_the_value(self):
        blank = lambda status: (lambda site, values: ({"status": status}, []))
        self.assertEqual(self.outcome(blank(200), kind="xss")["reason"], "oracle_silent")
        self.assertEqual(self.outcome(blank(302), kind="xss")["reason"], "condition_unmet")
        self.assertEqual(self.outcome(blank(404), kind="xss")["reason"], "condition_unmet")
        condition = [{"path": "a.php", "line": 2, "text": "$x"}]
        self.assertEqual(self.outcome(blank(200), kind="xss", page_spec=spec("xss", conditions=condition))["reason"], "condition_unmet")
        escaped = lambda site, values: ({"body": values["q"].replace("<", "&lt;")}, [])
        self.assertEqual(self.outcome(escaped, kind="xss", page_spec=spec("xss", conditions=condition))["reason"], "oracle_silent")

    def test_html_without_statements_reads_no_database(self):
        self.outcome(lambda site, values: ({"body": values["q"]}, []), kind="xss", check=None)
        self.assertEqual(self.site.marks, 0)

    def test_a_broken_record_or_spec_is_not_a_result_about_the_finding(self):
        site = FakeSite(self.raw)
        site.sql_record = lambda: (_ for _ in ()).throw(cs.SandboxError("The record of refused SQL statements does not work"))
        out = run_page(site)
        self.assertEqual((out["result"], "schema" in out), ("harness_error", False))
        out = run_page(FakeSite(self.raw), spec(method="PUT"))
        self.assertEqual(out["reason"], "spec_rejected")

    def test_the_shape_of_a_statement(self):
        shape = harness.statement_shape
        self.assertEqual(shape("SELECT  a FROM t WHERE b = '1' AND c=1"), shape("select a from t where b='x'/*k*/'' and c=55"))
        self.assertNotEqual(shape("SELECT a FROM t"), shape("SELECT b FROM t"))
        self.assertNotEqual(shape("SELECT a FROM t WHERE b='1'"), shape("SELECT a FROM t WHERE b='1' LIMIT 1"))


ENV = {"php": "8.2.1", "mariadb": "11.4.1", "php_line": "8.2",
       "images": {key: {"tag": key, "id": "1"} for key in ("app", "mariadb", "runner")}}


def step(path, method="POST", **params):
    return {"method": method, "path": path, "params": [{"name": key, "value": value} for key, value in params.items()]}


REGISTER = step("shop/register.php", name="{{LOGIN_NAME}}", email="{{LOGIN_EMAIL}}", password="{{LOGIN_PASSWORD}}",
                phone="{{LOGIN_PHONE}}")
SIGN_IN = step("shop/login.php", email="{{LOGIN_EMAIL}}", password="{{LOGIN_PASSWORD}}")


def plans(*named):
    return {"keys": ["login", "id"], "plans": [{"source": source, "steps": steps} for source, steps in named]}


LOGIN = plans(("code", [REGISTER, SIGN_IN]))
INSERT = dict(STATEMENT, path="shop/register.php", line=3, sql="INSERT INTO accounts (email) VALUES ('x')")
HEADER = dict(STATEMENT, path="shop/header.php", line=2, sql="SELECT title FROM banners")
LOGIN_CHECK = dict(CHECK, statements=[STATEMENT, INSERT, HEADER])
ACCOUNTS = [{"table": "accounts", "column": None, "at": [{"path": "shop/register.php", "line": 3}]}]


def php_string(value):
    return 's:%d:"%s";' % (len(value.encode()), value)


class FakeApp:
    """A standalone application with registration, login and one page that needs a session. It keeps PHP session
    files, answers requests and records SQL statements."""

    def __init__(self, safe=False, public=False, captcha=False, confirm_email=False, missing=(), header=False,
                 end_session=False, regenerate=True, echo_session=False):
        self.__dict__.update({key: value for key, value in locals().items() if key != "self"})
        self.missing = set(missing)
        self.requests, self.sessions, self.accounts, self.added, self.shots = [], {}, {}, [], []
        self.log = self.errors = ""
        self.ids, self.keep, self.every_id = 0, False, []

    def new_session(self, data=None):
        self.ids += 1
        ident = "sessionid%017d" % self.ids
        self.sessions[ident] = dict(data or {})
        self.every_id.append(ident)
        return ident

    def statement(self, sql, table=None):
        self.log += sent(sql)
        if table in self.missing:
            self.errors += refused(sql, 1146, "Table 'd.%s' doesn't exist" % table)
            return False
        return True

    def http(self, requests):
        request = requests[0]
        self.requests.append(request)
        values = {**request["query"], **(request["body"] or {})}
        ident = request["cookies"].get("PHPSESSID")
        headers = {"content-type": "text/html"}
        if ident not in self.sessions:
            ident = self.new_session()
            headers["set-cookie"] = "PHPSESSID=%s; path=/\ntheme=dark; path=/" % ident
        session = self.sessions[ident]
        page = request["path"].rsplit("/", 1)[1]
        body, status = "", 200
        if page in ("register.php", "login.php") and request["method"] == "GET":
            session["token"] = "csrf-%d" % len(self.requests)
            fields = ("name", "email", "password", "phone") if page == "register.php" else ("email", "password")
            body = ('<form action="/elsewhere"><input name="q"></form><form method=post><input type=hidden name=token '
                    'value="%s">%s</form>' % (session["token"], "".join("<input name=%s>" % name for name in fields)))
        elif page == "register.php":
            if values.get("token") != session.get("token"):
                body = "bad token"
            elif self.statement("INSERT INTO accounts (email) VALUES ('%s')" % values["email"], "accounts"):
                self.accounts[values["email"]] = None if self.confirm_email else values["password"]
                status = 302
        elif page == "login.php":
            good = values.get("token") == session.get("token") and not self.captcha \
                and self.accounts.get(values.get("email")) == values.get("password")
            if good:
                if self.regenerate:
                    del self.sessions[ident]
                    ident = self.new_session(session)
                    session = self.sessions[ident]
                    headers["set-cookie"] = "PHPSESSID=%s; path=/" % ident
                session.update(login=values["email"], id="1")
                status, headers["location"] = 302, "find.php?PHPSESSID=" + ident
            else:
                body = "wrong"
        else:
            if self.header and "login" not in session:
                self.statement("SELECT title FROM banners", "banners")
            if self.public or "login" in session:
                value = values["q"].replace("'", "\\'") if self.safe else values["q"]
                self.statement(select(value))
                body = "session %s" % ident if self.echo_session else ""
                if self.end_session and "/*" in values["q"]:
                    session.clear()
            else:
                status = 302
        return [{"headers": headers, "body": body, "error": None, "status": status}]

    def mark_sql(self):
        self.log = self.errors = ""

    def sql_record(self):
        # A log of the application can name a session.
        return self.log + "".join(sent("UPDATE s SET id='%s'" % ident) for ident in self.sessions), self.errors

    def add_missing(self, check, statements):
        self.added.append(statements)
        tables = [sql["sql"].split()[2] for sql in statements if sql["sql"].startswith("INSERT")]
        self.missing -= set(tables)
        return [item for item in ACCOUNTS if item["table"] in tables]

    def read_file(self, path):
        if path == harness.PHP_ERROR_LOG:
            return ("warning for %s" % " ".join(self.every_id)).encode() if self.every_id else None
        ident = path.rpartition("/sess_")[2]
        if not path.startswith("/tmp/sess_") or ident not in self.sessions:
            return None
        return "".join("%s|%s" % (key, php_string(value)) for key, value in self.sessions[ident].items()).encode()

    def screenshot(self, item):
        self.shots.append(item)
        return {"status": 200, "path": "/", "png": None, "error": "none"}


class LoginTests(unittest.TestCase):
    def run_app(self, app, login=LOGIN, check=LOGIN_CHECK, kind="sqli"):
        self.app = app
        out = run_page(app, spec(kind, login=login), kind=kind, check=check)
        cp.make_result(RUN_ID, out["result"], out["reason"], out["detail"], observations=out["observations"],
                       schema=out.get("schema"), transcript=out["transcript"], access=out.get("access"))
        self.assertLessEqual(len(out["observations"]), cp.MAX_OBSERVATIONS)
        self.assertTrue(out["observations"][-1]["label"].startswith("Oracle"))
        return out

    def pages(self):
        return [request["path"].rsplit("/", 1)[1] for request in self.app.requests]

    def assert_no_session_id(self, out):
        self.assertTrue(self.app.every_id)
        everything = json.dumps([out["transcript"], out["observations"], out["detail"],
                                 {name: data for name, data in out["evidence"].items() if isinstance(data, str)},
                                 self.app.shots])
        for ident in self.app.every_id:
            self.assertNotIn(ident, everything)

    def test_not_confirmed_without_and_confirmed_with_login(self):
        out = self.run_app(FakeApp(echo_session=True))
        self.assertEqual((out["result"], out["access"]), (
            "confirmed", {"without_login": "not_testable", "with_login": "confirmed", "source": "code"}))
        self.assertEqual(self.pages(), ["find.php"] * 2 + ["register.php"] * 2 + ["login.php"] * 2 + ["find.php"] * 2)
        self.assertEqual([request["cookies"] for request in self.app.requests[:3]], [{}, {}, {}])
        # One jar for the steps and the test. The id changes at the login and the test sends the new one.
        self.assertEqual(self.app.requests[-1]["cookies"]["PHPSESSID"], self.app.requests[-2]["cookies"]["PHPSESSID"])
        self.assertNotEqual(self.app.requests[-1]["cookies"]["PHPSESSID"], self.app.requests[-3]["cookies"]["PHPSESSID"])
        [login] = out["logins"]
        self.assertEqual(login["role"], "registered")
        self.assertRegex(login["user"], r"\Acvm_[a-z]{8}@example\.com\Z")
        self.assertRegex(login["password"], cp.LOGIN_PASSWORD)
        values = out["transcript"]["values"]
        self.assertEqual((values["LOGIN_EMAIL"], values["LOGIN_PASSWORD"]), (login["user"], login["password"]))
        self.assertRegex(values["LOGIN_PHONE"], r"\A9[0-9]{9}\Z")
        cp.validate_sandbox({"state": "open", "url": "http://cvm-aaaaaaaa.localhost:50123/", "path": "shop/",
                             "logins": out["logins"]})
        sent_token = self.app.requests[3]["body"]["token"]
        self.assertTrue(sent_token.startswith("csrf-"))
        titles = [item["title"] for item in out["transcript"]["requests"]]
        self.assertIn("Login step 2 of 2 (steps from the code)", titles)
        self.assertIn("Marker request with login", titles)
        self.assertEqual([item["label"] for item in out["transcript"]["requests"]][2:6],
                         ["login-1-form", "login-1", "login-2-form", "login-2"])
        labels = [item["label"] for item in out["observations"]]
        order = [labels.index(name) for name in ("Without login", "Result without login", "Login",
                                                 "Marker request with login (registered)")]
        self.assertEqual(order, sorted(order))
        self.assertIn("(hidden)", json.dumps(out["transcript"]))
        self.assertIn("theme=(hidden)", json.dumps(out["transcript"]))
        self.assert_no_session_id(out)

    def test_the_name_is_the_user_when_no_step_uses_the_address(self):
        steps = [step("shop/register.php", name="{{LOGIN_NAME}}", email="{{LOGIN_NAME}}", password="{{LOGIN_PASSWORD}}"),
                 step("shop/login.php", email="{{LOGIN_NAME}}", password="{{LOGIN_PASSWORD}}")]
        out = self.run_app(FakeApp(), plans(("owner", steps)))
        self.assertEqual(out["access"]["source"], "owner")
        self.assertRegex(out["logins"][0]["user"], r"\Acvm_[a-z]{8}\Z")

    def test_confirmed_without_login_stops(self):
        out = self.run_app(FakeApp(public=True))
        self.assertEqual((out["result"], out["access"], out["logins"]), (
            "confirmed", {"without_login": "confirmed", "with_login": None, "source": None}, []))
        self.assertEqual(self.pages(), ["find.php"] * 2)

    def test_a_safe_page_with_login_is_not_reproduced(self):
        out = self.run_app(FakeApp(safe=True))
        self.assertEqual((out["result"], out["access"]["with_login"]), ("not_reproduced", "not_reproduced"))
        self.assert_no_session_id(out)

    def test_the_second_plan_works_after_the_first_fails(self):
        wrong = [SIGN_IN]  # no registration
        out = self.run_app(FakeApp(), plans(("owner", wrong), ("code", [REGISTER, SIGN_IN])))
        self.assertEqual((out["result"], out["access"]["source"]), ("confirmed", "code"))
        self.assertEqual(self.pages().count("login.php"), 4)
        # A new account and no cookie for the second plan.
        self.assertEqual(self.app.requests[4]["cookies"], {})
        first, second = (self.app.requests[index]["body"]["email"] for index in (3, 7))
        self.assertNotEqual(first, second)
        self.assertEqual(out["transcript"]["values"]["LOGIN_EMAIL"], second)

    def test_no_plan_works(self):
        for app in (FakeApp(captcha=True), FakeApp(confirm_email=True), FakeApp()):
            login = plans(("owner", [step("shop/login.php", email="{{LOGIN_EMAIL}}", password="")]),
                          ("code", [REGISTER, SIGN_IN]))
            if not app.captcha and not app.confirm_email:  # a wrong password
                login = plans(("owner", [REGISTER, step("shop/login.php", email="{{LOGIN_EMAIL}}", password="")]))
            out = self.run_app(app, login)
            self.assertEqual((out["result"], out["reason"], out["access"]["with_login"], out["access"]["source"],
                              out["logins"]), ("not_testable", "login_failed", None, None, []))
            self.assertIn("Enter the login steps in the project panel.", out["detail"])
            self.assertIn("HTTP 200", out["detail"])
            self.assertIn("login, id was not set", out["detail"])
            # Each plan once: two requests without login, and two for each step.
            steps = sum(len(plan["steps"]) for plan in login["plans"])
            self.assertEqual(len(app.requests), 2 + 2 * steps)
            self.assertEqual(app.added, [])
            self.assert_no_session_id(out)

    def test_no_session_file(self):
        app = FakeApp()
        app.read_file = lambda path: None
        out = self.run_app(app)
        self.assertEqual(out["reason"], "login_failed")
        self.assertIn("PHP made no session file in /tmp", out["detail"])

    def test_a_get_step_without_fields_is_one_request(self):
        out = self.run_app(FakeApp(), plans(("owner", [step("shop/login.php", "GET")])))
        self.assertEqual((out["reason"], len(self.app.requests)), ("login_failed", 3))

    def test_a_missing_table_of_the_registration_is_added_once(self):
        out = self.run_app(FakeApp(missing={"accounts"}))
        self.assertEqual((out["result"], out["access"]["with_login"], out["schema"]["database"]),
                         ("confirmed", "confirmed", "repaired"))
        self.assertEqual(self.app.added, [[INSERT]])
        self.assertEqual(len(self.app.requests), 2 + 4 + 4 + 2)
        self.assertIn("table accounts", {item["label"]: item["text"] for item in out["observations"]}
                      ["Added to the database"])
        self.assertIn("Marker request with login after schema repair",
                      [item["title"] for item in out["transcript"]["requests"]])

    def test_a_missing_table_that_stays_ends_the_login(self):
        app = FakeApp(missing={"accounts"})
        app.add_missing = lambda check, statements: app.added.append(1) or [
            dict(ACCOUNTS[0], table="t%d" % len(app.added))]
        out = self.run_app(app)
        self.assertEqual((out["reason"], len(app.added)), ("login_failed", harness.MAX_REPAIRS))
        self.assertEqual(len(app.requests), 2 + 4 * (harness.MAX_REPAIRS + 1))

    def test_a_table_that_only_the_attempt_without_login_needs_is_not_added(self):
        out = self.run_app(FakeApp(header=True, missing={"banners"}))
        self.assertEqual((out["result"], out["schema"]["database"], self.app.added), ("confirmed", "supplied", []))

    def test_the_page_ends_the_session(self):
        out = self.run_app(FakeApp(safe=True, end_session=True))
        self.assertEqual((out["result"], out["reason"], out["access"]), (
            "not_testable", "login_failed",
            {"without_login": "not_testable", "with_login": "not_testable", "source": "code"}))
        self.assertIn("ended the session", out["detail"])
        out = self.run_app(FakeApp(end_session=True))
        self.assertEqual(out["result"], "confirmed")

    def test_a_cross_site_scripting_page_shows_no_session_id(self):
        app = FakeApp(echo_session=True)
        out = self.run_app(app, kind="xss", check=None)
        self.assertEqual((out["result"], out["reason"]), ("not_reproduced", "oracle_silent"))
        self.assertTrue(app.shots)
        self.assertEqual([shot["role"] for shot in out["transcript"]["screenshots"]], ["registered"])
        self.assert_no_session_id(out)

    def test_limits(self):
        many = [step("shop/login.php", email="a", **{"f%d" % n: "x" * 500 for n in range(cp.MAX_LOGIN_PARAMS - 1)})
                for _ in range(cp.MAX_LOGIN_STEPS)]
        app = FakeApp(missing={"accounts"})
        app.add_missing = lambda check, statements: app.added.append(1) or [
            dict(ACCOUNTS[0], table="t%d" % len(app.added))]
        out = self.run_app(app, plans(("owner", many), ("code", [REGISTER, *many[1:]])))
        self.assertEqual(out["reason"], "login_failed")
        self.assertIsNotNone(out["transcript"])
        cp.validate_transcript(out["transcript"])
        self.assertLessEqual(len(out["evidence"]), cc.MAX_EVIDENCE_FILES)
        # A hidden field does not take a login step past the limit of fields.
        self.assertEqual(max(len(request["body"] or {}) for request in app.requests), cp.MAX_LOGIN_PARAMS)

    def test_a_page_without_login_keeps_its_requests_and_hides_cookies(self):
        app = FakeApp(public=True)
        out = self.run_app(app, login=None)
        self.assertEqual(out["result"], "confirmed")
        self.assertNotIn("access", out)
        self.assertEqual([(request["method"], request["cookies"]) for request in app.requests], [("GET", {})] * 2)
        self.assertEqual([item["title"] for item in out["transcript"]["requests"]],
                         ["Control request", "Marker request"])
        self.assertEqual(out["transcript"]["requests"][0]["response"]["headers"]["set-cookie"],
                         "PHPSESSID=(hidden)\ntheme=(hidden)")
        self.assert_no_session_id(out)


class SessionTests(unittest.TestCase):
    def test_the_keys_of_a_session_file(self):
        keys = lambda text: harness.session_set_keys(text.encode())
        self.assertEqual(keys('login|s:5:"a@b.c";id|s:1:"3";'), {"login", "id"})
        # A string can hold the text of another key, and lengths are in bytes.
        self.assertEqual(keys('note|s:12:"id|s:1:"1";x";'), {"note"})
        self.assertEqual(keys('n|s:2:"\u00e9";id|i:0;'), {"n", "id"})
        self.assertEqual(keys('a|N;b|s:0:"";c|b:0;d|a:0:{}e|b:1;f|i:5;g|d:0.5;'), {"e", "f", "g"})
        self.assertEqual(keys('cart|a:1:{s:3:"a|b";a:1:{i:0;s:2:"}{";}}o|O:8:"stdClass":1:{s:1:"a";N;}id|s:1:"1";'),
                         {"cart", "o", "id"})
        self.assertEqual(keys('c|C:3:"Abc":3:{}|;}id|i:1;u|E:5:"A:one";'), {"c", "id", "u"})
        for broken in ("", "login", 'login|s:9:"a";', "login|x", "a|" + "a:1:{i:0;" * 100):
            self.assertEqual(keys(broken), set(), broken[:20])
        self.assertEqual(keys('id|i:1;login|s:9:"a";'), {"id"})

    def test_cookies(self):
        jar = {}
        harness.keep_cookies(jar, "a=1; path=/; HttpOnly\nb=2; expires=Thu, 01-Jan-2099 00:00:00 GMT\nc=3")
        self.assertEqual(jar, {"a": "1", "b": "2", "c": "3"})
        harness.keep_cookies(jar, "a=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; Max-Age=0\n"
                                  "b=9; expires=Thu, 01-Jan-1970 00:00:01 GMT\nc=4; Max-Age=0\nbroken\n=x")
        self.assertEqual(jar, {})
        harness.keep_cookies(jar, "d=5; Max-Age=60; expires=Thu, 01-Jan-1970 00:00:01 GMT")
        self.assertEqual(jar, {"d": "5"})
        harness.keep_cookies(jar, "\n".join("k%d=1" % n for n in range(100)))
        self.assertEqual(len(jar), harness.MAX_COOKIES)

    def test_hidden_fields(self):
        page = ('<form><input name=q><input type=hidden name=other value=1></form><form><input name=email>'
                '<input type="HIDDEN" name="token" value="a&amp;b"><input type=hidden name=long value="%s">'
                '<input type=submit name=go></form>' % ("x" * 513))
        self.assertEqual(harness.hidden_fields(page, {"email", "password"}), {"token": "a&b"})
        self.assertEqual(harness.hidden_fields(page, {"nothing"}), {})
        self.assertEqual(harness.hidden_fields("<input type=hidden name=email value=1>", {"email"}), {})


class Box:
    setup_info = {"egress": {"runner": {"1.1.1.1:443": "blocked"}}}

    def __init__(self, run_id, **options):
        self.options, self.keep = options, options["keep"]
        Box.last = self

    def __enter__(self):
        if Box.failure:
            raise Box.failure
        return self

    def __exit__(self, *_):
        self.closed = True

    def open_for_owner(self):
        return {"state": "open", "url": "http://cvm-aaaaaaaa.localhost:50123/", "logins": [], "path": "shop/"}

    def setup_log(self):
        return "ready\n"


class PageHarness:
    def __init__(self, database="repaired"):
        self.calls, self.database = [], database

    def run_page_test(self, *args):
        self.calls.append(args)
        return {"result": "confirmed", "reason": "oracle_observed", "detail": "It works.", "observations": [],
                "evidence": {"oracle.json": "{}"}, "transcript": {"spec": args[1]},
                "schema": {"database": self.database, "additions": ADDED if self.database == "repaired" else [], "guessed_type": False}}


class ServiceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.harness, self.kept = Path(folder.name), PageHarness(), []
        Box.failure = Box.last = None
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            for name in ("shop/find.php", "shop/sub dir/a b.php", "other/outside.php"):
                archive.writestr(name, "<?php echo 1;")
        self.data = out.getvalue()

    def handle(self, prepare_app=lambda php: ENV, path="shop/find.php", **over):
        def runner(args, data=None, timeout=60):
            if args[0] == "ps":
                return 0, "".join("cvm-%s-relay %s\n" % (run[:8], run) for run in self.kept).encode(), b""
            return 0, b"", b""
        helper = cc.Helper(root=self.root, fetch=lambda _: self.data, runner=runner, harness_loader=lambda: self.harness,
                           standalone_factory=Box, prepare_app=prepare_app, now=lambda: 0)
        request = {"run_id": RUN_ID, "revision": "shop-" + "b" * 32, "archive": "shop.zip",
                   "archive_sha256": hashlib.sha256(self.data).hexdigest(), "finding": finding(path=path), "spec": spec(),
                   "app": APP, "schema_check": CHECK, **over}
        return cp.validate_result(helper.handle(request), RUN_ID)

    def test_result_label_and_evidence(self):
        out = self.handle()
        self.assertEqual((out["result"], out["schema"]["database"]), ("confirmed", "repaired"))
        self.assertEqual(out["environment"]["php"], "8.2.1")
        self.assertNotIn("sandbox", out)
        self.assertEqual(self.harness.calls[0][4:], ("/shop/find.php", CHECK))
        # The start checks nothing and adds nothing: the test begins on the supplied database.
        self.assertNotIn("schema_check", Box.last.options)
        self.assertTrue(Box.last.closed)
        folder = self.root / out["evidence_path"]
        self.assertEqual(json.loads((folder / "summary.json").read_text())["label"], "Confirmed after schema repair")
        self.assertEqual(json.loads((folder / "schema.json").read_text())["additions"], ADDED)
        environment = json.loads((folder / "environment.json").read_text())
        self.assertEqual((environment["database"]["name"], "password" in environment["database"]), ("d", False))
        self.assertEqual(environment["egress"], Box.setup_info["egress"])
        self.assertEqual((folder / "logs/setup.log").read_text(), "ready\n")
        self.harness = PageHarness("supplied")
        out = self.handle()
        self.assertEqual(json.loads((self.root / out["evidence_path"] / "summary.json").read_text())["label"], "Confirmed as shipped")

    def test_access_and_the_account_of_a_login(self):
        access = {"without_login": "not_testable", "with_login": "confirmed", "source": "code"}
        logins = [{"role": "registered", "user": "cvm_abc@example.com", "password": "a" * 24}]
        plain = self.harness.run_page_test
        self.harness.run_page_test = lambda *args: dict(plain(*args), access=access, logins=logins)
        out = self.handle(keep=True)
        self.assertEqual((out["access"], out["sandbox"]["logins"]), (access, logins))
        self.assertEqual(json.loads((self.root / out["evidence_path"] / "summary.json").read_text())["access"], access)
        self.harness.run_page_test = plain
        out = self.handle(keep=True)
        self.assertNotIn("access", out)
        self.assertEqual(out["sandbox"]["logins"], [])

    def test_C1_path_in_a_subfolder_with_spaces(self):
        self.handle(path="shop/sub dir/a b.php")
        self.assertEqual(self.harness.calls[0][4], "/shop/sub%20dir/a%20b.php")

    def test_a_page_that_the_server_does_not_have(self):
        out = self.handle(path="other/outside.php")
        self.assertEqual((out["result"], out["reason"], self.harness.calls), ("not_testable", "no_request", []))

    def test_keep(self):
        out = self.handle(keep=True)
        self.assertEqual((out["sandbox"]["state"], out["sandbox"]["path"]), ("open", "shop/"))
        self.kept = [char * 32 for char in "123"]
        out = self.handle(keep=True)
        self.assertEqual((out["sandbox"]["state"], Box.last.options["keep"]), ("not_kept", False))

    def test_an_application_that_does_not_start(self):
        Box.failure = cs.SandboxError("The SQL file did not import: x", reason="sql_import_failed")
        out = self.handle()
        self.assertEqual((out["result"], out["reason"]), ("not_testable", "site_not_ready"))
        self.assertIn("did not import", out["detail"])
        Box.failure = cs.SandboxError("no", reason="timeout")
        self.assertEqual(self.handle()["reason"], "timeout")
        Box.failure = None
        self.assertEqual(self.handle(app=dict(APP, sql_file="none.sql"))["reason"], "site_not_ready")

        def missing(php):
            raise cc.environment.BuildError("no image", missing=True)
        self.assertEqual(self.handle(prepare_app=missing)["reason"], "unsupported_environment")

    def test_changed_upload_and_bad_request(self):
        self.assertEqual(self.handle(archive_sha256="0" * 64)["reason"], "digest_mismatch")
        self.assertEqual(self.handle(spec=spec(method="PUT"))["reason"], "spec_rejected")


if __name__ == "__main__":
    unittest.main()
