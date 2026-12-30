"""Login checks that compare 0 with an empty string: PHP 7 stops the visitor and PHP 8 does not."""

import hashlib
import unittest
from pathlib import Path

from codevisor.analysis.entry_points import SESSION_CHECK_REASON, REDIRECT_CHECK_RULE, SESSION_CHECK_RULE, URL_CHECK_RULE, _project_for
from codevisor.analysis.page_conditions import _compare, php8_open_checks
from codevisor.analysis.scan import read_directory
from codevisor.analysis.vuln_scan import run_scan, to_sarif
from codevisor.review.triage_bundle import build_bundles

FIXTURE = Path(__file__).parent / "fixtures" / "standalone" / "session-checks"
AWAY = "{ header('location:x.php'); exit; }"
BROKEN = "if(strlen($_SESSION['id'])=='') " + AWAY + "\n"
VALID = "if(!isset($_SESSION['id'])) " + AWAY + "\n"
CODE = "echo 'members';"


def scan(page, **files):
    """The findings of this rule. ``files``: more files of the application."""
    sources = [("page.php", page), *((name + ".php", code) for name, code in files.items())]
    report = run_scan([(path, ("<?php\n" + code).encode()) for path, code in sources])
    return [f for f in report["findings"] if f["rule"] == SESSION_CHECK_RULE]


class UrlExceptionTests(unittest.TestCase):
    CHECK = "if (!$_SESSION['id'] && !$_SESSION['pupil'] && %s) " + AWAY + "\n" + CODE

    def found(self, page):
        report = run_scan([("page.php", ("<?php\n" + page).encode())])
        return [f for f in report["findings"] if f["rule"] == URL_CHECK_RULE]

    def test_exception_that_the_url_can_meet(self):
        for part in ("strpos($_SERVER['PHP_SELF'], 'index.php') === false", "(basename($_SERVER['PHP_SELF']) != 'index.php')",
                     "!strstr($_SERVER[\"REQUEST_URI\"], 'login')"):
            found, = self.found(self.CHECK % part)
            self.assertEqual((found["cwe"], found["reachability"]["exposure"], found["priority"]),
                             ("CWE-288", "unauthenticated", 90), part)

    def test_other_checks(self):
        for part in ("strpos($_SERVER['SCRIPT_NAME'], 'index.php') === false", "$closed", "true"):
            self.assertEqual(self.found(self.CHECK % part), [], part)
        url = "strpos($_SERVER['PHP_SELF'], 'index.php') === false"
        self.assertEqual(self.found("if ($_SESSION['id'] && %s) %s\n%s" % (url, AWAY, CODE)), [])
        self.assertEqual(self.found("if (!$_SESSION['id'] && %s) { $menu = 0; }\n%s" % (url, CODE)), [])
        self.assertEqual(self.found("if (%s) %s\n%s" % (url, AWAY, CODE)), [])
        self.assertEqual(self.found("if ($_SESSION['fn'] != 'a' && %s) %s\n%s" % (url, AWAY, CODE)), [])


class RedirectWithoutExitTests(unittest.TestCase):
    HEADER = "header('Location: index.php');"

    def found(self, page, **files):
        sources = [("page.php", "<?php\n" + page), *((name + ".php", "<?php\n" + code) for name, code in files.items())]
        report = run_scan([(path, code.encode()) for path, code in sources])
        return [(f["sink"]["path"], f["cwe"], f["reachability"]["exposure"], f["priority"]) for f in report["findings"]
                if f["rule"] == REDIRECT_CHECK_RULE]

    def test_check_that_does_not_stop(self):
        check = "if (strlen($_SESSION['id']) == 0) { $_SESSION['id'] = ''; %s }" % self.HEADER
        self.assertEqual(self.found(check + "\n" + CODE), [("page.php", "CWE-698", "unauthenticated", 100)])
        self.assertEqual(self.found("include 'c.php';\ncheck_login();\n" + CODE, c="function check_login() { %s }" % check),
                         [("c.php", "CWE-698", "unauthenticated", 100)])

    def test_check_that_stops_or_has_no_code_behind_it(self):
        test = "if (!isset($_SESSION['id'])) { %s }"
        for page in (test % (self.HEADER + " exit;") + CODE, test % (self.HEADER + " die();") + CODE, test % self.HEADER,
                     test % self.HEADER + " else { %s }" % CODE, "function f() { %s }" % (test % (self.HEADER + " return;")),
                     "if (isset($_SESSION['id'])) { %s }\n%s" % (self.HEADER, CODE),
                     test % "echo 'guest';" + CODE):
            self.assertEqual(self.found(page), [], page)
        second = "function check_permission() { if (!allowed($_SESSION['id'])) { exit; } }"
        self.assertEqual(self.found(test % self.HEADER + "\ninclude 'p.php';\ncheck_permission();\n" + CODE, p=second), [])


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_scan(read_directory(FIXTURE), tables={})

    def test_each_page_with_an_open_check_has_one_finding(self):
        self.assertEqual(
            sorted((f["source"]["path"], f["sink"]["path"], f["sink"]["span"]["start_line"], f["sink"]["label"])
                   for f in self.report["findings"]),
            [("list.php", "list.php", 5, '(strlen($_SESSION["staff"])=="")'),
             ("remove.php", "remove.php", 4, "('' == strlen($_SESSION['staff']))"),
             ("report.php", "auth-open.php", 2, "(strlen($_SESSION['staff']) == '')"),
             ("show.php", "show.php", 4, "(strlen($_SESSION['staff']) != '')")])

    def test_the_finding_gives_the_rule_of_php_8_and_the_exposure(self):
        for found in self.report["findings"]:
            with self.subTest(found["source"]["path"]):
                self.assertEqual((found["rule"], found["class"], found["cwe"], found["severity"]),
                                 (SESSION_CHECK_RULE, "missing_authorization", "CWE-862", "high"))
                self.assertEqual(found["title"], "Login check of $_SESSION['staff'] does not stop a visitor on PHP 8")
                self.assertEqual(found["steps"][-1]["reason"], SESSION_CHECK_REASON)
                self.assertIn('On PHP 8, 0 == "" is false', SESSION_CHECK_REASON)
                self.assertIn("On PHP 7", found["limitations"][0])
                self.assertEqual(found["reachability"]["exposure"], "unauthenticated")
                self.assertFalse(found["reachability"]["entries"][0]["guards"]["logged_in"])

    def test_ids_are_unique_and_the_sarif_report_has_the_findings(self):
        self.assertEqual(len({f["id"] for f in self.report["findings"]}), 4)
        self.assertEqual(len(to_sarif(self.report, tool_version="1")["runs"][0]["results"]), 4)

    def test_the_model_review_gets_the_page_and_the_file_with_the_check(self):
        digests = {path: hashlib.sha256(data).hexdigest() for path, data in read_directory(FIXTURE)}
        bundles = build_bundles(FIXTURE, {**self.report, "sources": digests}, [f["id"] for f in self.report["findings"]])
        for found in self.report["findings"]:
            with self.subTest(found["source"]["path"]):
                self.assertLessEqual({found["source"]["path"], found["sink"]["path"]}, set(bundles[found["id"]]["files"]))


class CheckTests(unittest.TestCase):
    def test_reported(self):
        for condition in ("strlen($_SESSION['id'])==\"\"", "strlen($_SESSION['id'])==''", "\"\"==strlen($_SESSION['id'])",
                          "''==strlen($_SESSION['id'])", "strlen(trim($_SESSION['id']))==''",
                          "intval($_SESSION['id'])==''", "$_GET['a'] || strlen($_SESSION['id'])==''"):
            with self.subTest(condition):
                self.assertEqual(len(scan("if(%s) %s\n%s" % (condition, AWAY, CODE))), 1)
                self.assertEqual(len(scan("if(%s) { header('location:x.php'); } else { %s }" % (condition, CODE))), 1)

    def test_valid_checks(self):
        for condition in ("strlen($_SESSION['id'])==0", "0==strlen($_SESSION['id'])", "strlen($_SESSION['id']==0)",
                          "strlen($_SESSION['id'])=='0'", "strlen($_SESSION['id'])<1", "!strlen($_SESSION['id'])",
                          "$_SESSION['id']==''", "empty($_SESSION['id'])", "!isset($_SESSION['id'])",
                          "!isset($_SESSION['id']) || strlen($_SESSION['id'])==''"):
            with self.subTest(condition):
                self.assertEqual(scan("if(%s) %s\n%s" % (condition, AWAY, CODE)), [])
                self.assertEqual(scan("if(%s) { header('location:x.php'); } else { %s }" % (condition, CODE)), [])

    def test_checks_that_no_php_version_uses_as_a_login(self):
        for condition in ("strlen($_POST['id'])==''", "strlen($_SESSION['id'])===''", "strlen($_SESSION[$x])==''",
                          "strlen($_SESSION['id'])=='' && $_GET['a']"):
            with self.subTest(condition):
                self.assertEqual(scan("if(%s) %s\n%s" % (condition, AWAY, CODE)), [])

    def test_count_of_a_missing_value_stops_php_8(self):
        self.assertEqual(scan("if(count($_SESSION['id'])=='') %s\n%s" % (AWAY, CODE)), [])

    def test_variable(self):
        self.assertEqual(len(scan("$n = strlen($_SESSION['id']);\nif($n=='') %s\n%s" % (AWAY, CODE))), 1)

    def test_else_if(self):
        code = "if($_GET['a']) { echo 'a'; } elseif(strlen($_SESSION['id'])=='') { header('location:x'); } else { %s }"
        self.assertEqual(len(scan(code % CODE)), 1)
        code = "if(strlen($_SESSION['id'])!='') { %s } elseif($_GET['a']) { header('location:x'); }"
        self.assertEqual(len(scan(code % CODE)), 1)

    def test_statement_without_braces(self):
        self.assertEqual(len(scan("if(strlen($_SESSION['id'])=='') header('location:x'); else echo 'members';")), 1)

    def test_branch_that_only_stops(self):
        for stop in ("exit;", "die('no');", "return;", "throw new Exception('no');"):
            with self.subTest(stop):
                self.assertEqual(len(scan("if(strlen($_SESSION['id'])=='') { %s }\n%s" % (stop, CODE))), 1)

    def test_function(self):
        check = "function check() { %s }" % BROKEN
        self.assertEqual([f["source"]["path"] for f in scan("include 'f.php';\ncheck();\n" + CODE, f=check)], ["page.php"])
        self.assertEqual(scan("include 'f.php';\n" + CODE, f=check), [])
        self.assertEqual(scan("function show() { %s %s }\n%s" % (BROKEN, CODE, CODE)), [])

    def test_two_pages_with_the_same_check(self):
        page = "include 'auth.php';\n" + CODE
        found = scan(page, auth=BROKEN, other=page)
        self.assertEqual({f["source"]["path"] for f in found}, {"page.php", "other.php"})
        self.assertEqual(len({f["id"] for f in found}), 2)

    def test_a_second_check_that_works(self):
        self.assertEqual(scan(BROKEN + VALID + CODE), [])
        self.assertEqual(scan(VALID + BROKEN + CODE), [])
        self.assertEqual(scan(BROKEN + "include 'auth.php';\n" + CODE, auth=VALID), [])
        self.assertEqual(scan(VALID + "if(strlen($_SESSION['id'])=='') { header('location:x'); } else { %s }" % CODE), [])

    def test_no_code_behind_the_check(self):
        self.assertEqual(scan(CODE + "\n" + BROKEN), [])

    def test_guest_key(self):
        add = "$_SESSION['id'] = $_GET['c'];"
        self.assertEqual(scan(BROKEN + CODE, add=add), [])
        # On PHP 7 only a user sets the key, so it stays a login.
        self.assertEqual({f["source"]["path"] for f in scan(BROKEN + CODE, add=BROKEN + add)}, {"page.php", "add.php"})

    def test_file_that_a_browser_does_not_open(self):
        self.assertEqual(scan("defined('ABSPATH') || exit;\n" + BROKEN + CODE), [])

    def test_two_checks_on_one_page(self):
        found = scan("if(strlen($_SESSION['a'])=='') %s\nif(strlen($_SESSION['b'])=='') %s\n%s" % (AWAY, AWAY, CODE))
        self.assertEqual(sorted(f["title"][15:28] for f in found), ["$_SESSION['a'", "$_SESSION['b'"])

    def test_no_session_in_the_project(self):
        self.assertEqual(php8_open_checks(_project_for([("a.php", b"<?php if(strlen($a)=='') { exit; } echo 1;")])), {})


class CompareTests(unittest.TestCase):
    def test_rules_of_php_7_and_php_8(self):
        for left, operator, right, old, new in ((0, "==", "", True, False), ("", "==", 0, True, False),
                                                (0, "!=", "", False, True), (4, "==", "", False, False),
                                                (0, "==", "0", True, True), (0, "==", 0, True, True),
                                                (None, "==", "", True, True), ("", "==", "", True, True),
                                                (False, "==", "", True, True)):
            with self.subTest(left=left, operator=operator, right=right):
                self.assertIs(_compare(left, operator, right, php7=True), old)
                self.assertIs(_compare(left, operator, right), new)


if __name__ == "__main__":
    unittest.main()
