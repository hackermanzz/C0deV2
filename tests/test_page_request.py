"""The request and the spec of a page test, built from real findings of small PHP pages (C-1 and C-2)."""

import unittest

from codevisor.analysis.page_request import PageRequests
from codevisor.analysis.vuln_scan import run_scan
from codevisor.sandbox.confirm_protocol import finding_digest, validate_spec

M, T, NONE = "{{MARKER_VALUE}}", "{{MARKER_TAG}}", "999999937"
CON = "$con = mysqli_connect('localhost', 'u', 'p', 'd');\n"
SELECT = "mysqli_query($con, \"SELECT a FROM t WHERE b='\" . $_GET['q'] . \"'\");"


def build(code, source=None, kind="sqli", path="app/page.php", url_for=lambda p: p[len("app/"):], scanned=None,
          owner=None, **files):
    """(page, spec, problem, finding) for the first finding of the class whose source label has ``source``."""
    members = {path: ("<?php\n" + code).encode()}
    members.update({"app/%s.php" % name: ("<?php\n" + text).encode() for name, text in files.items()})
    # ``scanned``: the finding comes from this code, which has the same byte positions.
    seen = dict(members, **({path: ("<?php\n" + scanned).encode()} if scanned else {}))
    findings = [f for f in run_scan(sorted(seen.items()))["findings"]
                if f["class"] == kind and (source is None or source in f["source"]["label"])]
    if not findings:
        raise AssertionError("The scan has no such finding.")
    requests = PageRequests(members, login_steps=owner)
    page, spec, problem = requests.build(findings[0], url_for)
    if spec is not None:
        invalid = validate_spec(spec, finding_digest(findings[0], page))
        if invalid:
            raise AssertionError(invalid)
    return page, spec, problem, findings[0]


class Base(unittest.TestCase):
    def spec(self, code, source=None, **options):
        page, spec, problem, _ = build(code, source, **options)
        self.assertIsNone(problem)
        return spec

    def fields(self, code, source=None, **options):
        """(method, {(location, name): value})."""
        spec = self.spec(code, source, **options)
        return spec["method"], {(p["location"], p["name"]): p["value"] for p in spec["params"]}

    def reason(self, code, source=None, **options):
        page, spec, problem, _ = build(code, source, **options)
        self.assertIsNone(spec)
        self.assertLessEqual(len(problem[1]), 500)
        return problem

    def unmet(self, code, source=None, **options):
        reason, detail = self.reason(code, source, **options)
        self.assertEqual(reason, "condition_unmet", detail)
        return detail


class RequestTests(Base):
    """C-1: the method, the fields and the page."""

    def test_c1_get(self):
        self.assertEqual(self.fields(CON + SELECT), ("GET", {("query", "q"): M}))

    def test_c1_post(self):
        self.assertEqual(self.fields(CON + SELECT.replace("_GET", "_POST")), ("POST", {("body", "q"): M}))

    def test_c1_request_is_query_unless_the_page_needs_post(self):
        code = CON + SELECT.replace("_GET", "_REQUEST")
        self.assertEqual(self.fields(code), ("GET", {("query", "q"): M}))
        self.assertEqual(self.fields(CON + "if (isset($_POST['go'])) { " + code[len(CON):] + " }"),
                         ("POST", {("body", "q"): M, ("body", "go"): "1"}))
        self.assertEqual(self.fields(CON + "if (isset($_POST['q'])) { " + code[len(CON):] + " }"),
                         ("POST", {("body", "q"): M}))

    def test_field_that_is_empty_when_it_is_not_sent(self):
        sink = "if ($a == 'edit') { " + SELECT + " }"
        for first in ("if (isset($_GET['a'])) { $a = $_GET['a']; }", "if (!empty($_GET['a'])) { $a = $_GET['a']; }",
                      "$a = $_GET['a'] ?? '';", "$a = isset($_GET['a']) ? $_GET['a'] : '';"):
            self.assertEqual(self.fields(CON + first + sink), ("GET", {("query", "q"): M, ("query", "a"): "edit"}), first)
        self.assertEqual(self.fields(CON + "if (($_GET['a'] ?? '') == 'edit') { " + SELECT + " }")[1][("query", "a")], "edit")
        for first in ("if (isset($_GET['b'])) { $a = $_GET['a']; }", "$a = 'x'; if (isset($_GET['a'])) { $a = $_GET['a']; }",
                      "$a = $_GET['a'] ?? 'edit';"):
            self.assertNotIn(("query", "a"), self.fields(CON + first + sink)[1], first)

    def test_page_that_a_front_controller_includes(self):
        index = ("$path = trim(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), '/');\n"
                 "$file = \"../pages/{$path}.php\";\ninclude($file);")
        requests = PageRequests({"www/index.php": ("<?php " + index).encode(), "pages/a/b.php": b"<?php echo 1;",
                                 "lib/c.php": b"<?php echo 1;"})
        served = lambda path: path[len("www/"):] if path.startswith("www/") else None
        self.assertEqual(requests.routed_url("pages/a/b.php", served), "a/b")
        self.assertIsNone(requests.routed_url("lib/c.php", served))
        fixed = PageRequests({"www/index.php": b"<?php $u = $_SERVER['REQUEST_URI']; $p = 'x'; include \"../pages/{$p}.php\";",
                              "pages/a.php": b"<?php echo 1;"})
        self.assertIsNone(fixed.routed_url("pages/a.php", served))

    def test_c1_post_page_keeps_a_query_field(self):
        code = CON + "if (isset($_POST['go'])) { " + SELECT + " }"
        self.assertEqual(self.fields(code), ("POST", {("query", "q"): M, ("body", "go"): "1"}))

    def test_c1_array_fields(self):
        self.assertEqual(self.fields(CON + SELECT.replace("$_GET['q']", "$_POST['a']['b']")),
                         ("POST", {("body", "a[b]"): M}))
        loop = CON + "foreach ($_POST['qty'] as $k => $v) { mysqli_query($con, \"SELECT a FROM t WHERE b='$v'\"); }"
        self.assertEqual(self.fields(loop), ("POST", {("body", "qty[1]"): M}))
        through = CON + "$all = $_POST['qty']; foreach ($all as $v) " \
            "{ mysqli_query($con, \"SELECT a FROM t WHERE b='$v'\"); }"
        self.assertEqual(self.fields(through), ("POST", {("body", "qty[1]"): M}))
        self.assertEqual(self.fields(CON + SELECT.replace("$_GET['q']", "$_POST['q']")),
                         ("POST", {("body", "q"): M}))

    def test_c1_filter_input(self):
        code = CON + "$z = $_GET['z'];\n" + SELECT.replace("$_GET['q']", "filter_input(INPUT_POST, 'q')")
        self.assertEqual(self.fields(code), ("POST", {("body", "q"): M}))

    def test_c1_subfolder_and_spaces(self):
        page, spec, problem, _ = build(CON + SELECT, path="app/my shop/admin/edit item.php")
        self.assertIsNone(problem)
        self.assertEqual(page["path"], "app/my shop/admin/edit item.php")
        self.assertEqual(spec["manual"]["steps"][0],
                         "Open {{SITE_URL}}my%20shop/admin/edit%20item.php?q={{MARKER_VALUE}}")
        self.assertEqual(spec["entry_id"], page["id"])

    def test_c1_manual_steps(self):
        spec = self.spec(CON + SELECT.replace("_GET", "_POST"))
        self.assertEqual(spec["manual"]["steps"], [
            "Send a POST request to {{SITE_URL}}page.php", "Put these fields in the body: q={{MARKER_VALUE}}",
            "Open Query log and search for {{MARKER}}."])
        spec = self.spec("echo $_GET['q'];", kind="xss")
        self.assertEqual(spec["params"][0]["value"], T)
        self.assertIn("HTML source", spec["manual"]["steps"][-1])
        self.assertIsNone(spec["oracle"]["statement"])
        self.assertEqual(spec["oracle"]["kind"], "html_marker")

    def test_c1_page_that_is_not_served(self):
        self.assertEqual(self.reason(CON + SELECT, url_for=lambda p: None)[0], "no_template")

    def test_c1_next_page_is_tried(self):
        shared = "function find($con) { %s }" % SELECT
        page = "<?php\ninclude 'lib.php';\n$x = $_GET['z'];\nfind($c);"
        # A path with a backslash is not usable. The first page fails, and the second page gives the request.
        members = {"app/a\\.php": page.encode(), "app/b.php": page.encode(), "app/lib.php": ("<?php\n" + shared).encode()}
        finding = next(f for f in run_scan(sorted(members.items()))["findings"] if f["class"] == "sqli")
        found, spec, problem = PageRequests(members).build(finding, lambda path: "page.php")
        self.assertIsNone(problem)
        self.assertEqual(found["path"], "app/b.php")
        del members["app/b.php"]
        finding = next(f for f in run_scan(sorted(members.items()))["findings"] if f["class"] == "sqli")
        self.assertEqual(PageRequests(members).build(finding, lambda path: "page.php")[2][0], "no_request")

    def test_c1_class_without_a_page_check(self):
        _, _, _, finding = build(CON + SELECT)
        result = PageRequests({}).build(dict(finding, **{"class": "ssrf"}), str)
        self.assertEqual(result[2][0], "no_oracle")

    def test_c1_odd_finding_does_not_raise(self):
        _, _, _, finding = build(CON + SELECT)
        members = {"app/page.php": ("<?php\n" + CON + SELECT).encode()}
        result = PageRequests(members).build(dict(finding, source={"kind": "request_global"}), lambda p: "page.php")
        self.assertEqual(result[2][0], "no_request")

    def test_c1_sources_that_a_request_cannot_set(self):
        for source in ("$_COOKIE['q']", "$_SERVER['HTTP_USER_AGENT']", "$_FILES['q']['name']"):
            with self.subTest(source):
                code = CON + "$z = $_GET['z'];\n" + SELECT.replace("$_GET['q']", source)
                self.assertEqual(self.reason(code)[0], "no_request")
        self.assertEqual(self.reason(CON + "$k = 'q'; $k .= time();\n" + SELECT.replace("['q']", "[$k]"))[0],
                         "no_request")
        self.assertEqual(self.fields(CON + SELECT.replace("['q']", "[\"q\"]")), ("GET", {("query", "q"): M}))


class ConditionTests(Base):
    """C-2: the conditions before the code."""

    def when(self, condition, rest=SELECT, **options):
        return self.fields("%sif (%s) { %s }" % (CON, condition, rest), "'q'", **options)

    def refused(self, condition, **options):
        return self.unmet("%sif (%s) { %s }" % (CON, condition, SELECT), "'q'", **options)

    def test_c2_isset_and_not_isset(self):
        self.assertEqual(self.when("isset($_GET['a'], $_GET['b'])"),
                         ("GET", {("query", "q"): M, ("query", "a"): "1", ("query", "b"): "1"}))
        self.assertEqual(self.when("!isset($_GET['a'])"), ("GET", {("query", "q"): M}))
        self.refused("!isset($_GET['q'])")
        self.refused("isset($_GET['a']) && !isset($_GET['a'])")

    def test_c2_empty(self):
        self.assertEqual(self.when("!empty($_GET['a'])")[1][("query", "a")], "1")
        self.assertEqual(self.when("empty($_GET['a'])")[1], {("query", "q"): M})
        self.assertEqual(self.when("isset($_GET['a']) && empty($_GET['a'])")[1][("query", "a")], "")
        self.refused("empty($_GET['q'])")

    def test_c2_literal_comparisons(self):
        cases = {"$_GET['a'] == 'yes'": "yes", "'yes' === $_GET['a']": "yes", "$_GET['a'] != ''": "1",
                 "$_GET['a'] <> '1'": None, "$_GET['a'] > 5": "6", "5 > $_GET['a'] && $_GET['a']": "1",
                 "$_GET['a'] >= 7": "7", "$_GET['a'] < 1 && isset($_GET['a'])": "0",
                 "strlen($_GET['a']) > 3": "xxxx", "trim($_GET['a']) == 'x'": "x",
                 "strtoupper($_GET['a']) == 'AB'": "AB", "(int)$_GET['a'] == 3": "3",
                 "intval($_GET['a']) <= 0 && isset($_GET['a'])": "0",
                 "mysqli_real_escape_string($con, $_GET['a']) == 'v'": "v",
                 "in_array($_GET['a'], ['u', 'w'])": "u", "is_numeric($_GET['a'])": "1"}
        for condition, value in cases.items():
            with self.subTest(condition):
                self.assertEqual(self.when(condition)[1].get(("query", "a")), value)
        for condition in ("$_GET['a'] == 'x' && $_GET['a'] == 'y'", "strlen($_GET['a']) > 900",
                          "in_array($_GET['a'], ['u']) && $_GET['a'] == 'w'", "1 == 2"):
            with self.subTest(condition):
                self.refused(condition)

    def test_c2_and_or_not(self):
        self.assertEqual(self.when("$_GET['a'] == 'x' and !($_GET['b'] == '')")[1],
                         {("query", "q"): M, ("query", "a"): "x", ("query", "b"): "1"})
        self.assertEqual(self.when("isset($_SESSION['u']) || $_GET['a'] == 'x'")[1],
                         {("query", "q"): M, ("query", "a"): "x"})
        self.assertEqual(self.when("!($_GET['a'] == 'x' && isset($_SESSION['u']))")[1], {("query", "q"): M})
        spec = self.spec(CON + "if (isset($_SESSION['u']) or rand()) { %s }" % SELECT)
        self.assertEqual([c["text"] for c in spec["conditions"]], ["isset($_SESSION['u']) or rand()"])
        spec = self.spec(CON + "if (rand() || $_GET['a']) { %s }" % SELECT, "'q'")
        self.assertEqual(spec["conditions"], [])

    def test_c2_request_method_and_whole_superglobal(self):
        self.assertEqual(self.when("$_SERVER['REQUEST_METHOD'] == 'POST'"), ("POST", {("query", "q"): M}))
        self.assertEqual(self.when("strtolower($_SERVER['REQUEST_METHOD']) != 'post'")[0], "GET")
        for condition in ("$_POST", "count($_POST) > 0"):
            with self.subTest(condition):
                self.assertEqual(self.when(condition), ("POST", {("query", "q"): M, ("body", "cvm_form"): "1"}))
        self.assertEqual(self.when("count($_POST) == 0"), ("GET", {("query", "q"): M}))
        self.refused("$_SERVER['REQUEST_METHOD'] == 'GET' && isset($_POST['a'])")
        self.refused("!$_POST && $_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['a'])")

    def test_c2_array_key_exists(self):
        self.assertEqual(self.when("array_key_exists('a', $_POST)")[1][("body", "a")], "1")
        self.assertEqual(self.when("!array_key_exists('a', $_POST)"), ("GET", {("query", "q"): M}))

    def test_c2_nested_else_elseif(self):
        nested = "if (isset($_GET['a'])) { if ($_GET['b'] == '2') { %s } }" % SELECT
        self.assertEqual(self.fields(CON + nested, "'q'")[1],
                         {("query", "q"): M, ("query", "a"): "1", ("query", "b"): "2"})
        other = "if (!isset($_GET['a'])) { echo 1; } else { %s }" % SELECT
        self.assertEqual(self.fields(CON + other, "'q'")[1][("query", "a")], "1")
        chain = "if (!isset($_GET['a'])) {} elseif (!isset($_GET['b'])) {} else { %s }" % SELECT
        self.assertEqual(sorted(name for _, name in self.fields(CON + chain, "'q'")[1]), ["a", "b", "q"])
        middle = "if (!isset($_GET['a'])) {} elseif (isset($_GET['b'])) { %s }" % SELECT
        self.assertEqual(sorted(name for _, name in self.fields(CON + middle, "'q'")[1]), ["a", "b", "q"])
        self.unmet(CON + "if (isset($_GET['q'])) {} else { %s }" % SELECT)

    def test_c2_alternative_syntax_and_while(self):
        code = "if ($_GET['a'] == 'x'):\n %s\nendif;" % SELECT
        self.assertEqual(self.fields(CON + code, "'q'")[1][("query", "a")], "x")
        code = "while ($_GET['a'] == 'w') { %s break; }" % SELECT
        self.assertEqual(self.fields(CON + code, "'q'")[1][("query", "a")], "w")

    def test_c2_switch(self):
        code = "switch ($_GET['a']) { case 'x': echo 1; break; case 'y': case 'z': %s break; }" % SELECT
        self.assertEqual(self.fields(CON + code, "'q'")[1][("query", "a")], "y")
        code = "switch ($_GET['a']) { case '1': break; default: %s }" % SELECT
        self.assertEqual(self.fields(CON + code, "'q'")[1], {("query", "q"): M})
        code = "switch ($_GET['a']) { case '': break; default: %s }" % SELECT
        self.assertEqual(self.fields(CON + code, "'q'")[1][("query", "a")], "1")
        code = "switch ($_GET['a']) { case 'x': die('n'); case 'y': %s }" % SELECT
        self.assertEqual(self.fields(CON + code, "'q'")[1][("query", "a")], "y")
        self.unmet(CON + "switch ($_GET['q']) { case 'x': %s }" % SELECT)

    def test_c2_ternary_and_short_circuit(self):
        query = SELECT.rstrip(";")
        for code in ("$r = isset($_GET['a']) ? %s : 0;" % query, "isset($_GET['a']) && %s;" % query,
                     "!isset($_GET['a']) || %s;" % query, "$r = !isset($_GET['a']) ? 0 : %s;" % query):
            with self.subTest(code):
                self.assertEqual(self.fields(CON + code, "'q'")[1][("query", "a")], "1")

    def test_c2_early_exit(self):
        for stop in ("exit;", "exit(1);", "die;", "die('no');", "echo 1; return;", "throw new Exception();"):
            with self.subTest(stop):
                code = "if (!isset($_GET['a'])) { header('location:x'); %s }\n%s" % (stop, SELECT)
                self.assertEqual(self.fields(CON + code, "'q'")[1][("query", "a")], "1")
        code = "if (!isset($_GET['a'])) { header('location:x'); }\n%s" % SELECT
        self.assertEqual(self.fields(CON + code, "'q'")[1], {("query", "q"): M})
        code = "if ($_GET['a'] != '1') exit; elseif ($_GET['b'] != '2') exit;\n%s" % SELECT
        self.assertEqual(self.fields(CON + code, "'q'")[1],
                         {("query", "q"): M, ("query", "a"): "1", ("query", "b"): "2"})

    def test_c2_variable_of_a_request_field(self):
        code = "$a = trim($_GET['a']);\nif ($a == 'go') { %s }" % SELECT
        self.assertEqual(self.fields(CON + code, "'q'")[1][("query", "a")], "go")
        code = "$ok = isset($_GET['a']);\nif ($ok) { %s }" % SELECT
        self.assertEqual(self.fields(CON + code, "'q'")[1][("query", "a")], "1")
        # A second value in a branch: the value is not known.
        code = "$a = $_GET['a'];\nif (rand()) { $a = 'go'; }\nif ($a == 'go') { %s }" % SELECT
        spec = self.spec(CON + code, "'q'")
        self.assertEqual([c["text"] for c in spec["conditions"]], ["$a == 'go'"])
        self.assertEqual([p["name"] for p in spec["params"]], ["q"])
        # A text that is added later: the value is not known.
        code = "$a = $_GET['a'];\n$a .= 'x';\nif ($a == 'go') { %s }" % SELECT
        self.assertEqual(len(self.spec(CON + code, "'q'")["conditions"]), 1)

    def test_length_of_a_comparison(self):
        for guard in ("strlen($_SESSION['u']==0)", "strlen($_SESSION['u']=='')"):
            code = CON + "session_start();\nif (%s) { header('location:x'); }\nelse {\n%s }" % (guard, SELECT)
            self.assertEqual(self.reason(code)[0], "login_unknown", guard)
        self.assertEqual(self.fields(CON + "if (strlen($_GET['a'] == 'x')) { " + SELECT + " }")[1][("query", "a")], "x")

    def test_c2_session_condition_needs_a_login(self):
        code = "session_start();\nif (strlen($_SESSION['login'])==0)\n{ header('location:x'); }\nelse {\n%s }" % SELECT
        reason, detail = self.reason(CON + code)
        self.assertEqual(reason, "login_unknown", detail)
        self.assertIn("session key login", detail)
        self.assertIn("project panel", detail)
        for condition in ("$_COOKIE['u'] == 'x'", "isset($_FILES['f'])"):
            with self.subTest(condition):
                self.refused(condition)
        for condition in ("empty($_SESSION['u'])", "!isset($_COOKIE['u'])", "$_SESSION['u'] == ''"):
            with self.subTest(condition):
                self.assertEqual(self.when(condition)[1], {("query", "q"): M})
                self.assertIsNone(self.spec("%sif (%s) { %s }" % (CON, condition, SELECT))["login"])

    def test_c2_session_key_that_the_file_sets(self):
        code = "$_SESSION['u'] = load();\nif (isset($_SESSION['u'])) { %s }" % SELECT
        spec = self.spec(CON + code)
        self.assertEqual((len(spec["conditions"]), spec["login"]), (1, None))
        code = "$_SESSION['other'] = 1;\nif (isset($_SESSION['u'])) { %s }" % SELECT
        self.assertEqual(self.reason(CON + code)[0], "login_unknown")

    def test_c2_data_condition_is_recorded(self):
        code = "$n = mysqli_num_rows($r);\nif ($n > 0) {\n %s }\nelse { }" % SELECT
        spec = self.spec(CON + code)
        self.assertEqual(spec["conditions"], [{"path": "app/page.php", "line": 4, "text": "$n > 0"}])
        spec = self.spec(CON + "if (check()) { exit; }\n" + SELECT)
        self.assertEqual(spec["conditions"][0]["text"], "not (check())")
        many = "".join("if (f%d()) { exit; }\n" % i for i in range(20))
        self.assertEqual(len(self.spec(CON + many + SELECT)["conditions"]), 12)

    def checked(self, condition):
        """A page with a check of the marker's field. The scan sees no check, so it reports the flow."""
        width = max(len(condition), 6)
        code = CON + "$z = $_GET['z'];\nif (%%s) { %s }" % SELECT.replace("%", "%%")  # the first read names the page
        return build(code % condition.ljust(width), "'q'", scanned=code % "rand()".ljust(width))[1:3]

    def test_c2_marker_field_restrictions(self):
        for condition in ("$_GET['q'] == 'abc'", "is_numeric($_GET['q'])", "ctype_digit($_GET['q'])",
                          "filter_var($_GET['q'], FILTER_VALIDATE_INT)", "in_array($_GET['q'], ['a'])",
                          "strlen($_GET['q']) == 0", "!$_GET['q']", "!isset($_GET['q'])"):
            with self.subTest(condition):
                spec, problem = self.checked(condition)
                self.assertEqual(problem[0], "condition_unmet")
                self.assertIn("accepts only some values for the field q", problem[1])
        for condition in ("$_GET['q'] != 'abc'", "!is_numeric($_GET['q'])", "strlen($_GET['q']) > 0",
                          "!empty($_GET['q'])", "$_GET['q'] != ''", "!in_array($_GET['q'], ['a'])"):
            with self.subTest(condition):
                spec, problem = self.checked(condition)
                self.assertIsNone(problem)
                self.assertEqual([p["name"] for p in spec["params"]], ["q"])
                self.assertEqual(spec["conditions"], [])
        for condition in ("strlen($_GET['q']) < 10", "$_GET['q'] > 3", "intval($_GET['q'])"):
            with self.subTest(condition):
                self.assertEqual(len(self.checked(condition)[0]["conditions"]), 1)


class SessionTests(Base):
    """D-3: login mode, with the login steps of the owner."""

    OWNER = [{"method": "POST", "path": "in.php", "params": [{"name": "u", "value": "{{LOGIN_NAME}}"},
                                                             {"name": "password", "value": "{{LOGIN_PASSWORD}}"}]}]

    def keys(self, condition):
        spec = self.spec("%sif (%s) { %s }" % (CON, condition, SELECT), "'q'", owner=self.OWNER)
        self.assertEqual([p["name"] for p in spec["params"]], ["q"])
        return spec["login"] and spec["login"]["keys"]

    def test_d3_guard_forms(self):
        for condition in ("isset($_SESSION['u'])", "!empty($_SESSION['u'])", "$_SESSION['u']",
                          "strlen($_SESSION['u']) != 0", "strlen($_SESSION['u']) > 0",
                          "!(strlen($_SESSION['u']) == 0)", "$_SESSION['u'] != ''", "$_SESSION['u'] != 0",
                          "$_SESSION['u'] == true", "trim($_SESSION['u']) != ''",
                          "isset($_SESSION['u']['id'])", "(int)$_SESSION['u'] != 0"):
            with self.subTest(condition):
                self.assertEqual(self.keys(condition), ["u"])

    def test_d3_guard_that_exits(self):
        for guard in ("if (strlen($_SESSION['u'])==0) { header('location:x'); exit; }",
                      "if (!isset($_SESSION['u'])) die();", "if (empty($_SESSION['u'])) { return; }",
                      "if ($_SESSION['u'] == '') exit;", "if ($_SESSION['u'] == false) exit;"):
            with self.subTest(guard):
                spec = self.spec(CON + guard + "\n" + SELECT, owner=self.OWNER)
                self.assertEqual(spec["login"]["keys"], ["u"])

    def test_d3_two_keys_in_order(self):
        self.assertEqual(self.keys("isset($_SESSION['b'], $_SESSION['a'])"), ["a", "b"])

    def test_d3_role_comparison_depends_on_data(self):
        for condition in ("$_SESSION['role'] == 'admin'", "'admin' === $_SESSION['role']",
                          "in_array($_SESSION['role'], ['admin'])", "$_SESSION['role'] > 2"):
            with self.subTest(condition):
                code = "if (!isset($_SESSION['u'])) exit;\nif (%s) { %s }" % (condition, SELECT)
                spec = self.spec(CON + code, owner=self.OWNER)
                self.assertEqual(spec["login"]["keys"], ["role", "u"])
                self.assertEqual([c["text"] for c in spec["conditions"]], [condition])

    def test_d3_guest_only_code(self):
        # For a guest only: the request needs no login.
        self.assertIsNone(self.keys("!isset($_SESSION['u'])"))
        # For a guest and for a session at the same time: no request can do it.
        for condition in ("!isset($_SESSION['u']) && isset($_SESSION['a'])",
                          "isset($_SESSION['u']) && $_SESSION['u'] == ''"):
            with self.subTest(condition):
                self.unmet("%sif (%s) { %s }" % (CON, condition, SELECT), owner=self.OWNER)

    def test_d3_computed_key(self):
        self.unmet(CON + "$k = 'u' . time();\nif (isset($_SESSION[$k])) { %s }" % SELECT, owner=self.OWNER)

    def test_d3_manual_setup(self):
        spec = self.spec(CON + "if (!isset($_SESSION['u'])) exit;\n" + SELECT, owner=self.OWNER)
        self.assertEqual(spec["login"]["plans"], [{"source": "owner", "steps": self.OWNER}])
        self.assertEqual(spec["manual"]["setup"],
                         ["Log in at {{SITE_URL}}in.php with u={{LOGIN_NAME}}, password={{LOGIN_PASSWORD}}."])


class IncludedGuardTests(Base):
    """A guard of an included file or a called function is solved, but it is not named as a data condition."""

    PAGE = CON + "include 'config.php';\n" + SELECT

    def test_connection_guard_changes_nothing(self):
        guarded = self.spec(self.PAGE, config="if (mysqli_connect_errno()) exit;")
        self.assertEqual(guarded, self.spec(self.PAGE, config="$x = 1;"))
        self.assertEqual(guarded["conditions"], [])

    def test_guard_of_a_called_function(self):
        code = CON + "include 'lib.php';\ncheck();\n" + SELECT
        self.assertEqual(self.spec(code, lib="function check() { if (!allowed()) exit; }")["conditions"], [])

    def test_fields_of_an_included_guard_are_sent(self):
        guard = "if (!isset($_GET['k'])) exit;"
        self.assertEqual(self.fields(self.PAGE, config=guard)[1], {("query", "q"): M, ("query", "k"): "1"})
        self.unmet(self.PAGE, config="if (isset($_GET['q'])) exit;")

    def test_guard_in_the_page_is_still_named(self):
        spec = self.spec(CON + "if (mysqli_connect_errno()) exit;\n" + SELECT)
        self.assertEqual([c["text"] for c in spec["conditions"]], ["not (mysqli_connect_errno())"])


class FieldAndStatementTests(Base):
    """C-2: the other fields and the SQL statement of the finding."""

    def test_c2_update_uses_a_value_that_matches_no_row(self):
        for verb, value in (("UPDATE t SET a='$a' WHERE b='$b'", NONE), ("DELETE FROM t WHERE a='$a' AND b='$b'", NONE),
                            ("SELECT * FROM t WHERE a='$a' AND b='$b'", "1")):
            code = "$a = $_GET['a']; $id = $_GET['id']; $b = $id;\nmysqli_query($con, \"%s\");" % verb
            with self.subTest(verb):
                self.assertEqual(self.fields(CON + code, "'a'")[1], {("query", "a"): M, ("query", "id"): value})

    def test_c2_other_fields_of_the_page_are_not_sent(self):
        code = "$z = $_GET['z'];\nif (isset($_POST['other'])) { unlink('x'); }\n$s = $_SESSION['id'];\n" \
               "$_SESSION['c'] = $_POST['cart'];\n" \
               "mysqli_query($con, \"SELECT a FROM t WHERE b='\" . $_GET['q'] . \"' AND c='$s'\");"
        self.assertEqual(self.fields(CON + code, "'q'"), ("GET", {("query", "q"): M}))

    def test_c2_statement_texts(self):
        spec = self.spec(CON + "$q = \"SELECT a FROM t\";\n$q .= \" WHERE b='\" . $_GET['q'] . \"'\";\n"
                               "mysqli_query($con, $q);")
        self.assertEqual(spec["oracle"], {
            "kind": "query_accepted", "compare_role": None, "observe": None, "baseline": None,
            "statement": {"path": "app/page.php", "line": 5, "texts": [["SELECT a FROM t WHERE b='", "'"]]}})

    def test_c2_prepared_statement_placeholders(self):
        code = "$db = new PDO('x');\n$db->prepare(\"SELECT a FROM t WHERE b = ? AND c = :c AND d = '?:x' " \
               "AND e = '\" . $_GET['q'] . \"'\");"
        texts = self.spec(CON + code)["oracle"]["statement"]["texts"]
        self.assertEqual(texts, [["SELECT a FROM t WHERE b = ", " AND c = ", " AND d = '?:x' AND e = '", "'"]])

    def test_c2_wrapper_function(self):
        db = "function run($sql) { global $con; return mysqli_query($con, $sql); }"
        code = "include 'db.php';\n$id = $_GET['id'];\nrun(\"SELECT a FROM t WHERE i='\" . $_GET['q'] . " \
               "\"' AND j='$id'\");"
        spec = self.spec(code, "'q'", db=db)
        self.assertEqual(spec["oracle"]["statement"], {
            "path": "app/page.php", "line": 4, "texts": [["SELECT a FROM t WHERE i='", "' AND j='", "'"]]})
        self.assertEqual([p["name"] for p in spec["params"]], ["q", "id"])

    def test_c2_mysql_query(self):
        spec = self.spec("mysql_query(\"SELECT a FROM t WHERE b='\" . $_GET['q'] . \"'\");")
        self.assertEqual(spec["oracle"]["statement"]["texts"], [["SELECT a FROM t WHERE b='", "'"]])

    def test_c2_unreadable_statement(self):
        reason, detail = self.reason(CON + "mysqli_query($con, $_GET['q'] . ' FROM t');")
        self.assertEqual(reason, "no_request")
        self.assertIn("SQL text", detail)


class InsertTests(Base):
    """An INSERT stores a row, so the next request needs other values."""

    def test_c1_other_values_of_an_insert_are_new_in_each_request(self):
        code = CON + """$mail = $_GET['mail']; $kind = $_GET['kind'];
if (!empty($mail) && $kind == '21') {
    mysqli_query($con, "INSERT INTO t(a, b, k) VALUES ('" . $_GET['z'] . "', '$mail', '$kind')");
}"""
        self.assertEqual(self.fields(code, "'z'")[1],
                         {("query", "z"): M, ("query", "mail"): "{{NEW_VALUE}}", ("query", "kind"): "21"})

    def test_c1_a_select_keeps_the_neutral_value(self):
        code = CON + """mysqli_query($con, "SELECT a FROM t WHERE a='" . $_GET['z'] . "' AND b='" . $_GET['mail'] . "'");"""
        self.assertEqual(self.fields(code, "'z'")[1], {("query", "z"): M, ("query", "mail"): "1"})


if __name__ == "__main__":
    unittest.main()
