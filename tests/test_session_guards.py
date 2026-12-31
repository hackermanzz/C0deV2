"""Guards of a plain PHP page, in the file or outside it, and the exposure of the findings behind them (D-1)."""

import unittest

from codevisor.analysis.entry_points import _Project, discover_entry_points
from codevisor.analysis.page_conditions import conditions, guest_keys, session_keys
from codevisor.analysis.vuln_scan import run_scan

SINK = "mysqli_query($con, \"SELECT a FROM t WHERE b='\" . $_GET['q'] . \"'\");"
EXIT = "{ header('location:x.php'); exit; }"
GUARD = "if(!isset($_SESSION['id'])) " + EXIT + "\n"


def members(page, **files):
    """``files``: more files of the application; ``__`` in a name is ``/``."""
    found = {"app/page.php": "<?php\n$con = mysqli_connect('h', 'u', 'p', 'd');\n" + page}
    found.update({"app/%s.php" % name.replace("__", "/"): "<?php\n" + code for name, code in files.items()})
    return sorted((path, code.encode()) for path, code in found.items())


def reach(page, **files):
    """(exposure, the logged_in flag) of the SQL injection that the page reaches."""
    findings = [f for f in run_scan(members(page, **files))["findings"]
                if f["class"] == "sqli" and f["reachability"]["entries"]]
    assert len(findings) == 1, findings
    found = findings[0]["reachability"]
    return found["exposure"], found["entries"][0]["guards"]["logged_in"]


def sink_conditions(page, sink="mysqli_query", **files):
    """(project, conditions) of the first place of ``sink`` in the page or in another file."""
    project = _Project(members(page, **files))
    for f in sorted(project.files.values(), key=lambda item: item.path != "app/page.php"):
        at = f.data.find((sink + "(").encode())
        if at >= 0:
            return project, conditions(project, f, f.root.descendant_for_byte_range(at, at + len(sink)))
    raise AssertionError("no sink")


def keys(condition, want=True, before=""):
    code = before + ("if(%s) { %s }" % (condition, SINK) if want else
                     "if(%s) { } else { %s }" % (condition, SINK))
    return session_keys(*sink_conditions(code))


OPEN = ("unauthenticated", False)
CLOSED = ("authenticated", True)


class ExposureTests(unittest.TestCase):
    def closed(self, page, **files):
        self.assertEqual(reach(page, **files), CLOSED, page)

    def open(self, page, **files):
        self.assertEqual(reach(page, **files), OPEN, page)

    def test_strlen_with_else(self):
        self.closed("if(strlen($_SESSION['login'])==0) { header('location:x.php'); } else { %s }" % SINK)
        self.open("if(strlen($_POST['login'])==0) { header('location:x.php'); } else { %s }" % SINK)

    def test_strlen_with_exit(self):
        self.closed("if(strlen($_SESSION['login'])==0) " + EXIT + SINK)

    def test_isset_and_empty(self):
        self.closed(GUARD + SINK)
        self.closed("if(empty($_SESSION['id'])) { die(); }\n" + SINK)
        self.open("if(isset($_SESSION['id'])) { die(); }\n" + SINK)

    def test_top_level_return(self):
        self.closed("if(!$_SESSION['id']) { return; }\n" + SINK)

    def test_check_after_the_sink(self):
        self.open(SINK + "\n" + GUARD)

    def test_check_without_exit(self):
        self.open("if(!isset($_SESSION['id'])) { header('location:x.php'); }\n" + SINK)

    def test_check_in_a_branch_without_the_sink(self):
        self.open("if($_GET['m']) { %s }\n%s" % (GUARD, SINK))

    def test_or_with_a_request_value(self):
        self.open("if(isset($_POST['a']) || $_SESSION['id']) { %s }" % SINK)
        self.closed("if(isset($_POST['a']) && $_SESSION['id']) { %s }" % SINK)

    def test_page_sets_the_key(self):
        self.open("$_SESSION['id'] = 1;\n" + GUARD + SINK)
        # A login sets the key only in one branch. The code after the guard needs the key.
        self.closed("if($_POST['password']) { $_SESSION['id'] = 1; }\n" + GUARD + SINK)
        self.open("if($_GET['a']) { $_SESSION['id'] = 1; }\n" + GUARD + SINK)

    def test_included_file(self):
        for include in ("include 'auth.php';", "require_once('auth.php');", "include __DIR__ . '/auth.php';",
                        "require dirname(__FILE__).'/auth.php';", "@include_once './auth.php';"):
            with self.subTest(include):
                self.closed(include + "\n" + SINK, auth=GUARD)

    def test_included_file_is_next_to_the_page(self):
        self.closed("include 'inc/a.php';\n" + SINK, inc__a="include 'auth.php';", auth=GUARD)

    def test_included_file_with_return_only(self):
        self.open("include 'auth.php';\n" + SINK, auth="if(!isset($_SESSION['id'])) { return; }")

    def test_include_that_does_not_resolve(self):
        for include in ("include 'none.php';", "include $x . 'auth.php';", "include '/auth.php';",
                        "include dirname(dirname(__FILE__)) . '/auth.php';",
                        "if($_GET['a']) include 'auth.php';"):
            with self.subTest(include):
                self.open(include + "\n" + SINK, auth=GUARD)

    def test_include_path_from_the_folder_of_the_file(self):
        for path in ("dirname(__FILE__) . DIRECTORY_SEPARATOR . 'auth.php'", "__DIR__ . '/inc/../auth.php'",
                     "dirname(__FILE__, 2) . '/app/auth.php'", "dirname(__DIR__) . '/app/auth.php'"):
            self.closed("include %s;\n%s" % (path, SINK), auth=GUARD)

    def test_include_loop_and_depth(self):
        self.open("include 'a.php';\n" + SINK, a="include 'b.php';", b="include 'a.php';")
        self.closed("include 'a.php';\n" + SINK, a="include 'b.php';", b="include 'c.php';", c=GUARD)
        self.open("include 'a.php';\n" + SINK, a="include 'b.php';", b="include 'c.php';", c="include 'd.php';",
                  d=GUARD)

    def test_function_call(self):
        check = "function check_login() { %s }" % GUARD
        self.closed("include 'f.php';\ncheck_login();\n" + SINK, f=check)
        self.open("include 'f.php';\n" + SINK, f=check)
        self.open("include 'f.php';\ncheck_login();\n" + SINK, f=check, g=check)

    def test_login_check_whose_function_returns_a_session_value(self):
        page = "include 'f.php';\nif(!is_admin()) " + EXIT + "\n$p = $_POST['db_password'];\n" + SINK
        for body in ("return array_key_exists('level', $_SESSION) && $_SESSION['level'] === $GLOBALS['ADMIN'];",
                     "global $x; session_start(); return isset($_SESSION['id']);",
                     "if (isset($_SESSION['id'])) { return true; } return false;",
                     "if (empty($_SESSION['id'])) { return false; } else { return $_GET['a']; }"):
            self.closed(page, f="function is_admin() { %s }" % body)
        for body in ("return isset($_SESSION['id']) || $_GET['a'];", "return load($_SESSION['id']);", "log(1); return false;",
                     "if ($_GET['a']) { return true; } return isset($_SESSION['id']);", "return is_admin();", ""):
            self.open(page, f="function is_admin() { %s }" % body)

    def test_login_check_that_two_files_define(self):
        page = "include 'f.php';\nif(!is_admin()) " + EXIT + "\n" + SINK
        check = "function is_admin() { return isset($_SESSION['%s']); }"
        self.closed(page, f=check % "id", mobile="function is_admin() { return true; }")
        self.open(page, f="function is_admin() { return true; }", mobile=check % "id")
        page = page.replace("'f.php'", "$_GET['a'] . '.php'")  # the file is not known
        self.closed(page, f=check % "id", mobile=check % "id")
        self.open(page, f=check % "id", mobile="function is_admin() { return true; }")
        self.open(page, f=check % "id", mobile=check % "other")

    def test_session_value_of_a_command_line_script(self):
        for guard in ("if(PHP_SAPI !== 'cli') { exit; }", "if(php_sapi_name() != 'cli') die();"):
            self.closed(GUARD + SINK, test=guard + "\n$_SESSION['id'] = 1;")
        self.open(GUARD + SINK, test="if(PHP_SAPI === 'cli') { exit; }\n$_SESSION['id'] = 1;")

    def test_login_check_that_cannot_be_proven(self):
        likely = ("possibly_authenticated", False)
        user = "$user = $_SESSION['user_id']; $row = load($user);"
        exits = "function do_login() { %s if(!$row) { form(); } else { return; } exit; }" % user
        asks = "class Auth { static function check_user() { %s return $row; } }" % user
        page = "include 'f.php';\n%s\n" + SINK
        self.assertEqual(reach(page % "do_login();", f=exits), likely)
        self.assertEqual(reach(page % ("if(!Auth::check_user()) " + EXIT), f=asks), likely)
        self.assertEqual(reach("include 'g.php';\n" + SINK, g="include 'f.php';\ndo_login();", f=exits), likely)
        for call in ("if($_GET['a']) { do_login(); }", "", "Auth::check_user();"):
            self.open(page % call, f=exits + asks)
        self.open("include 'f.php';\n" + SINK + "\ndo_login();", f=exits)
        for condition in ("Auth::check_user() === false", "$_GET['a'] || !Auth::check_user()"):
            self.assertEqual(reach(page % ("if(%s) %s" % (condition, EXIT)), f=asks), likely, condition)
        # A login page sends away a visitor who is logged in, and `&&` can have a part that the visitor chooses.
        for condition in ("Auth::check_user()", "Auth::check_user() !== false", "!Auth::check_user() && $_GET['a']"):
            self.open(page % ("if(%s) %s" % (condition, EXIT)), f=asks)
        self.open(page % "do_login();\n$p = $_POST['password'];", f=exits)
        early = {"f": exits + " function run($con) { %s }" % SINK, "top": "run($con);"}
        self.open("include 'f.php';\ninclude 'top.php';\n$a = $_GET['a'];\ndo_login();\nrun($con);", **early)

    def test_visitor_decides_a_part_of_the_check(self):
        for part in ("strpos($_SERVER['PHP_SELF'], 'index.php') === false", "!isset($_GET['public'])"):
            self.open("if(!$_SESSION['id'] && %s) %s\n%s" % (part, EXIT, SINK))

    def test_part_that_only_runs_when_it_is_included(self):
        for guard in ("defined('APP') || exit;", "if (!defined('APP')) { die('no'); }"):
            part = "%s\n$con = mysqli_connect('h', 'u', 'p', 'd');\n%s" % (guard, SINK)
            self.closed("$a = $_GET['a'];\n" + GUARD + "include 'part.php';", part=part)
            self.open("$a = $_GET['a'];\ninclude 'part.php';\n" + GUARD, part=part)
            found = run_scan(members("", part=part))["findings"]
            self.assertEqual([f["reachability"]["exposure"] for f in found], ["unknown"])
        self.open("include 'config.php';\ndefined('DB') || exit;\n" + SINK, config="define('DB', 1);")

    def test_shared_function_that_sends_every_statement(self):
        shared = "function run($sql) { global $con; return mysqli_query($con, $sql); }"
        call = "run(\"SELECT a FROM t WHERE b='\" . $_GET['q'] . \"'\");"
        found = run_scan(members("include 'h.php';\n$x = $_GET['x'];\n" + GUARD + call, h=shared,
                                 other="include 'h.php';\n" + call))["findings"]
        self.assertEqual({f["source"]["path"]: f["reachability"]["exposure"] for f in found},
                         {"app/page.php": "authenticated", "app/other.php": "unauthenticated"})
        self.assertEqual({len(f["reachability"]["entries"]) for f in found}, {1})

    def test_helper_that_reads_the_request_for_every_page(self):
        helper = "function arg($k) { return $_GET[$k]; }"
        sink = "mysqli_query($con, \"SELECT a FROM t WHERE b='\" . arg('q') . \"'\");"
        found = run_scan(members("include 'h.php';\n$x = $_GET['x'];\n" + GUARD + sink, h=helper,
                                 other="include 'h.php';\n$x = $_GET['x'];\narg('z');"))["findings"]
        self.assertEqual([f["reachability"]["exposure"] for f in found], ["authenticated"])

    def test_sink_in_a_function(self):
        function = "function run($con) { %s }\n" % SINK
        self.closed(function + "$a = $_GET['a'];\n" + GUARD + "run($con);")
        self.open(function + "$a = $_GET['a'];\nrun($con);\n" + GUARD)
        self.open(function + "$a = $_GET['a'];\nrun($con);\n" + GUARD + "run($con);")
        self.closed("include 'f.php';\n$a = $_GET['a'];\n" + GUARD + "run($con);", f=function)

    def test_sink_in_a_function_behind_a_second_function(self):
        functions = "function run($con) { %s }\nfunction go($con) { run($con); }\n" % SINK
        self.closed(functions + "$a = $_GET['a'];\n" + GUARD + "go($con);")
        self.open(functions + "$a = $_GET['a'];\ngo($con);\n" + GUARD)

    def test_included_file_calls_the_function_in_open_code(self):
        files = {"f": "function run($con) { %s }\n" % SINK, "top": "run($con);"}
        code = "include 'f.php';\ninclude 'top.php';\n$a = $_GET['a'];\n" + GUARD + "run($con);"
        self.open(code, **files)

    def test_one_open_page_keeps_the_finding_open(self):
        function = "function run($con) { %s }\n" % SINK
        found = reach("include 'f.php';\n$a = $_GET['a'];\n" + GUARD + "run($con);", f=function,
                      other="include 'f.php';\n$a = $_GET['a'];\nrun($con);")
        self.assertEqual(found[0], "unauthenticated")

    def test_entry_is_unchanged(self):
        entries = discover_entry_points(members(GUARD + SINK))["entries"]
        self.assertEqual([(e["kind"], e["unauthenticated"]) for e in entries], [("script", True)])
        self.assertEqual(entries[0]["session_spans"][0]["keys"], ["id"])
        self.assertNotIn("session_spans", discover_entry_points(members(SINK))["entries"][0])


class GuestKeyTests(unittest.TestCase):
    """A key that a visitor gets without a login, for example a cart."""

    CART = "if(!empty($_SESSION['cart'])) { %s }" % SINK

    def found(self, page=CART, **files):
        return reach(page, **files)

    def guest(self, code):
        return set(guest_keys(_Project(members("", other=code))))

    def test_cart_filled_on_another_page(self):
        add = "$id = intval($_GET['id']);\nif(isset($_SESSION['cart'][$id])) { $_SESSION['cart'][$id]['n']++; }" \
              " else { $_SESSION['cart'][$id] = array('n' => 1); }"
        self.assertEqual(self.found(add=add), OPEN)
        self.assertEqual(self.found(), CLOSED)
        entries = discover_entry_points(members(self.CART, add=add))["entries"]
        self.assertFalse([e for e in entries if "session_spans" in e])
        # The request builder still needs the cart.
        self.assertEqual(keys("!empty($_SESSION['cart'])", before="include 'add.php';\n"), ["cart"])

    def test_login_page_with_a_password(self):
        for read in ("$_POST['password']", "$_REQUEST['user_pwd']", "filter_input(INPUT_POST, 'Passwd')"):
            with self.subTest(read):
                login = "$p = %s;\n$_SESSION['id'] = 5;" % read
                self.assertEqual(self.found(GUARD + SINK, login=login), CLOSED)
        self.assertEqual(self.found(GUARD + SINK, login="$p = $_POST['token'];\n$_SESSION['id'] = 5;"), OPEN)

    def test_login_page_sets_the_key_before_the_check(self):
        login = "$p = $_POST['password'];\n$_SESSION['id'] = 1;\n"
        self.assertEqual(self.found(login + GUARD + SINK), OPEN)

    def test_login_key_and_guest_key(self):
        add = "$_SESSION['cart'] = $_GET['c'];"
        for guard in ("if(empty($_SESSION['cart']) || !isset($_SESSION['id'])) " + EXIT,
                      "if(!isset($_SESSION['cart'], $_SESSION['id'])) " + EXIT):
            with self.subTest(guard):
                self.assertEqual(self.found(guard + SINK, add=add), CLOSED)
                entries = discover_entry_points(members(guard + SINK, add=add))["entries"]
                self.assertEqual([s["keys"] for e in entries for s in e.get("session_spans", [])], [["id"]])
        either = "if(empty($_SESSION['cart']) && !isset($_SESSION['id'])) " + EXIT
        self.assertEqual(self.found(either + SINK, add=add), OPEN)

    def test_empty_constant_and_unset(self):
        for value in ("''", '""', "null", "0", "false", "array()", "[]"):
            with self.subTest(value):
                self.assertEqual(self.guest("$_SESSION['id'] = %s;" % value), set())
        self.assertEqual(self.guest("unset($_SESSION['id']);"), set())
        for value in ("1", "'0'", "true", "array(1)", "$_GET['a']"):
            with self.subTest(value):
                self.assertEqual(self.guest("$_SESSION['id'] = %s;" % value), {"id"})

    def test_key_set_only_in_a_function(self):
        for code in ("function f() { $_SESSION['id'] = 1; }", "class A { function f() { $_SESSION['id'] = 1; } }",
                     "$f = function () { $_SESSION['id'] = 1; };"):
            with self.subTest(code):
                self.assertEqual(self.guest(code), set())

    def test_key_set_behind_another_key(self):
        behind = "if(isset($_SESSION['%s'])) { $_SESSION['b'] = 1; }\n"
        self.assertEqual(self.guest(behind % "a" + "$_SESSION['a'] = 1;"), {"a", "b"})
        self.assertEqual(self.guest(behind % "c" + "$_SESSION['a'] = 1;"), {"a"})
        self.assertEqual(self.guest(GUARD + "$_SESSION['b'] = 1;"), set())


class ConditionTests(unittest.TestCase):
    def test_included_guard(self):
        _, found = sink_conditions("include 'auth.php';\n" + SINK, auth="\n" + GUARD)
        self.assertEqual([(f.path, node.start_point.row + 1, want, values) for f, node, want, values in found],
                         [("app/auth.php", 3, False, None)])

    def test_need_a_session(self):
        for condition, want in (
                ("strlen($_SESSION['id'])==0", False), ("strlen($_SESSION['id'])!=0", True),
                ("strlen($_SESSION['id'])", True), ("isset($_SESSION['id'])", True),
                ("isset($_POST['a'], $_SESSION['id'])", True), ("!isset($_SESSION['id'])", False),
                ("empty($_SESSION['id'])", False), ("!empty($_SESSION['id'])", True), ("$_SESSION['id']", True),
                ("!$_SESSION['id']", False), ("$_SESSION['id']==\"\"", False), ("$_SESSION['id']!=''", True),
                ("$_SESSION['id']==0", False), ("$_SESSION['id']!=null", True), ("$_SESSION['id']==true", True),
                ("$_SESSION['id']!=false", True), ("$_SESSION['id']===null", False),
                ("isset($_POST['a']) && $_SESSION['id']", True), ("$_SESSION['id'] || $_SESSION['id']", True),
                ("@$_SESSION['id']", True), ("intval(@$_SESSION['id']) > 0", True),
                ("array_key_exists('id', $_SESSION)", True), ("($_SESSION['id'] ?? '') != ''", True),
                ("$_SESSION['id']['a']", True)):
            with self.subTest(condition, want=want):
                self.assertEqual(keys(condition, want), ["id"])

    def test_need_no_session(self):
        for condition, want in (
                ("strlen($_SESSION['id'])==0", True), ("isset($_SESSION['id'])", False),
                ("$_SESSION['cart'][$id]", False), ("isset($_POST['a']) || $_SESSION['id']", True),
                ("$_SESSION['id']==$x", True), ("$_SESSION[$x]", True), ("isset($_POST['a'])", True),
                ("md5($_SESSION['id'])", True), ("empty($_SESSION)", False)):
            with self.subTest(condition, want=want):
                self.assertEqual(keys(condition, want), [])

    def test_variable(self):
        self.assertEqual(keys("$x", before="$x = $_SESSION['id'];\n"), ["id"])
        self.assertEqual(keys("$x", before="if($_GET['a']) { $x = $_SESSION['id']; }\n"), [])
        self.assertEqual(keys("$x", before="$x = $_SESSION['id'];\n$x = $_GET['a'];\n"), [])

    def test_switch(self):
        for case, found in (("'admin'", ["role"]), ("''", [])):
            code = "switch($_SESSION['role']) { case %s: %s break; }" % (case, SINK)
            self.assertEqual(session_keys(*sink_conditions(code)), found)


if __name__ == "__main__":
    unittest.main()
