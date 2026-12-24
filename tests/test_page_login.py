"""The login plan of a page test, built from real findings of small PHP applications (D-3, D-4 static part)."""

import unittest
from pathlib import Path

from codevisor.analysis.page_request import PageRequests
from codevisor.analysis.vuln_scan import run_scan
from codevisor.sandbox.confirm_protocol import finding_digest, validate_spec

FIXTURE = Path(__file__).parent / "fixtures" / "standalone" / "login-tests"
HEAD = "<?php\nsession_start();\n$con = mysqli_connect('localhost', 'u', 'p', 'd');\n"
NAME, MAIL, SECRET, PHONE = "{{LOGIN_NAME}}", "{{LOGIN_EMAIL}}", "{{LOGIN_PASSWORD}}", "{{LOGIN_PHONE}}"

# The page under test: it needs the session key "user".
PAGE = HEAD + """if (!isset($_SESSION['user'])) { header('location:login.php'); exit; }
mysqli_query($con, "SELECT a FROM t WHERE b='" . $_GET['q'] . "'");
"""
LOGIN = HEAD + """if (isset($_POST['login'])) {
    $email = $_POST['email'];
    $password = md5($_POST['password']);
    $query = mysqli_query($con, "SELECT * FROM users WHERE email='$email' and password='$password'");
    $row = mysqli_fetch_array($query);
    if ($row > 0) { $_SESSION['user'] = $_POST['email']; exit; }
}
?>
<form method="post"><input type="email" name="email"><input type="password" name="password">
<button name="login">Log in</button></form>
"""
REGISTER = HEAD + """if (isset($_POST['submit'])) {
    $name = $_POST['fullname'];
    $email = $_POST['emailid'];
    $phone = $_POST['contactno'];
    $password = md5($_POST['password']);
    $query = mysqli_query($con, "INSERT INTO users(name, email, phone, password) "
        . "VALUES ('$name', '$email', '$phone', '$password')");
}
"""
SEARCH = HEAD + """if (isset($_POST['find'])) {
    $row = mysqli_fetch_array(mysqli_query($con, "SELECT * FROM users WHERE name='" . $_POST['word'] . "'"));
    $_SESSION['user'] = $_POST['word'];
}
"""


def params(**values):
    return [{"name": name, "value": value} for name, value in values.items()]


def step(path, **values):
    return {"method": "POST", "path": path, "params": params(**values)}


REGISTRATION = step("register.php", submit="1", password=SECRET, contactno=PHONE, emailid=MAIL, fullname=NAME)
LOGGED_IN = step("login.php", login="1", password=SECRET, email=MAIL)


def as_map(found):
    """The steps without the order of their fields."""
    return [(s["method"], s["path"], {p["name"]: p["value"] for p in s["params"]}) for s in found]


def build(pages, target="page", owner=None):
    """(spec, problem) of the first SQL injection finding of the page."""
    members = {"app/%s.php" % name: text.encode() for name, text in pages.items()}
    finding = next(f for f in run_scan(sorted(members.items()))["findings"]
                   if f["class"] == "sqli" and f["sink"]["path"] == "app/%s.php" % target)
    page, spec, problem = PageRequests(members, login_steps=owner).build(finding, lambda p: p[len("app/"):])
    if spec is not None:
        invalid = validate_spec(spec, finding_digest(finding, page))
        if invalid:
            raise AssertionError(invalid)
    return spec, problem


class LoginPlanTests(unittest.TestCase):
    def plan(self, pages, **options):
        spec, problem = build(pages, **options)
        self.assertIsNone(problem)
        self.assertEqual(spec["login"]["plans"][-1]["source"], "code")
        return as_map(spec["login"]["plans"][-1]["steps"])

    def unknown(self, pages, **options):
        spec, problem = build(pages, **options)
        self.assertIsNone(spec)
        self.assertEqual(problem[0], "login_unknown", problem[1])
        self.assertLessEqual(len(problem[1]), 500)
        self.assertTrue(problem[1].endswith("Enter the login steps in the project panel."), problem[1])
        return problem[1]

    def pages(self, **changes):
        found = {"page": PAGE, "login": LOGIN, "register": REGISTER}
        found.update(changes)
        return {name: text for name, text in found.items() if text is not None}

    def test_registration_on_its_own_page(self):
        self.assertEqual(self.plan(self.pages()), as_map([REGISTRATION, LOGGED_IN]))

    def test_login_without_registration(self):
        detail = self.unknown(self.pages(register=None))
        self.assertIn("no registration", detail)
        self.assertIn("users", detail)
        other = REGISTER.replace("INTO users", "INTO guests")
        self.assertIn("no registration", self.unknown(self.pages(register=other)))

    def test_two_submit_buttons_on_one_page(self):
        both = LOGIN.replace("if (isset($_POST['login']))", REGISTER[len(HEAD):] + "if (isset($_POST['login']))")
        steps = self.plan(self.pages(login=both, register=None))
        self.assertEqual(steps, as_map([dict(REGISTRATION, path="login.php"), LOGGED_IN]))

    def test_admin_login_with_another_table(self):
        admin = LOGIN.replace("FROM users", "FROM admins").replace("['user']", "['boss']")
        pages = self.pages(adminlogin=admin, adminpage=PAGE.replace("['user']", "['boss']"))
        self.assertEqual(self.plan(pages)[1][1], "login.php")
        self.assertIn("admins", self.unknown(pages, target="adminpage"))

    def test_search_form_without_password_is_not_a_login(self):
        self.assertEqual(self.plan(self.pages(asearch=SEARCH))[1][1], "login.php")
        self.assertIn("session key user", self.unknown(self.pages(login=None, asearch=SEARCH)))

    def test_two_logins_for_two_keys(self):
        other = LOGIN.replace("['user']", "['member']")
        pages = self.pages(other=other, second=PAGE.replace("['user']", "['member']"))
        self.assertEqual(self.plan(pages)[1][1], "login.php")
        self.assertEqual(self.plan(pages, target="second")[1][1], "other.php")
        both = PAGE.replace("!isset($_SESSION['user'])", "!isset($_SESSION['user'], $_SESSION['member'])")
        self.assertIn("member, user", self.unknown(self.pages(other=other, page=both)))

    def test_one_login_sets_two_keys(self):
        login = LOGIN.replace("exit; }", "$_SESSION['id'] = $row['id']; exit; }")
        page = PAGE.replace("!isset($_SESSION['user'])", "!isset($_SESSION['user']) || !$_SESSION['id']")
        spec, problem = build(self.pages(login=login, page=page))
        self.assertIsNone(problem)
        self.assertEqual(spec["login"]["keys"], ["id", "user"])
        self.assertEqual(as_map(spec["login"]["plans"][0]["steps"]), as_map([REGISTRATION, LOGGED_IN]))

    def test_key_that_no_page_sets(self):
        page = PAGE.replace("['user']", "['address']")
        self.assertIn("session key address", self.unknown(self.pages(page=page)))

    def test_login_that_needs_a_session(self):
        login = LOGIN.replace("if (isset($_POST['login']))", "if (!isset($_SESSION['gate'])) exit;\n"
                                                             "if (isset($_POST['login']))")
        self.assertIn("needs a session of its own", self.unknown(self.pages(login=login)))

    def test_captcha(self):
        for check in ("$_POST['code'] != $_SESSION['code']", "$_POST['code'] != captcha_text()",
                      "strtolower($_SESSION['code']) !== strtolower($_POST['code'])",
                      "!hash_equals($_SESSION['code'] ?? '', $_POST['code'] ?? '')"):
            with self.subTest(check):
                text = "if (%s) die('wrong');\n    $name" % check
                detail = self.unknown(self.pages(register=REGISTER.replace("$name", text, 1)))
                self.assertIn("CAPTCHA", detail)
                self.assertIn("field code", detail)
        login = LOGIN.replace("$email =", "if ($_POST['code'] != $_SESSION['code']) die();\n    $email =")
        self.assertIn("CAPTCHA", self.unknown(self.pages(login=login)))
        visible = REGISTER.replace("$name", "if ($_POST['code'] != $_SESSION['code']) die();\n    $name", 1)
        self.assertIn("CAPTCHA", self.unknown(self.pages(register=visible + "?><input type='text' name='code'>")))

    def test_hidden_token_is_not_a_captcha(self):
        for check in ("$_POST['token'] != $_SESSION['token']",
                      "!hash_equals($_SESSION['token'] ?? '', $_POST['token'] ?? '')",
                      "!isset($_POST['token']) || $_POST['token'] !== $_SESSION['token']"):
            with self.subTest(check):
                text = "if (%s) die('old');\n    $name" % check
                register = REGISTER.replace("$name", text, 1) + \
                    "?>\n<input type='hidden' name='token' value='<?= $_SESSION['token'] ?>'>\n"
                self.assertEqual(self.plan(self.pages(register=register)), as_map([REGISTRATION, LOGGED_IN]))

    def test_login_by_user_name_uses_the_value_that_the_registration_stored(self):
        login = LOGIN.replace("email='$email'", "email='$u'").replace("$email = $_POST['email']",
                                                                      "$u = $_POST['username']") \
            .replace("$_POST['email']", "$_POST['username']").replace('type="email" name="email"',
                                                                      'name="username"')
        self.assertEqual(self.plan(self.pages(login=login))[1][2],
                         {"login": "1", "username": MAIL, "password": SECRET})
        by_name = login.replace("email='$u'", "name='$u'")
        self.assertEqual(self.plan(self.pages(login=by_name))[1][2]["username"], NAME)

    def test_password_hash_and_password_verify(self):
        register = REGISTER.replace("md5($_POST['password'])", "password_hash($_POST['password'], PASSWORD_DEFAULT)")
        login = LOGIN.replace(" and password='$password'", "") \
            .replace("$password = md5($_POST['password']);", "") \
            .replace("$row > 0", "password_verify($_POST['password'], $row['password'])")
        self.assertEqual(self.plan(self.pages(login=login, register=register)),
                         as_map([REGISTRATION, LOGGED_IN]))

    def test_prepared_statements(self):
        statements = {
            "mysqli": ("$s = $con->prepare('SELECT * FROM users WHERE email=? AND password=?');\n"
                       "    $s->bind_param('ss', $_POST['email'], $password); $s->execute();\n"
                       "    $row = $s->get_result()->fetch_assoc();"),
            "pdo": ("$s = $con->prepare('SELECT * FROM users WHERE email=:e AND password=:p');\n"
                    "    $s->execute([':e' => $_POST['email'], ':p' => $password]);\n"
                    "    $row = $s->fetch();")}
        for name, code in statements.items():
            with self.subTest(name):
                start, end = LOGIN.index("    $query"), LOGIN.index("    if ($row")
                login = LOGIN[:start] + "    " + code + "\n" + LOGIN[end:]
                self.assertEqual(self.plan(self.pages(login=login)), as_map([REGISTRATION, LOGGED_IN]))

    def test_sql_text_that_cannot_be_read(self):
        login = LOGIN.replace('"SELECT * FROM users WHERE email=\'$email\' and password=\'$password\'"', "load()")
        self.assertIn("session key user", self.unknown(self.pages(login=login)))

    def test_login_in_an_included_file(self):
        login = HEAD + "include 'do.php';\n?>\n<input type='password' name='password'>\n"
        self.assertEqual(self.plan(self.pages(login=login, do=LOGIN)), as_map([REGISTRATION, LOGGED_IN]))

    def test_guard_in_an_included_file(self):
        guard = "<?php\nif (!isset($_SESSION['user'])) { exit; }\n"
        page = PAGE.replace("if (!isset($_SESSION['user'])) { header('location:login.php'); exit; }",
                            "include 'guard.php';")
        self.assertEqual(self.plan(self.pages(page=page, guard=guard)), as_map([REGISTRATION, LOGGED_IN]))

    def test_select_field_and_condition_value(self):
        register = REGISTER.replace("$phone = $_POST['contactno'];", "$phone = $_POST['contactno'];\n"
                                    "    $kind = $_POST['kind'];\n    if ($_POST['agree'] != 'yes') exit;") \
            .replace("phone, password)", "phone, password, kind)").replace("'$password')", "'$password', '$kind')")
        register += "?><select name='kind'><option value=''>-</option><option value='7'>Seven</option></select>"
        self.assertEqual(self.plan(self.pages(register=register))[0][2],
                         {"submit": "1", "agree": "yes", "password": SECRET, "contactno": PHONE, "emailid": MAIL,
                          "fullname": NAME, "kind": "7"})

    def test_registration_with_fewer_data_conditions(self):
        checked = REGISTER.replace("$query =", "if (!allowed()) exit;\n    $query =")
        self.assertEqual(self.plan(self.pages(a_checked=checked))[0][1], "register.php")

    def test_owner_steps_are_first(self):
        owner = [step("own.php", user=NAME)]
        spec, problem = build(self.pages(), owner=owner)
        self.assertIsNone(problem)
        self.assertEqual([p["source"] for p in spec["login"]["plans"]], ["owner", "code"])
        self.assertEqual(spec["login"]["plans"][0]["steps"], owner)
        spec, _ = build(self.pages(login=None), owner=owner)
        self.assertEqual([p["source"] for p in spec["login"]["plans"]], ["owner"])

    def test_manual_setup(self):
        spec, _ = build(self.pages())
        self.assertEqual(spec["manual"]["setup"], [
            "Log in at {{SITE_URL}}login.php with login=1, password={{LOGIN_PASSWORD}}, email={{LOGIN_EMAIL}}.",
            "The test registered this account."])

    def test_finding_without_a_session(self):
        page = HEAD + 'mysqli_query($con, "SELECT a FROM t WHERE b=\'" . $_GET["q"] . "\'");\n'
        spec, problem = build(self.pages(page=page))
        self.assertIsNone(problem)
        self.assertEqual((spec["login"], spec["manual"]["setup"]), (None, []))


class FixtureTests(unittest.TestCase):
    """The application of the live test."""

    def test_fixture(self):
        members = {"app/" + path.name: path.read_bytes() for path in FIXTURE.glob("*.php")}
        requests, found = PageRequests(members), {}
        for finding in run_scan(sorted(members.items()))["findings"]:
            _, spec, problem = requests.build(finding, lambda p: p[len("app/"):])
            name = finding["sink"]["path"][len("app/"):]
            found[name] = problem[0] if problem else spec["login"] and \
                [step["path"] for step in spec["login"]["plans"][0]["steps"]]
        plan = ["register.php", "login.php"]
        self.assertEqual(found, {"account.php": plan, "orders.php": plan, "address.php": plan, "welcome.php": plan,
                                 "staff.php": "login_unknown", "loose.php": None})


if __name__ == "__main__":
    unittest.main()
