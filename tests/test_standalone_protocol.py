"""The shared contract for starting a standalone application in the sandbox."""

import copy
import unittest

from codevisor.sandbox import confirm_protocol as cp

RUN_ID = "a" * 32
APP = {"php": "8.2", "php_source": "sql file", "web_root": "My shop/shopping", "url_path": "shopping",
       "siblings": False, "database": {"host": "localhost", "port": 3306, "user": "root", "password": "",
                                       "name": "shopping"},
       "env": {}, "sql_file": "My shop/SQL file/shopping.sql", "sql_mode": "STRICT_TRANS_TABLES",
       "sql_server": "10.4.32-MariaDB"}
SANDBOX = {"state": "open", "url": "http://cvm-0123abcd.localhost:52011/", "logins": [], "path": "shopping/"}
LOGIN = {"role": "administrator", "user": "cvm_administrator", "password": "ab" * 12}


def app(**changes):
    value = copy.deepcopy(APP)
    value["database"].update(changes.pop("database", {}))
    return {**value, **changes}


class AppPlan(unittest.TestCase):
    def test_usable_plans(self):
        for value in (app(), app(web_root="", url_path="", sql_file=None, sql_mode=None, sql_server=None),
                      app(database={"host": "127.0.0.1", "port": 3307, "password": "p'\"\\ w"}),
                      app(database={"host": "db.example.com"}, env={"DB_HOST": "host"}),
                      {**app(sql_file=None), "database": None}):
            self.assertIsNone(cp.validate_app(value), value)

    def test_copy_of_a_sample_configuration(self):
        self.assertIsNone(cp.validate_app(app(config_copy={"from": "a/c-sample.php", "to": "a/c.php"})))
        for copy in ({"from": "a.php"}, {"from": "a.php", "to": "../b.php"}, {"from": "a.txt", "to": "b.php"}, "a.php"):
            self.assertIsNotNone(cp.validate_app(app(config_copy=copy)), copy)

    def test_setup_files_stay_inside_the_page_folder(self):
        item = {"path": "My shop/shopping/inc/db.php", "text": "<?php"}
        self.assertIsNone(cp.validate_app({**APP, "setup_files": [item]}))
        for bad in ([], [{**item, "path": "My shop/db.php"}], [{**item, "path": "My shop/shopping/../db.php"}],
                    [{**item, "path": "/etc/x"}], [{**item, "extra": 1}], [{**item, "text": 1}], [item, item], None):
            self.assertIsNotNone(cp.validate_app({**APP, "setup_files": bad}))

    def test_saved_database(self):
        self.assertIsNone(cp.validate_app(app(saved_database="a" * 64)))
        for bad in ("A" * 64, "a" * 63, "../" + "a" * 61, None, 1):
            self.assertIsNotNone(cp.validate_app(app(saved_database=bad)), bad)
        self.assertIsNotNone(cp.validate_app({**app(saved_database="a" * 64), "database": None, "sql_file": None, "env": {}}))
        schema = {"database": "supplied", "additions": [], "guessed_type": False}
        for key in ("setup_files", "saved_database"):
            self.assertEqual(cp.schema_label("confirmed", schema, {key: "x"}), "Confirmed with your setup")
        self.assertEqual(cp.schema_label("confirmed", schema, {"php": "8.2"}), "Confirmed as shipped")
        self.assertEqual(cp.schema_label("not_reproduced", schema, {"setup_files": "x"}), "Not reproduced")

    def test_paths_stay_inside_the_archive(self):
        for path in ("../x", "/x", "a//b", "a/../b", "C:/x", "a\\b", "a/./b", "a\nb"):
            self.assertIsNotNone(cp.validate_app(app(web_root=path)), path)
            self.assertIsNotNone(cp.validate_app(app(sql_file=path + ".sql")), path)
        self.assertIsNotNone(cp.validate_app(app(sql_file="dump.txt")))
        self.assertIsNotNone(cp.validate_app(app(sql_file="")))
        for folder in ("..", ".", "a/b", "a b", "a?b"):
            self.assertIsNotNone(cp.validate_app(app(url_path=folder)), folder)

    def test_database_settings_the_sandbox_cannot_supply(self):
        for change in ({"host": "10.0.0.5"}, {"host": "-x"}, {"host": "a b"}, {"host": "localhost\n"}, {"host": ""},
                       {"port": 80}, {"port": 8080}, {"port": "3306"}, {"port": True}, {"user": ""},
                       {"user": "a\nb"}, {"password": "a\nb"}, {"password": None}, {"name": "mysql"},
                       {"name": "a`b"}, {"name": ""}, {"name": "x" * 65}):
            problem = cp.validate_app(app(database=change))
            self.assertIsInstance(problem, str, change)
        self.assertNotIn("s3cret", cp.database_problem({**APP["database"], "password": "s3cret\n"}))

    def test_environment_names_cannot_change_the_server(self):
        for name in ("LD_PRELOAD", "PATH", "HOME", "PHP_INI_SCAN_DIR", "PHPRC", "APACHE_RUN_USER", "db_host", "A=B"):
            self.assertIsNotNone(cp.validate_app(app(env={name: "host"})), name)
        self.assertIsNotNone(cp.validate_app(app(env={"DB_HOST": "other"})))
        self.assertIsNotNone(cp.validate_app({**app(env={"DB_HOST": "host"}, sql_file=None), "database": None}))

    def test_other_values_are_checked(self):
        for change in ({"php": "5.6"}, {"php_source": "guess"}, {"siblings": 1}, {"sql_mode": "a'; DROP"},
                       {"sql_server": "x" * 81}, {"extra": 1}, {"env": None}):
            self.assertIsNotNone(cp.validate_app(app(**change)), change)
        self.assertIsNotNone(cp.validate_app({key: value for key, value in APP.items() if key != "env"}))
        self.assertIsNotNone(cp.validate_app(None))


class StartMessages(unittest.TestCase):
    REQUEST = {"run_id": RUN_ID, "revision": "shop-" + "0" * 32, "archive": "shop.zip", "archive_sha256": "0" * 64,
               "app": APP}

    def test_request(self):
        self.assertIsNone(cp.validate_start_request(self.REQUEST))
        for change in ({"run_id": "x"}, {"revision": "../x"}, {"archive": "../shop.zip"}, {"archive_sha256": "0"},
                       {"app": {}}, {"keep": True}, {"run_id": None}):
            self.assertIsNotNone(cp.validate_start_request({**self.REQUEST, **change}), change)

    def test_result(self):
        result = cp.make_start_result(RUN_ID, "open", sandbox=SANDBOX, environment={"php": "8.2"},
                                      setup_log="x" * (cp.SETUP_LOG_LIMIT + 5), duration_ms=5)
        self.assertEqual(len(result["setup_log"]), cp.SETUP_LOG_LIMIT)
        self.assertEqual(cp.make_start_result(RUN_ID, "failed", "sql_import_failed", "ERROR 1064")["sandbox"], None)
        with self.assertRaises(ValueError):
            cp.validate_start_result(result, "b" * 32)
        for state, reason, sandbox in (("open", "timeout", SANDBOX), ("open", None, None), ("failed", None, None),
                                       ("failed", "unknown", None), ("failed", "timeout", SANDBOX),
                                       ("open", None, {key: SANDBOX[key] for key in ("state", "url")}),
                                       ("open", None, {"state": "not_kept", "reason": "No."})):
            with self.assertRaises((ValueError, KeyError)):
                cp.make_start_result(RUN_ID, state, reason, sandbox=sandbox)

    STATEMENT = {"path": "shop/a.php", "line": 3, "sql": "SELECT 1", "reason": None}
    CHECK = {"statements": [STATEMENT], "creates": ["t"], "omitted": 0, "repair": False}
    ADDITION = {"table": "cart", "column": None, "at": [{"path": "shop/a.php", "line": 3}]}
    REPORT = {"complete": True, "reason": "", "repaired": False, "checked": 1, "not_checked": 0,
              "additions": [ADDITION], "problems": [], "broken": []}

    def test_schema_check_in_a_request(self):
        def refused(check):
            return cp.validate_start_request({**self.REQUEST, "schema_check": check})
        self.assertIsNone(refused(self.CHECK))
        self.assertIsNone(refused({**self.CHECK, "statements": [{**self.STATEMENT, "sql": None, "reason": "why"}]}))
        for change in ({"repair": 1}, {"omitted": -1}, {"creates": [""]}, {"statements": None}, {"extra": 1},
                       {"statements": [self.STATEMENT] * (cp.MAX_STATEMENTS + 1)}):
            self.assertIsNotNone(refused({**self.CHECK, **change}), list(change))
        for change in ({"path": "../a.php"}, {"line": 0}, {"line": True}, {"sql": ""}, {"sql": "a\x00b"},
                       {"sql": "a" * (cp.STATEMENT_LIMIT + 1)}, {"reason": "both"}, {"sql": None}, {"extra": 1}):
            self.assertIsNotNone(refused({**self.CHECK, "statements": [{**self.STATEMENT, **change}]}), list(change))
        self.assertIsNotNone(cp.validate_start_request({**self.REQUEST, "schema_check": self.CHECK,
                                                        "app": {**APP, "database": None, "sql_file": None}}))
        large = [{**self.STATEMENT, "sql": "a" * cp.STATEMENT_LIMIT}] * 140
        self.assertEqual(refused({**self.CHECK, "statements": large}), "size")

    def test_schema_report_in_a_result(self):  # B-11
        def result(**change):
            return cp.make_start_result(RUN_ID, "open", sandbox=SANDBOX, schema={**self.REPORT, **change})
        self.assertEqual(result()["schema"], self.REPORT)
        self.assertNotIn("schema", cp.make_start_result(RUN_ID, "open", sandbox=SANDBOX))
        result(complete=False, reason="Time.", repaired=True, problems=[{"path": "a.php", "line": 1, "reason": "x"}],
               broken=[{"path": "a.php", "line": 1}])
        for change in ({"complete": False}, {"reason": "x"}, {"repaired": True, "additions": []}, {"checked": -1},
                       {"extra": 1}, {"problems": [{"path": "a.php", "line": 1}]}, {"broken": [{"path": "/a", "line": 1}]},
                       {"additions": [{**self.ADDITION, "table": "a`b"}]}, {"additions": [{**self.ADDITION, "at": []}]},
                       {"additions": [{**self.ADDITION, "column": "a;b"}]}, {"additions": [self.ADDITION] * 201}):
            with self.assertRaises(ValueError, msg=change):
                result(**change)

    def test_names_that_a_repair_may_create(self):  # B-8
        for name in ("cart", "order details", "tbl-1", "caf\u00e9", "a$1", "1a", "n" * 64):
            self.assertTrue(cp.SCHEMA_NAME.fullmatch(name), name)
        for name in ("", " a", "a ", "a`b", "a'b", 'a"b', "a;b", "a.b", "a\nb", "a\\b", "a/b", "n" * 65, "a\u202eb"):
            self.assertFalse(cp.SCHEMA_NAME.fullmatch(name), name)

    def test_schema_of_a_finding_and_its_label(self):  # B-10 and B-11
        supplied = {"database": "supplied", "additions": [], "guessed_type": False}
        repaired = {"database": "repaired", "additions": [self.ADDITION], "guessed_type": True}
        for schema in (supplied, repaired):
            value = cp.make_result(RUN_ID, "confirmed", "oracle_observed", schema=schema)
            self.assertEqual(cp.validate_result(value, RUN_ID)["schema"], schema)
        self.assertNotIn("schema", cp.make_result(RUN_ID, "confirmed", "oracle_observed"))
        for change in ({"additions": []}, {"database": "supplied"}, {"database": "other"}, {"guessed_type": 1}):
            with self.assertRaises(ValueError, msg=change):
                cp.validate_schema_use({**repaired, **change})
        with self.assertRaises(ValueError):
            cp.validate_schema_use({**supplied, "guessed_type": True})
        self.assertEqual([cp.schema_label("confirmed", supplied), cp.schema_label("confirmed", repaired),
                          cp.schema_label("not_reproduced", supplied), cp.schema_label("not_reproduced", repaired),
                          cp.schema_label("confirmed", None), cp.schema_label("inconclusive", supplied)],
                         ["Confirmed as shipped", "Confirmed after schema repair", "Not reproduced", "Not reproduced",
                          None, None])

    def test_wordpress_sandboxes_still_need_logins(self):
        plain = {key: value for key, value in SANDBOX.items() if key != "path"}
        with self.assertRaises(ValueError):
            cp.validate_sandbox(plain)
        cp.validate_sandbox({**plain, "logins": [LOGIN]})
        # A WordPress sandbox is not the answer to a start request.
        with self.assertRaises(ValueError):
            cp.make_start_result(RUN_ID, "open", sandbox={**plain, "logins": [LOGIN]})

    def test_standalone_sandbox_path(self):
        cp.validate_sandbox({**SANDBOX, "path": ""})
        for change in ({"path": "../"}, {"path": "a/b/"}, {"path": "shopping"}, {"path": None}, {"logins": [LOGIN]}):
            with self.assertRaises(ValueError):
                cp.validate_sandbox({**SANDBOX, **change})


def login(**changes):
    step = {"method": "POST", "path": "shop/login.php", "params": [
        {"name": "email", "value": "{{LOGIN_EMAIL}}"}, {"name": "password", "value": "{{LOGIN_PASSWORD}}"}]}
    return {"keys": ["login"], "plans": [{"source": "code", "steps": [{**step, **changes}]}]}


class LoginProtocolTests(unittest.TestCase):
    def problem(self, **changes):
        return cp.login_steps_problem(login(**changes)["plans"][0]["steps"])

    def test_steps_that_are_valid(self):
        self.assertIsNone(self.problem())
        self.assertIsNone(self.problem(path="a%20b/login.php?next=home", method="GET", params=[]))
        self.assertIsNone(self.problem(params=[{"name": "confirm_password", "value": ""}]))

    def test_d5_only_local_pages(self):
        for path in ("http://example.com/login.php", "//example.com/", "/login.php", "../login.php", "a/../b.php",
                     "a/%2E%2e/b.php", "a//b.php", "", "user@host/x", "a\\b.php", "login.php#x", "x" * 201, None):
            self.assertIn("needs a page of the application", self.problem(path=path) or "", path)

    def test_d5_sizes_and_shape(self):
        steps = login()["plans"][0]["steps"]
        self.assertIsNone(cp.login_steps_problem(steps * 6))
        for value in (steps * 7, [], None, "login.php"):
            self.assertEqual(cp.login_steps_problem(value), "Enter 1 to 6 login steps.")
        fields = [{"name": "f%d" % n, "value": "1"} for n in range(41)]
        self.assertIsNone(self.problem(params=fields[:40]))
        self.assertIn("more than 40 fields", self.problem(params=fields))
        self.assertIn("not usable", self.problem(params=[{"name": "a", "value": "x" * 513}]))
        self.assertIn("not usable", self.problem(params=[{"name": "a", "value": "x\ny"}]))
        self.assertIn("not usable", self.problem(params=[{"name": "a", "value": "1"}, {"name": "a", "value": "2"}]))
        self.assertIn("not complete", self.problem(method="PUT"))
        self.assertIn("not complete", cp.login_steps_problem([{"path": "a.php"}]))

    def test_d5_no_password_and_no_marker(self):
        for name in ("password", "user[Pass]", "PWD"):
            self.assertIn("Do not enter a password", self.problem(params=[{"name": name, "value": "secret1"}]), name)
        self.assertIn("password in the page address", self.problem(path="login.php?a=1&pwd=secret1") or "")
        self.assertIn("unknown placeholder", self.problem(params=[{"name": "a", "value": "{{MARKER_VALUE}}"}]))

    def test_login_of_a_spec(self):
        check = cp._validate_login
        plan = login()["plans"][0]
        self.assertIsNone(check(login()))
        self.assertIsNone(check({"keys": ["id", "login"], "plans": [{**plan, "source": "owner"}, plan]}))
        for value in ({}, {"keys": ["a"]}, {**login(), "x": 1}, {**login(), "keys": []}, {**login(), "keys": ["a", "a"]},
                      {**login(), "keys": ["a'b"]}, {**login(), "keys": [1]}, {**login(), "keys": list("abcdefghi")},
                      {**login(), "plans": []}, {**login(), "plans": [plan, plan]},
                      {**login(), "plans": [{**plan, "source": "model"}]}, login(path="http://x/")):
            self.assertIsNotNone(check(value), value)

    def test_access(self):
        good = {"without_login": "not_testable", "with_login": "confirmed", "source": "code"}
        for changes in ({}, {"with_login": None}, {"with_login": None, "source": None}, {"source": "owner"}):
            cp.validate_access({**good, **changes})
        for changes in ({"without_login": None}, {"with_login": "yes"}, {"source": "model"}, {"source": None}, {"x": 1}):
            with self.assertRaises(ValueError, msg=changes):
                cp.validate_access({**good, **changes})
        result = cp.make_result("a" * 32, "confirmed", "oracle_observed", access=good)
        self.assertEqual(result["access"], good)
        with self.assertRaises(ValueError):
            cp.make_result("a" * 32, "confirmed", "oracle_observed", access={**good, "source": "model"})

    def test_account_of_an_open_application(self):
        account = {"role": "registered", "user": "cvm_abc@example.com", "password": "a" * 24}
        box = {"state": "open", "url": "http://cvm-1a2b3c4d.localhost:5000/", "path": "", "logins": [account]}
        for logins in ([], [account], [{**account, "user": "cvm_abc"}]):
            cp.validate_sandbox({**box, "logins": logins})
        for logins in ([account, account], None, [{**account, "password": "secret"}], [{**account, "user": "me@real.org"}],
                       [{**account, "role": "administrator"}]):
            with self.assertRaises(ValueError, msg=logins):
                cp.validate_sandbox({**box, "logins": logins})


if __name__ == "__main__":
    unittest.main()
