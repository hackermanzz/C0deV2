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


if __name__ == "__main__":
    unittest.main()
