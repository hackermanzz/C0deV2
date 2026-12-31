import io
import json
import time
import unittest
import zipfile
from pathlib import Path

from codevisor.analysis import project_type
from codevisor.analysis.project_type import default_sql_mode, detect_project, in_library, nearest_php
from codevisor.sandbox.confirm_plugin import inspect_upload, read_members
from codevisor.sandbox.confirm_protocol import PHP_CHOICES

SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "wordpress-plugins"
SECRET = "s3cretPassw0rd"
PAGE = b"<?php echo $_GET['q'];"
PLUGIN = b"<?php\n/*\nPlugin Name: Demo\nVersion: 1.2\n*/\n"
CONNECT = b"<?php mysqli_connect('localhost', 'app', '%s', 'shop');" % SECRET.encode()


def members(**files):
    return {name.replace("__", "/").replace("_dot_", "."): body for name, body in files.items()}


def detect(files, standalone=False):
    return detect_project(files, "app.zip", standalone)


class TypeTests(unittest.TestCase):
    def assert_type(self, files, kind, *, words="", app=None):
        result = detect(files)
        self.assertEqual(kind, result["type"], result["reason"])
        self.assertIn(words, result["reason"])
        self.assertTrue(result["evidence"] or kind == "unsupported")
        self.assertLessEqual(len(result["evidence"]), 12)
        if app is not None:
            self.assertEqual(app, result["app"] is not None)
        return result

    def test_one_plugin(self):
        result = self.assert_type({"demo/demo.php": PLUGIN, "demo/page.php": PAGE}, "wordpress_plugin", app=False)
        self.assertEqual({"name": "Demo", "version": "1.2"}, result["plugin"])

    def test_two_plugins(self):
        self.assert_type({"a/a.php": PLUGIN, "b/b.php": PLUGIN}, "unsupported", words="several plugins", app=False)

    def test_header_too_deep_is_not_a_plugin(self):
        self.assert_type({"x/y/demo.php": PLUGIN, "index.php": PAGE}, "standalone")

    def test_plain_application(self):
        result = self.assert_type({"shop/index.php": PAGE, "shop/db.php": CONNECT}, "standalone", app=True)
        self.assertEqual("mysqli", result["app"]["api"])
        self.assertIsNone(result["plugin"])

    def test_application_without_a_database(self):
        result = self.assert_type({"index.php": PAGE}, "standalone")
        self.assertEqual("none", result["app"]["connection"]["state"])

    def test_wordpress_site_wins_over_plugin_header(self):
        files = {"site/wp-includes/version.php": b"<?php", "site/demo.php": PLUGIN}
        self.assert_type(files, "unsupported", words="WordPress site", app=False)
        self.assert_type({"wp-settings.php": b"<?php", "wp-load.php": b"<?php"}, "unsupported", words="WordPress site")
        self.assert_type({"wp-settings.php": b"<?php", "index.php": PAGE}, "standalone")

    def test_theme(self):
        files = {"t/style.css": b"/*\nTheme Name: T\n*/", "t/index.php": PAGE}
        self.assert_type(files, "unsupported", words="theme", app=False)
        self.assert_type({"style.css": b"body{}", "index.php": PAGE}, "standalone")

    def test_theme_that_contains_a_plugin(self):
        header = b"/*\nTheme Name: T\n*/"
        for files in ({"t/style.css": header, "t/p.php": PLUGIN}, {"style.css": header, "a/a.php": PLUGIN},
                      {"style.css": header, "a.php": PLUGIN}):
            result = self.assert_type(files, "unsupported", words="theme", app=False)
            self.assertEqual({"name": "Demo", "version": "1.2"}, result["plugin"], sorted(files))
        two = self.assert_type({"style.css": header, "a/a.php": PLUGIN, "b/b.php": PLUGIN}, "unsupported",
                               words="theme")
        self.assertIsNone(two["plugin"])

    def test_outermost_theme_folder_decides(self):
        header = b"/*\nTheme Name: T\n*/"
        result = self.assert_type({"a/style.css": header, "style.css": header, "b.php": PLUGIN}, "unsupported",
                                  words="theme")
        self.assertEqual("style.css", result["evidence"][0]["path"])
        nested = detect({"style.css": header, "a/style.css": header, "a/a.php": PLUGIN})
        self.assertEqual("style.css", nested["evidence"][0]["path"])

    def test_plugin_with_a_theme_inside_or_next_to_it(self):
        header = b"/*\nTheme Name: T\n*/"
        for files in ({"plug.php": PLUGIN, "theme/style.css": header},
                      {"plug/plug.php": PLUGIN, "plug/theme/style.css": header},
                      {"plug/plug.php": PLUGIN, "theme/style.css": header}):
            self.assert_type(files, "wordpress_plugin")

    def test_framework(self):
        for name in ("artisan", "symfony.lock", "bin/console"):
            self.assert_type({"p/" + name: b"", "p/index.php": PAGE}, "unsupported", words="framework", app=False)
        self.assert_type({"vendor/x/bin/console": b"", "index.php": PAGE}, "standalone")

    def test_composer(self):
        needed = json.dumps({"require": {"php": ">=8", "ext-gd": "*", "monolog/monolog": "^3"}}).encode()
        platform = json.dumps({"require": {"php": ">=8", "ext-gd": "*", "lib-curl": "*"}}).encode()
        self.assert_type({"p/composer.json": needed, "p/public/index.php": PAGE}, "unsupported", words="Composer")
        self.assert_type({"p/composer.json": platform, "p/index.php": PAGE}, "standalone")
        self.assert_type({"p/composer.json": needed, "p/vendor/autoload.php": b"<?php", "p/index.php": PAGE},
                         "standalone")
        self.assert_type({"p/lib/x/composer.json": needed, "p/index.php": PAGE}, "standalone")

    def test_wordpress_code_without_header(self):
        files = {"a.php": b"<?php add_action('init', 'f'); echo $_GET['q'];"}
        self.assert_type(files, "unsupported", words="without a plugin header")
        self.assert_type({**files, "db.php": CONNECT}, "standalone")
        own = {"a.php": b"<?php function add_action($a, $b) {} add_action('x', 'y'); echo $_GET['q'];"}
        self.assert_type(own, "standalone")

    def test_library_without_pages(self):
        files = {"src/Lib.php": b"<?php class Lib { function f($a) { return $a; } }"}
        self.assert_type(files, "unsupported", words="no page", app=False)
        self.assert_type({"vendor/x/demo.php": PAGE}, "unsupported", words="no page")
        self.assertIsNotNone(detect(files, standalone=True)["app"])

    def test_owner_choice_keeps_the_type_and_fills_app(self):
        result = detect({"demo/demo.php": PLUGIN, "demo/index.php": PAGE}, standalone=True)
        self.assertEqual("wordpress_plugin", result["type"])
        self.assertEqual("demo", result["app"]["web_root"])

    def test_plugin_roots_match_inspect_upload(self):
        layouts = [{"a/a.php": PLUGIN}, {"a.php": PLUGIN}, {"a/b.php": PLUGIN, "a/a.php": PLUGIN},
                   {"a/a.php": PLUGIN, "b/b.php": PLUGIN}, {"a.php": PLUGIN, "a/a.php": PLUGIN},
                   {"x/a/a.php": PLUGIN}, {"a/a.php": PAGE}, {"__MACOSX/a.php": PLUGIN, "b.php": PAGE},
                   {"a/a.php": b"\n" * 9000 + PLUGIN}]
        for files in layouts:
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                for path, data in files.items():
                    archive.writestr(path, data)
            expected = inspect_upload(buffer.getvalue(), "x.zip")["outcome"]
            result = detect(files)
            actual = "ok" if result["type"] == "wordpress_plugin" else \
                "multiple_plugins" if "several" in result["reason"] else "no_plugin_header"
            self.assertEqual(expected, actual, sorted(files))


class SampleTests(unittest.TestCase):
    def test_no_sample_plugin_is_standalone(self):
        if not SAMPLES.is_dir():
            self.fail("samples/wordpress-plugins is missing")
        archives = sorted(SAMPLES.glob("*.zip"))
        self.assertTrue(archives)
        for archive in archives:
            result = detect_project(read_members(archive.read_bytes()), archive.name)
            self.assertNotEqual("standalone", result["type"], archive.name)


class ApiTests(unittest.TestCase):
    def api(self, code):
        return detect({"index.php": PAGE, "db.php": b"<?php " + code})

    def test_supported(self):
        for code, api in ((b"mysqli_connect('a','b','c','d');", "mysqli"), (b"\\mysqli_query($c, 'x');", "mysqli"),
                          (b"new mysqli('a','b','c','d');", "mysqli"), (b"new \\PDO('mysql:host=a');", "pdo_mysql"),
                          (b"$d = 'mysql:host=' . $h; new PDO($d);", "pdo_mysql")):
            result = self.api(code)
            self.assertEqual(("standalone", api), (result["type"], result["app"]["api"]), code)

    def test_unsupported(self):
        cases = ((b"mysql_query('x');", "mysql"), (b"pg_connect('x');", "pgsql"), (b"sqlite_open('x');", "sqlite"),
                 (b"new SQLite3('x');", "sqlite"), (b"new PDO('sqlite:/x');", "sqlite"),
                 (b"sqlsrv_connect('x');", "sqlsrv"), (b"mssql_connect('x');", "sqlsrv"),
                 (b"new PDO('sqlsrv:Server=x');", "sqlsrv"), (b"new PDO('dblib:host=x');", "sqlsrv"),
                 (b"oci_connect('x');", "oracle"), (b"new PDO('oci:dbname=x');", "oracle"),
                 (b"new PDO(\"pgsql:host={$h}\");", "pgsql"))
        for code, api in cases:
            result = self.api(code)
            self.assertEqual("unsupported", result["type"], code)
            self.assertEqual(api, result["app"]["api"], code)
            self.assertEqual(result["reason"], result["app"]["unsupported"])

    def test_comments_strings_and_own_functions_have_no_effect(self):
        for code in (b"// pg_connect('x');", b"/* new SQLite3('x') */", b"echo 'oci_connect(1)';",
                     b"function mysql_query($q) {} mysql_query('x');", b"$db->pg_query('x');"):
            result = self.api(code)
            self.assertEqual(("standalone", None), (result["type"], result["app"]["api"]), code)

    def test_supported_api_wins(self):
        result = self.api(b"mysql_query('x'); mysql_query('y'); mysqli_query($c, 'x');")
        self.assertEqual(("standalone", "mysqli"), (result["type"], result["app"]["api"]))
        self.assertIn("Also uses mysql", result["evidence"][1]["text"])

    def test_library_use_has_no_effect(self):
        result = detect({"index.php": PAGE, "vendor/x/db.php": b"<?php pg_connect('x');"})
        self.assertIsNone(result["app"]["api"])


class ConnectionTests(unittest.TestCase):
    def connection(self, files):
        result = detect({"index.php": PAGE, **files})
        self.assert_no_secret(result)
        return result["app"]["connection"]

    def assert_no_secret(self, result):
        connection = result["app"]["connection"]
        visible = [result["reason"], result["evidence"], connection["reason"], connection["locations"],
                   connection["env"]]
        self.assertNotIn(SECRET, json.dumps(visible))

    def assert_resolved(self, connection, **values):
        self.assertEqual("resolved", connection["state"], connection["reason"])
        for key, value in values.items():
            self.assertEqual(value, connection["values"][key], key)

    def test_literals(self):
        self.assert_resolved(self.connection({"db.php": CONNECT}), host="localhost", port=3306, user="app",
                             password=SECRET, name="shop")

    def test_constants_and_three_equal_files(self):
        config = (b"<?php define('H','localhost:3307'); define('P', '%s'); define('N','shop');\n"
                  b"mysqli_connect(H, 'app', P, N);" % SECRET.encode())
        connection = self.connection({"a/db.php": config, "b/db.php": config, "c/db.php": config})
        self.assert_resolved(connection, host="localhost", port=3307)
        self.assertEqual(3, len(connection["locations"]))

    def test_two_different_files(self):
        other = CONNECT.replace(b"'shop'", b"'other'")
        connection = self.connection({"a.php": CONNECT, "b.php": other})
        self.assertEqual("ask", connection["state"])
        self.assertIn("different database name", connection["reason"])
        self.assertIn("a.php:1", connection["reason"])
        self.assertEqual("app", connection["values"]["user"])
        self.assertNotIn("name", connection["values"])

    def test_leftover_example_that_few_pages_include(self):
        demo = CONNECT.replace(b"'shop'", b"'demo'")
        pages = {f"p{number}.php": b"<?php include('inc/db.php');" for number in range(3)}
        connection = self.connection({"inc/db.php": CONNECT, "demo.php": demo, **pages})
        self.assert_resolved(connection, name="shop")
        self.assertIn("Not used: demo.php", connection["reason"])
        two = self.connection({"inc/db.php": CONNECT, "demo.php": demo, "a.php": b"<?php include('inc/db.php');",
                               "b.php": b"<?php include('demo.php');"})
        self.assertEqual("ask", two["state"])

    def test_constructor_replaces_the_default_of_a_property(self):
        db = (b"<?php class Db { private string $dsn = ''; private string $user = '';\n"
              b"function __construct(string $h, string $n, string $u) { $this->dsn = \"mysql:host={$h};dbname={$n}\";"
              b" $this->user = $u; }\nfunction open() { return new PDO($this->dsn, $this->user, '%s'); } }" % SECRET.encode())
        connection = self.connection({"Db.php": db, "a.php": b"<?php $d = new Db('localhost', 'shop', 'app');"})
        self.assert_resolved(connection, host="localhost", user="app", name="shop")

    def test_sample_of_the_file_that_the_installer_writes(self):
        sample = b"<?php define('H', 'localhost'); define('U', 'your_user'); define('N', 'your_db');"
        files = {"index.php": PAGE + b" include 'inc/config.php'; mysqli_connect(H, U, '', N);",
                 "inc/config-sample.php": sample, "install/run.php": b"<?php mysqli_connect($_POST['h'], $_POST['u']);",
                 "shop.sql": b"CREATE TABLE a (id int);"}
        app = detect(files)["app"]
        self.assertEqual({"from": "inc/config-sample.php", "to": "inc/config.php"}, app["config_copy"])
        self.assert_resolved(app["connection"], user="your_user", name="your_db")
        without = {name: data for name, data in files.items() if name != "shop.sql"}
        for other in (without, {**files, "inc/config.php": b"<?php define('H', $_ENV['x']);"}):
            self.assertNotIn("config_copy", detect(other)["app"])

    def test_php_version_that_composer_needs(self):
        check = b"<?php if (!(PHP_VERSION_ID >= 80401)) { exit; }"
        self.assertEqual("8.4", detect({"index.php": PAGE, "vendor/composer/platform_check.php": check})["app"]["php_minimum"])
        self.assertNotIn("php_minimum", detect({"index.php": PAGE})["app"])

    def test_constants_in_different_files(self):
        one = b"<?php define('N','a'); mysqli_connect('localhost','u','',N);"
        connection = self.connection({"a.php": one, "b.php": one.replace(b"'a'", b"'b'")})
        self.assertEqual("ask", connection["state"])
        self.assertIn("different", connection["reason"])

    def test_getenv(self):
        code = (b"<?php mysqli_connect(getenv('DB_HOST') ?: 'db', getenv('DB_USER'), getenv('DB_PASS'),\n"
                b" getenv('DB_NAME') ?? 'shop');")
        connection = self.connection({"db.php": code})
        self.assert_resolved(connection, host="db", name="shop")
        self.assertEqual({"DB_USER": "user", "DB_PASS": "password"}, connection["env"])
        self.assertNotIn("user", connection["values"])

    def test_getenv_variable_with_fallback(self):
        code = b"<?php $h = getenv('DB_HOST') ?: 'localhost'; mysqli_connect($h, 'u', '', 'shop');"
        connection = self.connection({"db.php": code})
        self.assert_resolved(connection, host="localhost")
        self.assertEqual({}, connection["env"])

    def test_class_property_and_constant(self):
        code = (b"<?php class Db { const USER = 'app'; private $host = 'localhost'; private $pass = '%s';\n"
                b" function open() { return new mysqli($this->host, self::USER, $this->pass, 'shop'); } }"
                % SECRET.encode())
        self.assert_resolved(self.connection({"Db.php": code}), user="app", password=SECRET)

    def test_parameters_from_callers(self):
        code = b"<?php function open($name) { mysqli_connect('localhost', 'u', '', $name); }"
        self.assert_resolved(self.connection({"db.php": code, "x.php": b"<?php open('shop');"}), name="shop")

    def test_variable_from_another_file(self):
        config = b"<?php $host = 'localhost'; $user = 'app'; $pass = '%s'; $db = 'shop';" % SECRET.encode()
        code = b"<?php include 'config.php'; mysqli_connect($host, $user, $pass, $db);"
        self.assert_resolved(self.connection({"config.php": config, "db.php": code}), host="localhost",
                             password=SECRET, name="shop")
        connection = self.connection({"config.php": config, "other.php": b"<?php $host = 'x';", "db.php": code})
        self.assertEqual("ask", connection["state"])
        self.assertIn("database host at db.php:1", connection["reason"])

    def test_unknown_field(self):
        code = b"<?php mysqli_connect('localhost', 'u', '%s', $argv[1]);" % SECRET.encode()
        connection = self.connection({"db.php": code})
        self.assertEqual("ask", connection["state"])
        self.assertIn("name", connection["reason"])
        self.assertEqual("localhost", connection["values"]["host"])

    def test_select_db_and_real_connect(self):
        code = b"<?php $c = mysqli_init(); mysqli_real_connect($c, 'localhost', 'u', ''); mysqli_select_db($c, 'shop');"
        self.assert_resolved(self.connection({"db.php": code}), name="shop", port=3306)
        method = b"<?php $c = mysqli_init(); $c->real_connect('localhost', 'u', '', 'shop', 3307);"
        self.assert_resolved(self.connection({"db.php": method}), port=3307)

    def test_method_of_another_object_is_not_a_connection_call(self):
        code = b"<?php new PDO('mysql:host=localhost;dbname=shop', 'app', ''); $menu->select_db('other');"
        self.assert_resolved(self.connection({"db.php": code}), name="shop")

    def test_pdo_data_source(self):
        code = (b"<?php $h = '127.0.0.1'; $p = '%s';\n"
                b"new PDO(\"mysql:host=$h;port=3307;dbname=shop;charset=utf8\", 'app', $p);" % SECRET.encode())
        self.assert_resolved(self.connection({"db.php": code}), host="127.0.0.1", port=3307, name="shop")
        env = b"<?php new PDO('mysql:host=' . getenv('H') . ';dbname=shop', 'app', '');"
        connection = self.connection({"db.php": env})
        self.assert_resolved(connection, name="shop")
        self.assertEqual({"H": "host"}, connection["env"])

    def test_second_pdo_driver_has_no_effect_on_the_settings(self):
        code = b"<?php new PDO('sqlite:/tmp/cache.db'); new PDO('mysql:host=127.0.0.1;dbname=shop', 'app', '');"
        self.assert_resolved(self.connection({"db.php": code}), name="shop")

    def test_long_data_source_concatenation(self):
        code = b"<?php new PDO('mysql:host=' . $a . $b . $c . $d . $e . $f);"
        result = detect({"index.php": PAGE, "db.php": code})
        self.assertEqual("pdo_mysql", result["app"]["api"])

    def test_unread_pdo_driver(self):
        result = detect({"index.php": PAGE, "db.php": b"<?php new PDO($argv[1]);"})
        self.assertEqual(("standalone", None), (result["type"], result["app"]["api"]))
        self.assertIn("could not be read", result["reason"])
        self.assertEqual("ask", result["app"]["connection"]["state"])

    def test_settings_the_sandbox_cannot_supply(self):
        connection = self.connection({"db.php": CONNECT.replace(b"'localhost'", b"'10.0.0.5'")})
        self.assertEqual("ask", connection["state"])
        self.assertIn("IP address", connection["reason"])

    def test_use_without_a_connection_call(self):
        connection = self.connection({"db.php": b"<?php mysqli_query($c, 'x');"})
        self.assertEqual("ask", connection["state"])


DB = (b"<?php class Db { public function __construct($h, $u, $p, $n) {"
      b" $this->con = mysqli_connect($h, $u, $p, $n); } }")
STORED = (b"<?php class Db { private $host; private $name; function __construct($h, $n = 'shop') {"
          b" $this->host = $h; $this->name = $n; }\n"
          b" function open() { return mysqli_connect($this->host, 'u', '', $this->name); } }")
USE_CONFIG = b"<?php include 'c.php'; mysqli_connect($config['host'], 'u', '', 'shop');"


class ArgumentTests(unittest.TestCase):
    connection = ConnectionTests.connection
    assert_no_secret = ConnectionTests.assert_no_secret
    assert_resolved = ConnectionTests.assert_resolved

    def assert_ask(self, files):
        connection = self.connection(files)
        self.assertEqual("ask", connection["state"], (files, connection["values"]))

    def test_constructor_arguments(self):
        new = b"<?php $d = new Db('localhost', 'root', '%s', 'shop');" % SECRET.encode()
        self.assert_resolved(self.connection({"Db.php": DB, "a.php": new, "b.php": new}), host="localhost",
                             user="root", password=SECRET, name="shop")
        self.assert_resolved(self.connection({"Db.php": DB, "a.php": b"<?php new \\Db('db', 'u', '', 'x');"}),
                             host="db")

    def test_constructor_arguments_that_differ(self):
        one = b"<?php new Db('localhost', 'u', '', 'shop');"
        self.assert_ask({"Db.php": DB, "a.php": one, "b.php": one.replace(b"'shop'", b"'other'")})
        self.assert_ask({"Db.php": DB, "a.php": b"<?php if ($x) { new Db('localhost','u','','a'); }"
                                              b" else { new Db('localhost','u','','b'); }"})
        self.assert_ask({"Db.php": DB, "a.php": one, "b.php": b"<?php new Db('localhost','u','', $argv[1]);"})

    def test_constructor_stores_arguments(self):
        self.assert_resolved(self.connection({"Db.php": STORED, "a.php": b"<?php new Db('localhost');"}),
                             host="localhost", name="shop")
        inside = (b"<?php class Db { function __construct($h) { $this->host = $h;"
                  b" mysqli_connect($this->host, 'u', '', 'shop'); } } new Db('db');")
        self.assert_resolved(self.connection({"Db.php": inside}), host="db")
        self.assert_ask({"Db.php": STORED, "a.php": b"<?php new Db('a'); new Db('b');"})
        self.assert_ask({"Db.php": STORED, "a.php": b"<?php new Db(find_host());"})

    def test_reassigned_constructor_parameter_keeps_the_argument(self):
        code = (b"<?php class Db { function __construct($h) { if (!$h) { $h = 'localhost'; } $this->host = $h; }\n"
                b" function open() { mysqli_connect($this->host, 'u', '', 'shop'); } }")
        self.assert_resolved(self.connection({"Db.php": code, "a.php": b"<?php new Db('db');"}), host="db")
        self.assert_ask({"Db.php": code, "a.php": b"<?php new Db('');"})  # the branch can run: two values
        unclear = code.replace(b"!$h", b"$prod")
        self.assert_ask({"Db.php": unclear, "a.php": b"<?php new Db('db');"})

    def test_promoted_parameters(self):
        code = (b"<?php class Db { function __construct(private string $host, private $name = 'shop') {}\n"
                b" function open() { mysqli_connect($this->host, 'u', '', $this->name); } }")
        self.assert_resolved(self.connection({"Db.php": code, "a.php": b"<?php new Db('db');"}), host="db",
                             name="shop")
        self.assert_ask({"Db.php": code, "a.php": b"<?php new Db('a'); new Db('b');"})
        changed = code[:-1] + b" function set($h) { $this->host = $h; } }"
        self.assert_ask({"Db.php": changed, "a.php": b"<?php new Db('db');"})

    def test_inherited_constructor(self):
        files = {"base.php": DB, "app.php": b"<?php class App extends Db {}",
                 "a.php": b"<?php new App('localhost', 'u', '', 'shop');"}
        self.assert_resolved(self.connection(files), name="shop")
        self.assert_ask({**files, "b.php": b"<?php new Db('localhost', 'u', '', 'other');"})
        parent = {"base.php": DB, "app.php": b"<?php class App extends Db { function __construct($n) {"
                                             b" parent::__construct('localhost', 'u', '', $n); } }",
                  "a.php": b"<?php new App('shop');"}
        self.assert_resolved(self.connection(parent), name="shop")
        child = {"base.php": b"<?php class Base { function __construct($h) { $this->host = $h; } }",
                 "db.php": b"<?php class Db extends Base { function open() {"
                           b" mysqli_connect($this->host, 'u', '', 'shop'); } }",
                 "a.php": b"<?php new Db('db');"}
        self.assert_resolved(self.connection(child), host="db")

    def test_named_and_omitted_arguments(self):
        code = (b"<?php class Db { function __construct($host = 'localhost', $name = 'shop', $port = 3306) {"
                b" mysqli_connect($host, 'u', '', $name, $port); } }")
        self.assert_resolved(self.connection({"Db.php": code, "a.php": b"<?php new Db(port: 3307, host: 'db');"}),
                             host="db", name="shop", port=3307)
        self.assert_resolved(self.connection({"Db.php": code, "a.php": b"<?php new Db();"}), host="localhost")

    def test_constants_and_variables_from_another_file(self):
        config = b"<?php define('H', 'localhost'); $user = 'app';"
        files = {"config.php": config, "Db.php": DB, "a.php": b"<?php new Db(H, $user, '', 'shop');"}
        self.assert_resolved(self.connection(files), host="localhost", user="app")

    def test_variable_replaced_in_a_branch(self):
        config = b"<?php $host = 'localhost'; if ($prod) { $host = 'db.example'; }"
        self.assert_ask({"config.php": config, "Db.php": DB, "a.php": b"<?php new Db($host, 'u', '', 'shop');"})
        use = b"<?php mysqli_connect($host, 'u', '', 'shop');"
        request = b"<?php if ($prod) { $host = $_GET['h']; }"
        self.assert_ask({"config.php": b"<?php $host = 'localhost'; " + request[6:], "a.php": use})
        # Another file: an unreadable branch value is ignored, a readable one counts.
        config = b"<?php $host = 'localhost';"
        self.assert_resolved(self.connection({"config.php": config, "page.php": request, "a.php": use}))
        self.assert_ask({"config.php": config, "local.php": b"<?php if ($prod) { $host = 'live'; }", "a.php": use})

    def test_property_written_from_outside(self):
        use = b"<?php $d = new Db('db'); $d->h = 'live';"
        for code in (b"class Db { public $h; function __construct($h) { $this->h = $h; }",
                     b"class Db { function __construct($h) { $this->h = $h; }",
                     b"class Db { function __construct(public $h) {}"):
            db = b"<?php " + code + b" function open() { mysqli_connect($this->h, 'u', '', 'shop'); } }"
            self.assert_ask({"Db.php": db, "a.php": b"<?php new Db('db');", "b.php": b"<?php $d->h = 'live';"})
            self.assert_ask({"Db.php": db, "a.php": use})
        for visibility in (b"private", b"protected"):
            db = (b"<?php class Db { " + visibility + b" $h; function __construct($h) { $this->h = $h; }"
                  b" function open() { mysqli_connect($this->h, 'u', '', 'shop'); } }")
            self.assert_resolved(self.connection({"Db.php": db, "a.php": use}), host="db")

    def test_spread_arguments(self):
        code = (b"<?php class Db { function __construct($n = 'shop') {"
                b" mysqli_connect('localhost', 'u', '', $n); } }")
        self.assert_ask({"Db.php": code, "a.php": b"<?php new Db(...$args);"})
        function = b"<?php function open($n = 'shop') { mysqli_connect('localhost', 'u', '', $n); } open(...$args);"
        self.assert_ask({"db.php": function})

    def test_dynamic_class_name_with_arguments(self):
        code = DB + b" new Db('localhost', 'u', '', 'shop');"
        self.assert_ask({"Db.php": code, "a.php": b"<?php $c = 'Db'; new $c('a', 'b', 'c', 'd');"})

    def test_two_classes_with_one_name(self):
        code = (b"<?php namespace A; class Db { function __construct($n = 'shop') {"
                b" mysqli_connect('localhost', 'u', '', $n); } }")
        self.assert_ask({"a.php": code, "b.php": code.replace(b"namespace A", b"namespace B"),
                         "c.php": b"<?php new Db('other');"})

    def test_more_call_sites_than_the_limit(self):
        calls = b"<?php " + b"new Db('localhost','u','','shop');" * 24
        self.assert_resolved(self.connection({"Db.php": DB, "a.php": calls}))
        self.assert_ask({"Db.php": DB, "a.php": calls + b"new Db('localhost','u','','other');"})

    def test_call_chain_deeper_than_the_limit(self):
        code = (b"<?php function d($n) { mysqli_connect('localhost', 'u', '', $n); }\n"
                b"function c($n) { d($n); } function b($n) { c($n); } function a($n = 'shop') { b($n); }\n"
                b"function z($n) { a($n); } z('other');")
        self.assert_ask({"db.php": code})

    def test_factory_function_in_another_file(self):
        files = {"Db.php": DB, "f.php": b"<?php function make($n = 'shop') { return new Db('localhost','u','',$n); }",
                 "a.php": b"<?php make('other');"}
        self.assert_resolved(self.connection(files), name="other")

    def test_pdo_data_source_from_arguments(self):
        code = (b"<?php class Db { function __construct($h, $n) { $this->host = $h;\n"
                b" new PDO(\"mysql:host={$this->host};dbname=$n\", 'u', ''); } }")
        self.assert_resolved(self.connection({"Db.php": code, "a.php": b"<?php new Db('db', 'shop');"}),
                             host="db", name="shop")


class ElementTests(unittest.TestCase):
    connection = ConnectionTests.connection
    assert_no_secret = ConnectionTests.assert_no_secret
    assert_resolved = ConnectionTests.assert_resolved
    assert_ask = ArgumentTests.assert_ask

    def test_same_file_and_included_file(self):
        same = (b"<?php $config['host'] = 'db'; $config['pass'] = '%s';"
                b" mysqli_connect($config['host'], 'u', $config['pass'], 'shop');" % SECRET.encode())
        self.assert_resolved(self.connection({"db.php": same}), host="db", password=SECRET)
        config = {"c.php": b"<?php $config['host'] = 'db';"}
        self.assert_resolved(self.connection({**config, "db.php": USE_CONFIG}), host="db")
        inside = b"<?php function open() { global $config; mysqli_connect($config['host'], 'u', '', 'shop'); }"
        self.assert_resolved(self.connection({**config, "db.php": inside}), host="db")
        args = {**config, "Db.php": DB, "a.php": b"<?php new Db($config['host'], 'u', '', 'shop');"}
        self.assert_resolved(self.connection(args), host="db")

    def test_nested(self):
        code = (b"<?php $db['default']['hostname'] = 'db'; $db['other'] = array('hostname' => 'x');\n"
                b"mysqli_connect($db['default']['hostname'], 'u', '', 'shop');")
        self.assert_resolved(self.connection({"db.php": code}), host="db")
        parent = (b"<?php $db['default'] = array('hostname' => 'db');"
                  b" mysqli_connect($db['default']['hostname'], 'u', '', 'shop');")
        self.assert_resolved(self.connection({"db.php": parent}), host="db")

    def test_literal_and_element(self):
        for first, state in ((b"array('host' => 'db')", "resolved"), (b"array()", "resolved"),
                             (b"array('host' => 'other')", "ask"), (b"load()", "ask")):
            config = b"<?php $config = " + first + b"; $config['host'] = 'db';"
            connection = self.connection({"c.php": config, "db.php": USE_CONFIG})
            self.assertEqual(state, connection["state"], first)

    def test_values_that_differ_or_are_unclear(self):
        for config in (
                b"$config['host'] = 'a'; $config['host'] = 'b';",
                b"if ($dev) { $config['host'] = 'a'; } else { $config['host'] = 'b'; }",
                b"$config['host'] = 'a'; $config[$k] = 'b';",
                b"$config['host'] = 'a'; $config['host'] .= 'b';",
                b"$config['host'] = 'a'; $config['host'] = &$x;",
                b"$config['host'] = find();",
                b"$config['host'] = 'a'; function f() { global $config; $config['host'] = 'b'; }",
                b"$config['host'] = 'a'; $GLOBALS['config']['host'] = 'b';",
        ):
            self.assert_ask({"c.php": b"<?php " + config, "db.php": USE_CONFIG})
        self.assert_ask({"c.php": b"<?php $config['host'] = 'a';", "d.php": b"<?php $config['host'] = 'b';",
                         "db.php": USE_CONFIG})

    def test_local_array_of_another_function_has_no_effect(self):
        other = b"<?php function f() { $config['host'] = 'b'; }"
        files = {"c.php": b"<?php $config['host'] = 'db';", "o.php": other, "db.php": USE_CONFIG}
        self.assert_resolved(self.connection(files), host="db")
        self.assert_ask({"o.php": other, "db.php": USE_CONFIG})

    def test_array_changed_in_place(self):
        config = b"<?php $config['host'] = 'db';"
        change = {"w.php": b"<?php function load(&$c) { $c['host'] = 'live'; }"}
        for code in (b"foreach ($config as &$v) { $v = getenv('X'); }",
                     b"foreach ($config as $k => &$v) {}",
                     b"[$config['host']] = other();",
                     b"list($config['host']) = other();",
                     b"unset($config['host']);",
                     b"load($config);"):
            self.assert_ask({**change, "c.php": config + code, "db.php": USE_CONFIG})
        for code in (b"foreach ($config as $v) {}", b"unset($config['other']);", b"keep($config);"):
            self.assert_resolved(self.connection({"c.php": config + code, "db.php": USE_CONFIG}), host="db")

    def test_whole_array_with_element_assignments(self):
        code = (b"<?php class Db { function __construct($c) { mysqli_connect($c['host'], 'u', '', 'shop'); } }\n"
                b"$config = []; $config['host'] = 'db'; new Db($config);")
        self.assert_ask({"db.php": code})

    def test_elements_of_a_property(self):
        code = (b"<?php class Db { private $c = []; function __construct($h) { $this->c['host'] = $h; }\n"
                b" function open() { mysqli_connect($this->c['host'], 'u', '', 'shop'); } } new Db('db');")
        self.assert_ask({"db.php": code})

    def test_hostile_assignment_search_stays_fast(self):
        started = time.monotonic()
        self.connection({"db.php": CONNECT + b" $a = 1;", "x.php": b"<?php //" + b"$a[" * 150000})
        self.assertLess(time.monotonic() - started, 10)


class SqlTests(unittest.TestCase):
    CODE = b"<?php $a = 'SELECT * FROM users'; $b = \"INSERT INTO `orders` VALUES (1)\";"
    DUMP = (b"-- phpMyAdmin SQL Dump\n-- Server version: 10.4.32-MariaDB\n-- PHP Version: 8.2.12\n"
            b"CREATE TABLE `users` (id int);\nCREATE TABLE IF NOT EXISTS `db`.`orders` (id int);\n")

    def sql(self, files):
        return detect({"index.php": PAGE, "q.php": self.CODE, **files})["app"]["sql"]

    def test_one_file_with_header(self):
        sql = self.sql({"sql/shop.sql": self.DUMP})
        self.assertEqual(("found", "sql/shop.sql"), (sql["state"], sql["file"]))
        best = sql["candidates"][0]
        self.assertEqual((2, 2, "10.4.32-MariaDB", "8.2"),
                         (best["tables"], best["matched"], best["server"], best["php"]))
        self.assertTrue(best["sql_mode"].startswith("STRICT_TRANS_TABLES"))

    def test_library_file_is_ignored(self):
        sql = self.sql({"assets/plugins/x/data.sql": self.DUMP, "shop.sql": self.DUMP})
        self.assertEqual(["shop.sql"], [item["path"] for item in sql["candidates"]])

    def test_best_match_wins(self):
        sql = self.sql({"a.sql": b"CREATE TABLE zzz (id int);", "b.sql": self.DUMP})
        self.assertEqual("b.sql", sql["file"])

    def test_two_exports_of_one_database(self):
        def dump(date, more=b""):
            return b"-- Generation Time: %s\n" % date + self.DUMP + more
        old, new = dump(b"Sep 01, 2023 at 01:51 PM"), dump(b"Nov 11, 2024 at 06:33 AM")
        self.assertEqual("b/shop.sql", self.sql({"a/shop.sql": old, "b/shop.sql": new})["file"])
        larger = dump(b"Sep 01, 2023 at 01:51 PM", b"CREATE TABLE extra (id int);")
        self.assertEqual("a/shop.sql", self.sql({"a/shop.sql": larger, "b/shop.sql": new})["file"])
        self.assertEqual("ask", self.sql({"a/shop.sql": old, "b/other.sql": new})["state"])

    def test_equal_files_ask(self):
        sql = self.sql({"a.sql": self.DUMP, "b.sql": self.DUMP})
        self.assertEqual(("ask", None), (sql["state"], sql["file"]))

    def test_none(self):
        self.assertEqual("none", self.sql({})["state"])
        sql = self.sql({"a.sql": b"INSERT INTO users VALUES (1);"})
        self.assertEqual("none", sql["state"])
        self.assertIn("creates tables", sql["reason"])

    def test_comments_and_strings_create_no_table(self):
        text = (b"-- CREATE TABLE a (x int);\n/* CREATE TABLE b (x int); */\n# CREATE TABLE c (x int);\n"
                b"INSERT INTO t VALUES ('it''s \\' CREATE TABLE d (x int)');\nCREATE TABLE `e#` (x int);")
        self.assertEqual(1, self.sql({"a.sql": text})["candidates"][0]["tables"])

    def test_unclosed_comments_and_strings_stay_fast(self):
        started = time.monotonic()
        for unit in ("/* ", "'\\", '"\\', "`\n'"):
            for end in ("", "'", "\\"):
                project_type.SQL_COMMENT_OR_STRING.sub(" ", unit * 40000 + end)
        self.assertLess(time.monotonic() - started, 5)

    def test_mysqldump_header(self):
        for head, server in ((b"-- MySQL dump 10.13  Distrib 8.0.36, for Linux", "8.0.36"),
                             (b"-- MariaDB dump 10.19  Distrib 10.6.1, for Linux", "10.6.1-MariaDB"),
                             (b"-- MySQL dump 10.13  Distrib 8.0.36\n-- Server version\t5.7.44-log", "5.7.44-log")):
            sql = self.sql({"a.sql": head + b"\nCREATE TABLE users (id int);"})
            self.assertEqual(server, sql["candidates"][0]["server"])
            self.assertIsNone(sql["candidates"][0]["php"])


class WebRootTests(unittest.TestCase):
    def app(self, files):
        return detect(files)["app"]

    def test_shallowest_index_and_url_folder(self):
        app = self.app({"p/shop/index.php": PAGE, "p/shop/admin/index.php": PAGE,
                        "p/Read me.txt": b"Open http://localhost/shop", "p/vendor/index.php": PAGE})
        self.assertEqual(("p/shop", "shop", False), (app["web_root"], app["url_path"], app["siblings"]))

    def test_absolute_path_in_html(self):
        app = self.app({"shop/index.php": PAGE + b" ?><a href=\"/shop/a.php\">a</a>"})
        self.assertEqual("shop", app["url_path"])
        self.assertEqual("", self.app({"shop/index.php": PAGE + b" ?><a href=\"x/shop/a.php\">a</a>"})["url_path"])

    def test_tie_takes_the_folder_with_more_pages(self):
        app = self.app({"a/index.php": PAGE, "b/index.php": PAGE, "b/x.php": PAGE})
        self.assertEqual("b", app["web_root"])

    def test_without_index(self):
        self.assertEqual("x", self.app({"x/y/a.php": PAGE, "x/b.php": PAGE})["web_root"])

    def test_siblings(self):
        page = b"<?php require __DIR__ . '/../inc/db.php'; echo $_GET['q'];"
        app = self.app({"p/public/index.php": page, "p/inc/db.php": b"<?php"})
        self.assertTrue(app["siblings"])
        inside = self.app({"p/public/index.php": PAGE, "p/public/a/b.php": b"<?php include '../x.php';",
                           "p/inc/db.php": b"<?php"})
        self.assertFalse(inside["siblings"])
        self.assertFalse(self.app({"p/shop/index.php": page, "p/inc/db.php": b"<?php"})["siblings"])


class VersionTests(unittest.TestCase):
    def test_sql_mode(self):
        self.assertIn("ONLY_FULL_GROUP_BY", default_sql_mode("8.0.36"))
        self.assertNotIn("NO_AUTO_CREATE_USER", default_sql_mode("8.4.0"))
        self.assertIn("NO_AUTO_CREATE_USER", default_sql_mode("5.7.44"))
        self.assertEqual("NO_ENGINE_SUBSTITUTION", default_sql_mode("5.6.1"))
        self.assertEqual("", default_sql_mode("5.5.62"))
        self.assertTrue(default_sql_mode("5.5.5-10.4.32-MariaDB").startswith("STRICT_TRANS_TABLES"))
        self.assertEqual("NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION", default_sql_mode("10.2.3-MariaDB"))
        self.assertEqual("", default_sql_mode("10.0.1-MariaDB"))
        self.assertIsNone(default_sql_mode(None))
        self.assertIsNone(default_sql_mode("unknown"))

    def test_nearest_php(self):
        self.assertEqual(["7.4", "7.4", "8.2", "8.4"],
                         [nearest_php(item) for item in ("5.6", "7.0", "8.2.12", "8.9")])
        self.assertTrue(set(map(nearest_php, ("5", "1.0", "9.0"))) <= set(PHP_CHOICES) | {None})
        self.assertIsNone(nearest_php(None))

    def test_library_folders(self):
        self.assertTrue(in_library("a/Vendor/x.php"))
        self.assertTrue(in_library("admin/assets/plugins/x/data.sql"))
        self.assertFalse(in_library("lib/includes/libs/config.php"))


if __name__ == "__main__":
    unittest.main()
