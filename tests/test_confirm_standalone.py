import hashlib
import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from codevisor.sandbox import confirm_environment as ce
from codevisor.sandbox import confirm_sandbox as cs
from codevisor.sandbox import confirm_standalone as st
from codevisor.sandbox import connect_confirm as cc
from codevisor.sandbox.confirm_protocol import validate_app, validate_start_result

RUN_ID = "a" * 32
REVISION = "shop-zip-" + "b" * 32
PASSWORD = "pa'ss\\word$1"
SQL = b"CREATE TABLE `items` (`id` int);\n"
ROOT = "Shop/public"
ENV = {"php": "8.2.1", "mariadb": "11.4.1", "php_line": "8.2",
       "images": {"app": {"tag": "app", "id": "1"}, "mariadb": {"tag": "db", "id": "2"},
                  "runner": {"tag": "rn", "id": "3"}}}


def plan(**over):
    app = {"php": "8.2", "php_source": "sql file", "web_root": ROOT, "url_path": "", "siblings": False,
           "database": {"host": "localhost", "port": 3306, "user": "shop_user", "password": PASSWORD,
                        "name": "shop$_db"},
           "env": {}, "sql_file": "Shop/sql/shop.sql", "sql_mode": "STRICT_TRANS_TABLES",
           "sql_server": "10.4.32-MariaDB"}
    database = over.pop("db", None)
    app.update(over)
    if database:
        app["database"] = dict(app["database"], **database)
    return app


def archive(files=None):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        for name, data in (files if files is not None else {ROOT + "/index.php": b"<?php echo 1;",
                                                            "Shop/sql/shop.sql": SQL}).items():
            zf.writestr(name, data)
    return out.getvalue()


def request(data, **over):
    app = over.pop("app", None) or plan()
    return dict({"run_id": RUN_ID, "revision": REVISION, "archive": "shop.zip",
                 "archive_sha256": hashlib.sha256(data).hexdigest(), "app": app}, **over)


class Docker:
    """A fake Docker CLI that answers what a successful start needs and records each call with its input."""

    def __init__(self, fail_on=None, kept=(), tables="1", log_state="1\t" + cs.DB_LOG + "\tFILE",
                 import_result=(0, b"", b"")):
        self.calls, self.fail_on, self.kept = [], fail_on, kept
        self.tables, self.log_state, self.import_result = tables, log_state, import_result

    def __call__(self, args, input=None, timeout=60):
        self.calls.append((list(args), input, timeout))
        if self.fail_on and self.fail_on(args, input):
            return 1, b"", b"boom"
        if args[0] == "ps":
            if args[3].startswith("label=codevisor.confirm.keep"):
                return 0, "".join("c%d %s\n" % (n, run) for n, run in enumerate(self.kept)).encode(), b""
            return 0, b"c1\n", b""
        if args[:2] in (["network", "ls"], ["volume", "ls"]):
            return 0, b"x1\n", b""
        if args[0] == "inspect":
            return 0, b"172.20.0.2\n", b""
        if args[0] == "port":
            return 0, b"127.0.0.1:50123\n", b""
        if args[0] == "exec":
            if "egress" in args or "-r" in args:
                return 0, json.dumps({"1.1.1.1:443": "blocked"}).encode(), b""
            if "request" in args:
                return 0, b'[{"status": 200}]', b""
            if "sh" in args and "--sandbox" in " ".join(args):
                return self.import_result
            if input and b"information_schema" in input:
                return 0, self.tables.encode() + b"\n", b""
            if input and b"@@global.general_log" in input:
                return 0, self.log_state.encode() + b"\n", b""
        return 0, b"", b""

    def args(self, *prefix):
        return [args for args, _, _ in self.calls if args[:len(prefix)] == list(prefix)]

    def removed(self):
        return [bool(self.args("rm", "-f", "-v")), bool(self.args("network", "rm")),
                bool(self.args("volume", "rm", "-f"))]


def box(docker, app=None, sql=SQL, keep=True):
    app = app or plan()
    return st.StandaloneSandbox(RUN_ID, app_image="app", db_image="db", runner_image="rn", app=app, files=b"tar",
                                sql=sql, runner=docker, sleep=lambda s: None, keep=keep)


def run_of(docker, name):
    return next(args for args in docker.args("run") if args[args.index("--name") + 1] == "cvm-aaaaaaaa-" + name)


def values(args, flag):
    return [args[index + 1] for index, item in enumerate(args) if item == flag]


class SandboxTests(unittest.TestCase):
    def test_every_container_is_confined(self):  # A-10
        docker = Docker()
        with box(docker) as live:
            opened = live.open_for_owner()
        self.assertEqual(opened, {"state": "open", "url": "http://cvm-aaaaaaaa.localhost:50123/", "logins": [],
                                  "path": ""})
        network = docker.args("network", "create")[0]
        self.assertIn("--internal", network)
        volume = docker.args("volume", "create")[0]
        self.assertEqual(volume[-1], "cvm-aaaaaaaa-sock")
        self.assertIn("type=tmpfs", volume)
        self.assertIn("codevisor.confirm.keep=1", volume)
        self.assertIn("codevisor.confirm=" + RUN_ID, volume)
        self.assertEqual(len(docker.args("run")), 4)
        for args in docker.args("run"):
            joined = " ".join(args) + " "
            for flag in ("--privileged", "--network host", "--mount ", "--volume ", "--publish", " -P "):
                self.assertNotIn(flag, joined)
            self.assertIn("--read-only", args)
            self.assertEqual(values(args, "--cap-drop"), ["ALL"])
            self.assertIn("no-new-privileges", args)
            for flag in ("--pids-limit", "--memory", "--cpus"):
                self.assertIn(flag, args)
        for name in ("db", "web"):
            for mount in values(run_of(docker, name), "-v"):
                self.assertTrue(mount.startswith("cvm-aaaaaaaa-sock:/run/mysqld"), mount)
            self.assertNotIn("-p", run_of(docker, name))
        self.assertEqual(values(run_of(docker, "web"), "-v"), ["cvm-aaaaaaaa-sock:/run/mysqld:ro"])
        self.assertEqual(values(run_of(docker, "web"), "--network"), ["container:cvm-aaaaaaaa-db"])
        self.assertNotIn("--network-alias", run_of(docker, "web"))
        self.assertEqual(values(run_of(docker, "web"), "--memory"), ["1g"])
        self.assertEqual(values(run_of(docker, "web"), "--cap-add"), list(st.WEB_CAPS))
        self.assertEqual(sorted(values(run_of(docker, "db"), "--network-alias")), ["db", "wp"])
        self.assertIn("--local-infile=0", run_of(docker, "db"))
        self.assertIn("--secure-file-priv=/var/lib/mysql-files", run_of(docker, "db"))
        self.assertIn("--sql-mode=STRICT_TRANS_TABLES", run_of(docker, "db"))
        self.assertEqual(values(run_of(docker, "relay"), "-p"), ["127.0.0.1::8081"])
        self.assertNotIn("-v", run_of(docker, "relay"))
        self.assertEqual(docker.args("inspect")[0][-1], "cvm-aaaaaaaa-db")
        self.assertEqual(docker.args("rm"), [])  # kept open

    def test_order_of_the_setup(self):
        docker = Docker()
        with box(docker):
            pass
        steps = []
        for args, data, _ in docker.calls:
            if args[0] == "run":
                steps.append(args[args.index("--name") + 1].rsplit("-", 1)[1])
            elif data and b"CREATE DATABASE" in data:
                steps.append("database")
            elif "--sandbox" in " ".join(args):
                steps.append("import")
            elif data and b"ALTER USER" in data:
                steps.append("account")
            elif "tar" in args:
                steps.append("unpack")
            elif "egress" in args:
                steps.append("egress")
        self.assertEqual(steps, ["db", "web", "runner", "database", "import", "account", "unpack", "egress"])

    def test_host_port_env_and_path(self):
        docker = Docker()
        app = plan(db={"host": "mysql.local", "port": 3307}, env={"DB_HOST": "host", "DB_PASS": "password"},
                   sql_mode=None, url_path="shop")
        with box(docker, app) as live:
            self.assertEqual(live.open_for_owner()["path"], "shop/")
        self.assertIn("--port=3307", run_of(docker, "db"))
        self.assertIn("-P3307", [item for args in docker.args("exec") for item in args])
        self.assertEqual(values(run_of(docker, "db"), "--add-host"), ["mysql.local:127.0.0.1"])
        self.assertFalse([item for item in run_of(docker, "db") if item.startswith("--sql-mode")])
        self.assertEqual(values(run_of(docker, "web"), "-e"), ["DB_HOST=mysql.local", "DB_PASS=" + PASSWORD])
        for host in ("localhost", "127.0.0.1"):
            docker = Docker()
            with box(docker, plan(db={"host": host})):
                pass
            self.assertNotIn("--add-host", run_of(docker, "db"))
            self.assertFalse([item for item in run_of(docker, "db") if item.startswith("--port")])

    def test_import_client_cannot_leave_the_database_container(self):  # A-8
        docker = Docker()
        with box(docker):
            pass
        args, data, timeout = next(call for call in docker.calls if "--sandbox" in " ".join(call[0]))
        script = args[args.index("-c") + 1]
        for flag in ("--batch", "--binary-mode", "--sandbox", "--local-infile=0", 'timeout -k 5 "$limit"',
                     ">/dev/null", "head -c 2000"):
            self.assertIn(flag, script)
        self.assertNotIn("--force", script)
        self.assertEqual(args[:2], ["exec", "-i"])
        self.assertEqual(values(args, "-u"), ["mysql"])
        self.assertIn("cvm-aaaaaaaa-db", args)
        self.assertIn(str(st.IMPORT_SECONDS), args)
        self.assertIn("--database=shop$_db", args)
        self.assertEqual(data, SQL)
        self.assertGreater(timeout, st.IMPORT_SECONDS)

    def test_import_errors_stop_the_start(self):  # A-8
        for result, words in (((1, b"", b"ERROR 1064 (42000) at line 3: syntax " + PASSWORD.encode()), "line 3"),
                              ((124, b"", b""), "longer than 120 seconds")):
            docker = Docker(import_result=result)
            sandbox = box(docker)
            with self.assertRaises(cs.SandboxError) as caught:
                with sandbox:
                    pass
            self.assertEqual(caught.exception.reason, "sql_import_failed")
            self.assertIn(words, str(caught.exception))
            self.assertNotIn(PASSWORD, str(caught.exception) + sandbox.setup_log())
            self.assertEqual(docker.removed(), [True] * 3)
            self.assertFalse([data for _, data, _ in docker.calls if data and b"ALTER USER" in data])

    def test_size_limit(self):  # A-8
        docker = Docker()
        with self.assertRaises(cs.SandboxError) as caught:
            box(docker, sql=b"x" * (st.MAX_SQL + 1))
        self.assertEqual(caught.exception.reason, "sql_import_failed")
        self.assertEqual(docker.calls, [])
        box(docker, sql=b"x" * st.MAX_SQL)

    def test_tables_and_query_log_are_checked_after_the_import(self):
        with self.assertRaises(cs.SandboxError) as caught:
            with box(Docker(tables="0")):
                pass
        self.assertEqual(caught.exception.reason, "sql_import_failed")
        self.assertIn("another database", str(caught.exception))
        with box(Docker(tables="0"), sql=b"INSERT INTO a VALUES (1);"):
            pass
        for state in ("0\t" + cs.DB_LOG + "\tFILE", "1\t/tmp/x.log\tFILE", "1\t" + cs.DB_LOG + "\tNONE"):
            with self.assertRaises(cs.SandboxError) as caught:
                with box(Docker(log_state=state)):
                    pass
            self.assertEqual(caught.exception.reason, "sandbox_failed", state)

    def test_accounts_are_quoted_and_passwords_stay_out_of_arguments(self):
        docker = Docker()
        with box(docker) as live:
            log = live.setup_log()
        sent = b"".join(data for _, data, _ in docker.calls if data and b"ALTER USER" in data).decode()
        literal = "'pa\\'ss\\\\word$1'"
        for host in ("localhost", "%"):
            self.assertIn("ALTER USER `shop_user`@`%s` IDENTIFIED BY %s;" % (host, literal), sent)
            self.assertIn("GRANT ALL PRIVILEGES ON `shop$\\_db`.* TO `shop_user`@`%s`;" % host, sent)
        self.assertTrue(sent.startswith("SET SESSION sql_log_off=1; SET SESSION sql_mode='';"))
        self.assertNotIn("*.* TO `shop_user`", sent)
        arguments = " ".join(item for args, _, _ in docker.calls for item in args)
        self.assertNotIn(PASSWORD, arguments)
        self.assertNotIn(PASSWORD, log)

    def test_root_account_and_empty_password(self):
        docker = Docker()
        with box(docker, plan(db={"user": "root", "password": ""})):
            pass
        sent = b"".join(data for _, data, _ in docker.calls if data and b"ALTER USER" in data).decode()
        for host in ("localhost", "%"):
            self.assertIn("ALTER USER `root`@`%s` IDENTIFIED BY '';" % host, sent)
            self.assertIn("GRANT ALL PRIVILEGES ON *.* TO `root`@`%s` WITH GRANT OPTION;" % host, sent)

    def test_quoting(self):
        self.assertEqual(st._identifier("a`b"), "`a``b`")
        self.assertEqual(st._string("a'b\\c"), "'a\\'b\\\\c'")
        self.assertEqual(st._string("plain$"), "'plain$'")

    def test_account_error_gives_the_code_and_not_the_message(self):
        docker = Docker()
        original = docker.__call__

        def failing(args, input=None, timeout=60):
            if input and b"ALTER USER" in input:
                return 1, b"", b"ERROR 1819 (HY000): near " + PASSWORD.encode()
            return original(args, input, timeout)
        with self.assertRaises(cs.SandboxError) as caught:
            with box(failing):
                pass
        self.assertIn("ERROR 1819", str(caught.exception))
        self.assertNotIn(PASSWORD, str(caught.exception))

    def test_without_a_database(self):
        docker = Docker()
        with box(docker, plan(database=None, sql_file=None), sql=None):
            pass
        self.assertEqual(len(docker.args("run")), 3)
        self.assertFalse([data for _, data, _ in docker.calls if data and b"CREATE" in data])
        self.assertTrue([args for args in docker.args("exec") if "tar" in args])

    def test_a_failure_in_each_step_removes_everything(self):  # A-11
        def exec_with(word):
            return lambda args, data: args[0] == "exec" and word in " ".join(args)

        def sent(word):
            return lambda args, data: args[0] == "exec" and bool(data) and word in data

        def started(name):
            return lambda args, data: args[0] == "run" and args[args.index("--name") + 1].endswith("-" + name)
        steps = {"network": lambda args, data: args[:2] == ["network", "create"],
                 "volume": lambda args, data: args[:2] == ["volume", "create"],
                 "db": started("db"), "wait": exec_with("--protocol=tcp"), "web": started("web"),
                 "runner": started("runner"), "admin": sent(b"IDENTIFIED BY"), "database": sent(b"CREATE DATABASE"),
                 "import": exec_with("--sandbox"), "tables": sent(b"information_schema"),
                 "log": sent(b"@@global"), "account": sent(b"ALTER USER"), "unpack": exec_with("tar -x"),
                 "http": exec_with("confirm_runner.py request"), "egress": exec_with("fsockopen"),
                 "address": lambda args, data: args[0] == "inspect", "relay": started("relay"),
                 "connect": lambda args, data: args[:2] == ["network", "connect"],
                 "published": lambda args, data: args[0] == "port", "probe": exec_with("getresponse")}
        for name, fail in steps.items():
            docker = Docker(fail_on=fail)
            clock = iter(range(0, 100000, 10))
            original = st.time.monotonic
            cs.time.monotonic = lambda: next(clock)
            try:
                with self.assertRaises(cs.SandboxError, msg=name):
                    with box(docker) as live:
                        live.open_for_owner()
            finally:
                cs.time.monotonic = original
            self.assertTrue(any(fail(args, data) for args, data, _ in docker.calls), name)
            self.assertEqual(docker.removed(), [True] * 3, name)


class SiteFilesTests(unittest.TestCase):
    def files(self, members, **over):
        with tarfile.open(fileobj=io.BytesIO(st.site_files(members, plan(**over)))) as tar:
            entries = {}
            for info in tar.getmembers():
                self.assertTrue(info.isreg())
                self.assertIn(info.mode, (0o644, 0o755))
                entries[info.name] = tar.extractfile(info).read()
            return entries

    MEMBERS = {ROOT + "/index.php": b"a\r\n\x00", ROOT + "/in/x y.php": b"b", "Shop/inc/db.php": b"c",
               "Shop/html/no.php": b"d", "Other/o.php": b"e", "__MACOSX/Shop/public/._i": b"f",
               "Shop/publicity.txt": b"g", ROOT + "/unread.bin": None}

    def test_web_root_only(self):
        self.assertEqual(self.files(self.MEMBERS), {"html/index.php": b"a\r\n\x00", "html/in/x y.php": b"b"})

    def test_url_path_and_siblings(self):
        self.assertEqual(sorted(self.files(self.MEMBERS, url_path="shop", siblings=True)),
                         ["html/shop/in/x y.php", "html/shop/index.php", "inc/db.php", "publicity.txt"])

    def test_archive_without_a_web_root_folder(self):
        self.assertEqual(sorted(self.files({"index.php": b"1", "__MACOSX/a": b"2"}, web_root="", siblings=True)),
                         ["html/index.php"])

    def test_same_bytes_give_the_same_tar(self):
        self.assertEqual(st.site_files(self.MEMBERS, plan()), st.site_files(self.MEMBERS, plan()))

    def test_empty_web_root_is_refused(self):
        for members in ({"Shop/inc/db.php": b"c"}, {ROOT + "/index.php": None}):
            with self.assertRaises(cs.SandboxError) as caught:
                st.site_files(members, plan(siblings=True))
            self.assertEqual(caught.exception.reason, "unusable_archive")


class StartTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def start(self, data=None, docker=None, prepare=None, **over):
        data = archive() if data is None else data
        docker = docker or Docker()
        helper = cc.Helper(root=self.tmp.name, fetch=lambda r: data, runner=docker,
                           prepare_app=prepare or (lambda php: ENV))
        result = helper.start(request(data, **over))
        validate_start_result(result, RUN_ID)
        return result, docker

    def evidence(self, result):
        folder = Path(self.tmp.name, *result["evidence_path"].split("/"))
        return {path.relative_to(folder).as_posix(): path.read_text() for path in folder.rglob("*") if path.is_file()}

    def test_open_with_evidence_and_no_password(self):
        self.assertIsNone(validate_app(plan()))
        result, docker = self.start()
        self.assertEqual((result["state"], result["reason"]), ("open", None), result["detail"])
        self.assertEqual(result["sandbox"]["path"], "")
        self.assertEqual(result["sandbox"]["logins"], [])
        self.assertEqual(result["environment"], {
            "php": "8.2.1", "mariadb": "11.4.1", "php_source": "sql file", "sql_mode": "STRICT_TRANS_TABLES",
            "sql_server": "10.4.32-MariaDB", "sql_file": "Shop/sql/shop.sql", "url_path": ""})
        self.assertRegex(result["evidence_path"], r"^confirmations/%s/site/\d{8}T\d{6}Z-aaaaaaaa$" % REVISION)
        files = self.evidence(result)
        self.assertEqual(sorted(files), ["environment.json", "logs/setup.log", "summary.json"])
        record = json.loads(files["environment.json"])
        self.assertEqual(record["web_root"], ROOT)
        self.assertEqual(record["database"], {"host": "localhost", "port": 3306, "user": "shop_user",
                                              "name": "shop$_db"})
        self.assertEqual(record["images"], ENV["images"])
        self.assertIn("web", record["egress"])
        self.assertEqual(json.loads(files["summary.json"])["state"], "open")
        everything = json.dumps(result) + "".join(files.values())
        self.assertNotIn("pa'ss", everything)
        self.assertNotIn(json.dumps(PASSWORD)[1:-1], everything)

    def test_no_sql_file(self):
        result, _ = self.start(app=plan(sql_file=None))
        self.assertEqual(result["state"], "open", result["detail"])

    def test_single_php_file(self):
        data = b"<?php echo 1;"
        app = plan(web_root="", database=None, sql_file=None)
        docker = Docker()
        helper = cc.Helper(root=self.tmp.name, fetch=lambda r: data, runner=docker, prepare_app=lambda php: ENV)
        result = helper.start(request(data, app=app, archive="page.php"))
        self.assertEqual(result["state"], "open", result["detail"])

    def refused(self, reason, data=None, **over):
        result, docker = self.start(data, **over)
        self.assertEqual((result["state"], result["reason"]), ("failed", reason), result["detail"])
        self.assertEqual(docker.args("run") + docker.args("network", "create") + docker.args("volume", "create"), [])
        return result

    def test_unsafe_archives_are_refused_before_a_container(self):  # A-9
        def link(name):
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as zf:
                zf.writestr(ROOT + "/index.php", "x")
                info = zipfile.ZipInfo(name)
                info.external_attr = 0o120777 << 16
                zf.writestr(info, "/etc/passwd")
            return out.getvalue()
        for data in (archive({"../x.php": "x"}), archive({"/etc/x.php": "x"}), archive({"C:\\x.php": "x"}),
                     link(ROOT + "/l"), link("unwanted-link"), b"not a zip"):
            self.refused("unusable_archive", data)
        original = cc.plugin.MAX_MEMBERS
        cc.plugin.MAX_MEMBERS = 2
        try:
            self.refused("unusable_archive", archive({"a": "1", "b": "2", "c": "3"}))
        finally:
            cc.plugin.MAX_MEMBERS = original

    def test_missing_parts_of_the_upload(self):
        self.refused("unusable_archive", archive({"Shop/sql/shop.sql": SQL}))
        result = self.refused("unusable_archive", archive({ROOT + "/index.php": "x"}))
        self.assertIn("shop.sql", result["detail"])

    def test_digest_and_malformed_requests(self):
        data = archive()
        self.assertIsNone(self.refused("digest_mismatch", data, archive_sha256="0" * 64)["evidence_path"])
        self.refused("invalid_response", data, extra=1)
        result = self.refused("invalid_response", data, app=plan(db={"port": 80}))
        self.assertIn("port", result["detail"])
        helper = cc.Helper(root=self.tmp.name)
        self.assertEqual(helper.start("junk")["run_id"], "0" * 32)

    def test_too_many_sandboxes(self):
        prepared = []
        result = self.refused("too_many_sandboxes", docker=Docker(kept=["%032x" % n for n in range(1, 4)]),
                              prepare=lambda php: prepared.append(php))
        self.assertIn("End one", result["detail"])
        self.assertEqual(prepared, [])
        result, _ = self.start(docker=Docker(kept=["%032x" % n for n in range(1, 3)]))
        self.assertEqual(result["state"], "open")

    def test_image_and_docker_failures(self):
        for missing, reason in ((True, "unsupported_environment"), (False, "sandbox_failed")):
            def prepare(php):
                raise ce.BuildError("no image", missing=missing)
            self.refused(reason, prepare=prepare)
        result, docker = self.start(docker=Docker(fail_on=lambda args, data: args[0] == "run"))
        self.assertEqual((result["state"], result["reason"], result["sandbox"]), ("failed", "sandbox_failed", None))
        self.assertIsNotNone(result["evidence_path"])
        self.assertEqual(docker.removed(), [True] * 3)

        def broken(php):
            raise KeyError("x")
        self.assertEqual(self.refused("sandbox_failed", prepare=broken)["detail"], "Unexpected KeyError")

    def test_import_failure_reaches_the_result(self):
        result, _ = self.start(docker=Docker(import_result=(1, b"", b"ERROR 1064 at line 7: bad")))
        self.assertEqual((result["state"], result["reason"]), ("failed", "sql_import_failed"))
        self.assertIn("line 7", result["detail"])
        self.assertIn("line 7", result["setup_log"])

    def test_timeout(self):
        def slow(php):
            raise TimeoutError
        self.refused("timeout", prepare=slow)

    def test_open_failure_closes_the_sandbox(self):
        result, docker = self.start(docker=Docker(fail_on=lambda args, data: args[0] == "port"))
        self.assertEqual((result["state"], result["reason"]), ("failed", "sandbox_failed"))
        self.assertEqual(docker.removed(), [True] * 3)


class FixtureTests(unittest.TestCase):
    def test_fixtures_connect_to_both_host_names(self):
        folder = Path(__file__).parent / "fixtures" / "standalone"
        for name, host in (("connect-localhost", "localhost"), ("connect-loopback", "127.0.0.1")):
            self.assertIn("define('DB_HOST', '%s')" % host, (folder / name / "config.php").read_text())
            self.assertIn("$_GET", (folder / name / "index.php").read_text())
            self.assertIn("CREATE TABLE", (folder / name / "schema.sql").read_text())


if __name__ == "__main__":
    unittest.main()
