"""Disposable offline sandbox for a standalone PHP application (stdlib only, Docker CLI only).

Layout: the network, runner, relay and cleanup of confirm_sandbox.BaseSandbox. The web container (Apache and PHP)
shares the database container's network and its socket folder, a tmpfs volume, so the application's own settings
for `localhost` and `127.0.0.1` work without a change. Nothing is published and no host folder is mounted.

The application and its SQL file are untrusted. The SQL file runs only inside the offline database container, in a
client that cannot run shell commands or read files.
"""

import io
import re
import secrets
import tarfile
import time

from codevisor.sandbox.confirm_sandbox import DB_CAPS, DB_LOG, BaseSandbox, SandboxError, run_docker
from codevisor.sandbox.schema_check import SchemaCheck

APP_ROOT = "/var/www"
SOCKET_DIR = "/run/mysqld"
# The only folder where the server may read or write files for SQL (LOAD DATA, LOAD_FILE, INTO OUTFILE). Empty.
DB_FILES_DIR = "/var/lib/mysql-files"
# Each statement that the database refuses, with its connection id. The general log also has these statements, but it
# does not say that they failed.
DB_ERROR_LOG = "/var/log/cvm/sql-errors.log"
ERROR_LOG_READ = 8 * 1024 * 1024
# Apache starts as root and changes to www-data. Found on php:8.2-apache: it does not answer without either.
WEB_CAPS = ("SETUID", "SETGID")
MAX_SQL = 32 * 1024 * 1024
IMPORT_SECONDS = 120
# $1 is the time limit, the rest are client arguments. Output is dropped; only the start of the errors comes back.
IMPORT_SCRIPT = ('limit=$1; shift; timeout -k 5 "$limit" mariadb --batch --binary-mode --sandbox --local-infile=0 '
                 '--max-allowed-packet=64M "$@" >/dev/null 2>/tmp/cvm-import.err; status=$?; '
                 'head -c 2000 /tmp/cvm-import.err >&2; exit $status')
# $1 is the time limit, $2 the text of the last row, the rest are client arguments. The rows of EXPLAIN are dropped.
# Standard output is empty unless the last statement ran.
CHECK_SCRIPT = ('limit=$1; last=$2; shift 2; timeout -k 5 "$limit" mariadb --batch --skip-column-names --binary-mode '
                '--force --default-character-set=utf8mb4 --max-allowed-packet=64M "$@" '
                '>/tmp/cvm-check.out 2>/tmp/cvm-check.err; tail -n 1 /tmp/cvm-check.out | grep -Fx "$last"; '
                'grep -a "^ERROR " /tmp/cvm-check.err | head -c 2000000 >&2; '
                'rm -f /tmp/cvm-check.out /tmp/cvm-check.err')
CHECK_SECONDS = 60  # for the whole schema check
CHECK_STATEMENT_SECONDS = 2
MAX_TABLES = 1000
USES_DATABASE = re.compile(rb"^\s*USE\s+`?([\w$-]{1,64})`?\s*;", re.IGNORECASE | re.MULTILINE)
CREATES_TABLE = re.compile(rb"\bCREATE\s+(?:OR\s+REPLACE\s+)?TABLE\b", re.I)


def site_target(name, app):
    """The path below /var/www for one archive member, or None when the application does not get the file."""
    root = app["web_root"]
    if name.startswith("__MACOSX/"):
        return None
    prefix = root + "/" if root else ""
    if name.startswith(prefix):
        return "/".join(part for part in ("html", app["url_path"], name[len(prefix):]) if part)
    if app["siblings"] and root:
        parent = root.rpartition("/")[0]
        parent = parent + "/" if parent else ""
        if not name.startswith(parent):
            return None
        relative = name[len(parent):]
        first = relative.split("/")[0]
        # Files next to the web root go where `..` from the web root leads. With a URL folder that is the served
        # folder, and nothing may land in or replace the application's own folder. Without one it is above the
        # served folder, and a folder called `html` would become the served folder.
        if app["url_path"]:
            return None if first == app["url_path"] else "html/" + relative
        return None if first == "html" else relative
    return None


def site_files(members, app):
    """Tar bytes of the application that unpack at /var/www. The file contents are not changed."""
    prefix = app["web_root"] + "/" if app["web_root"] else ""
    if not any(name.startswith(prefix) and site_target(name, app) and data is not None
               for name, data in members.items()):
        raise SandboxError("The web root has no file in the upload", reason="unusable_archive")
    copy = app.get("config_copy")
    if copy and copy["to"] not in members and members.get(copy["from"]) is not None:
        members = {**members, copy["to"]: members[copy["from"]]}
    for item in app.get("setup_files", ()):  # adds a file, or replaces the one of the upload
        path, parts = item["path"], item["path"].split("/")
        if any("/".join(parts[:end]) in members for end in range(1, len(parts))) \
                or any(name.startswith(path + "/") for name in members):
            raise SandboxError("The setup file %s does not fit the folders of the upload" % path,
                               reason="unusable_archive")
        members = {**members, path: item["text"].encode("utf-8")}
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name in sorted(members):
            target, data = site_target(name, app), members[name]
            if target is None or data is None:
                continue
            info = tarfile.TarInfo(target)
            info.size, info.mode, info.mtime = len(data), 0o644, 315532800
            archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


def _string(value):
    """An SQL string literal, for a session with an empty sql_mode."""
    return "'%s'" % value.replace("\\", "\\\\").replace("'", "\\'")


def _identifier(value):
    return "`%s`" % value.replace("`", "``")


class StandaloneSandbox(BaseSandbox):
    """`app` is a start plan that passed confirm_protocol.validate_app, `files` the tar from site_files, `sql`
    the bytes of the plan's SQL file and `schema_check` the request's part that passed validate_schema_check.

    `schema` is the report of the schema check, or None when there was none."""

    web_key = "web"
    address_key = "db"  # The web container uses the database container's network.

    def __init__(self, run_id, *, app_image, db_image, runner_image, app, files, sql=None, schema_check=None,
                 runner=run_docker, max_seconds=600, sleep=time.sleep, keep=False):
        super().__init__(run_id, db_image=db_image, runner_image=runner_image, runner=runner,
                         max_seconds=max_seconds, sleep=sleep, keep=keep)
        if sql is not None and len(sql) > MAX_SQL:
            raise SandboxError("The SQL file is larger than %d MiB" % (MAX_SQL // 1024 // 1024),
                               reason="sql_import_failed")
        self.app_image, self.app, self.files, self.sql = app_image, app, files, sql
        self.schema_check, self.schema = schema_check, None
        self.socket_volume = "cvm-%s-sock" % self._tag
        # The harness's own database account: the application's account can have any password, or none.
        self._admin = "cvm_harness_" + secrets.token_hex(4)
        self._admin_password = None
        self._error_mark = None

    def _open_extra(self):
        return {"path": self.app["url_path"] + "/" if self.app["url_path"] else ""}

    def _setup(self):
        database = self.app["database"]
        self._create_network()
        self._must(["volume", "create", "--driver", "local", "--opt", "type=tmpfs", "--opt", "device=tmpfs",
                    "--opt", "o=size=8m,uid=999,gid=999,mode=0755", *self._labels(), self.socket_volume])
        self._start_database(database)
        self._wait_db(database["port"] if database else 3306)
        self._start_web(database)
        self._start_runner()
        self.log("containers started")
        if database:
            self._provision(database)
        self._unpack()
        self._wait_for(self._web_ready, "The application did not answer HTTP", seconds=60)
        self._check_egress()

    def _start_database(self, database):
        command = ["mariadbd", "--general-log=1", "--general-log-file=" + DB_LOG, "--log-output=FILE",
                   "--skip-name-resolve", "--innodb-buffer-pool-size=64M", "--max-connections=50",
                   "--local-infile=0", "--secure-file-priv=" + DB_FILES_DIR, "--max-allowed-packet=64M",
                   "--plugin-load-add=sql_errlog", "--sql-error-log=FORCE_PLUS_PERMANENT",
                   "--sql-error-log-filename=" + DB_ERROR_LOG, "--sql-error-log-size-limit=50000000",
                   "--sql-error-log-warnings=OFF", "--sql-error-log-with-db-and-thread-info=ON"]
        if self.app["sql_mode"] is not None:
            command.append("--sql-mode=" + self.app["sql_mode"])
        # "wp" is the name that the runner and the relay send their requests to.
        extra = ["--network-alias", "wp", "-v", "%s:%s" % (self.socket_volume, SOCKET_DIR),
                 "--tmpfs", "/var/lib/mysql:rw,nosuid,size=512m,uid=999,gid=999",
                 "--tmpfs", DB_FILES_DIR + ":rw,nosuid,size=4m,uid=999,gid=999",
                 "--tmpfs", "/tmp:rw,nosuid,size=64m", "--tmpfs", "/var/log/cvm:rw,nosuid,size=128m,mode=0777",
                 "-e", "MARIADB_ROOT_PASSWORD=" + self._secrets["root"], "-e", "MARIADB_AUTO_UPGRADE=0"]
        if database:
            if database["port"] != 3306:
                command.append("--port=%d" % database["port"])
            host = database["host"]
            if host != "localhost" and not host.startswith("127."):
                extra += ["--add-host", host + ":127.0.0.1"]
        self._start("db", self.db_image, "db", extra, DB_CAPS, "512m", "1", 256, command)

    def _start_web(self, database):
        env = []
        for name, field in sorted(self.app["env"].items()):
            env += ["-e", "%s=%s" % (name, database[field])]
        # -w /var/www: else Docker creates the image's work folder /var/www/html as root, and tar cannot write it.
        self._start("web", self.app_image, None, [
            "-v", "%s:%s:ro" % (self.socket_volume, SOCKET_DIR),
            "--tmpfs", APP_ROOT + ":rw,nosuid,size=768m,uid=33,gid=33,mode=0755",
            "--tmpfs", "/tmp:rw,nosuid,size=256m", "--tmpfs", "/run/apache2:rw,nosuid,size=8m",
            "--tmpfs", "/var/lock/apache2:rw,nosuid,size=4m", "-w", APP_ROOT, *env],
            WEB_CAPS, "1g", "2", 512, network="container:" + self.names["db"])

    def _wait_db(self, port):
        # Over TCP: the image's temporary setup server listens only on the socket.
        argv = ["mariadb", "--protocol=tcp", "-h127.0.0.1", "-P%d" % port, "-uroot", "-e", "select 1"]
        env = ("MYSQL_PWD=" + self._secrets["root"],)
        self._wait_for(lambda: self._exec("db", argv, env=env)[0] == 0, "MariaDB did not become ready", seconds=120)

    def _query(self, user, password, sql, failure):
        """Run the harness's own SQL through stdin. The error code only: a message can quote a password."""
        code, out, err = self._exec("db", ["mariadb", "-u" + user, "--batch", "--binary-mode", "--skip-column-names"],
                                    user="mysql", env=("MYSQL_PWD=" + password,), input=sql.encode())
        if code != 0:
            found = re.search(rb"ERROR \d+", err)
            raise SandboxError("%s (%s)" % (failure, found.group(0).decode() if found else "no error code"))
        return out.decode("utf-8", "replace").strip()

    def _provision(self, database):
        """The application's database, its SQL file and then the account that its settings expect."""
        password = self._admin_password = secrets.token_hex(16)
        # sql_log_off keeps passwords out of the query log that the owner can read.
        quiet = "SET SESSION sql_log_off=1; SET SESSION sql_mode='';\n"
        admin = "%s@'localhost'" % _identifier(self._admin)
        self._query("root", self._secrets["root"], quiet +
                    "CREATE USER %s IDENTIFIED BY %s;\nGRANT ALL PRIVILEGES ON *.* TO %s WITH GRANT OPTION;\n"
                    % (admin, _string(password), admin), "The harness account could not be created")
        name = database["name"]
        self._query(self._admin, password, "CREATE DATABASE IF NOT EXISTS %s;\n" % _identifier(name),
                    "The database could not be created")
        if self.sql is not None:
            self._import(password, database)
        statements = [quiet]
        if database["user"] == "root":
            scope, option = "*.*", " WITH GRANT OPTION"
        else:
            scope = _identifier(name.replace("_", "\\_")) + ".*"
            option = ""
        # "localhost" is the socket, "%" is TCP from 127.0.0.1.
        for host in ("localhost", "%"):
            account = "%s@%s" % (_identifier(database["user"]), _identifier(host))
            statements.append("CREATE USER IF NOT EXISTS %s;\nALTER USER %s IDENTIFIED BY %s;\n"
                              "GRANT ALL PRIVILEGES ON %s TO %s%s;\n"
                              % (account, account, _string(database["password"]), scope, account, option))
        self._query(self._admin, password, "".join(statements), "The application's account could not be created")
        self.log("database %s ready for user %s" % (name, database["user"]))
        if self.schema_check is not None:
            self._check_schema(password, name)

    def _import(self, password, database):
        # The query log is off for this session only, so it shows the application's queries and not the SQL file's.
        argv = ["sh", "-c", IMPORT_SCRIPT, "sh", str(IMPORT_SECONDS), "--user=" + self._admin,
                "--database=" + database["name"], "--init-command=SET SESSION sql_log_off=1"]
        code, _, err = self._exec("db", argv, user="mysql", env=("MYSQL_PWD=" + password,), input=self.sql,
                                  timeout=IMPORT_SECONDS + 30)
        if code != 0:
            text = err.decode("utf-8", "replace").strip()[:2000]
            if database["password"]:
                text = text.replace(database["password"], "***")
            if code in (124, 137):
                text = "it took longer than %d seconds. %s" % (IMPORT_SECONDS, text)
            self.log("SQL import failed: %s" % text)
            raise SandboxError("The SQL file did not import: %s" % text[:600], reason="sql_import_failed")
        if CREATES_TABLE.search(self.sql):
            count = self._query(self._admin, password, "SELECT COUNT(*) FROM information_schema.tables WHERE "
                                "table_schema=%s;\n" % _string(database["name"]), "The tables could not be listed")
            if count == "0":
                other = USES_DATABASE.search(self.sql)
                raise SandboxError("The SQL file made no table in the database %s. It uses %s." % (
                    database["name"], "the database %s" % other[1].decode() if other else "another database"),
                    reason="sql_import_failed")
        self._require_query_log(password, "The SQL file changed the query log settings")
        self.log("SQL file imported (%d bytes)" % len(self.sql))

    def _require_query_log(self, password, failure):
        state = self._query(self._admin, password, "SELECT @@global.general_log, @@global.general_log_file, "
                            "@@global.log_output, @@global.sql_log_off;\n", "The query log could not be checked")
        if state.split("\t") != ["1", DB_LOG, "FILE", "0"]:
            raise SandboxError(failure)

    # The schema check -------------------------------------------------------------------------------------

    def _check_schema(self, password, name):
        """Compare the application's statements with its database. Add what is missing to the application's database
        only when the owner asked for that."""
        # The application's files are not there yet, so no query of the application can be lost.
        self.schema = self._find_missing(password, name, self.schema_check)
        additions = self.schema["additions"]
        self.log("schema check: %d statements checked, %d not checked, %d additions needed%s" % (
            self.schema["checked"], self.schema["not_checked"], len(additions),
            "" if self.schema["complete"] else ". " + self.schema["reason"]))
        if self.schema_check["repair"]:
            self._repair(password, name, additions)

    def _find_missing(self, password, name, schema_check):
        """The report of the schema check, on an empty copy of the tables."""
        copy, checker, secret = "cvm_check_" + secrets.token_hex(4), "cvm_check_" + secrets.token_hex(4), \
            secrets.token_hex(16)
        started = time.monotonic()
        # The account of the check has no right to switch the log.
        self._query(self._admin, password, "SET GLOBAL general_log=0;\n", "The query log could not be stopped")
        account = "%s@'localhost'" % _identifier(checker)
        try:
            tables, views = self._copy_tables(password, name, copy)
            self._query(self._admin, password, "CREATE USER %s IDENTIFIED BY %s;\nGRANT SELECT, INSERT, UPDATE, DELETE "
                        "ON %s.* TO %s;\n" % (account, _string(secret), _identifier(copy.replace("_", "\\_")), account),
                        "The account of the schema check could not be created")
            check = SchemaCheck(
                schema_check, database=name, copy=copy, tables=tables, views=views,
                explain=lambda statements: self._explain(checker, secret, copy, statements),
                add=lambda table, column: self._add(password, copy, table, column),
                remove=lambda table, column: self._execute(password, [
                    "ALTER TABLE %s.%s DROP COLUMN %s" % (_identifier(copy), _identifier(table), _identifier(column))],
                    "The schema check could not change its copy"),
                expired=lambda: time.monotonic() - started > CHECK_SECONDS)
            report = check.run()
        except SandboxError as error:
            if error.reason == "timeout":
                raise
            # The application can start without the check, and the owner sees that the check failed.
            report = {"complete": False, "reason": ("The schema check failed: %s" % error)[:500],
                      "repaired": False, "checked": 0, "not_checked": len(schema_check["statements"]),
                      "additions": [], "problems": [], "broken": []}
        self._query(self._admin, password, "DROP USER IF EXISTS %s;\nDROP DATABASE IF EXISTS %s;\n"
                    "SET GLOBAL general_log=1;\n" % (account, _identifier(copy)), "The query log could not be started again")
        self._require_query_log(password, "The query log did not start again after the schema check")
        return report

    def _repair(self, password, name, additions):
        if not additions:
            if not self.schema["complete"]:
                raise SandboxError("The missing tables and columns are not known. " + self.schema["reason"],
                                   reason="schema_repair_failed")
            return
        try:
            self._apply(password, name, additions)
        except SandboxError as error:
            if error.reason == "timeout":
                raise
            raise SandboxError("The database could not be repaired: %s" % error, reason="schema_repair_failed")
        self.schema = dict(self.schema, repaired=True)

    def _apply(self, password, name, additions):
        for item in additions:
            self._add(password, name, item["table"], item["column"])
        for item in additions:
            self.log("schema repair: added %s %s" % (
                ("table", item["table"]) if item["column"] is None
                else ("column", "%s.%s" % (item["table"], item["column"]))))

    def _execute(self, password, statements, failure):
        """Run the harness's own statements. A hexadecimal literal keeps each one a single statement."""
        self._query(self._admin, password, "SET SESSION sql_log_off=1; SET SESSION sql_mode='';\n" + "".join(
            "EXECUTE IMMEDIATE CONVERT(X'%s' USING utf8mb4);\n" % text.encode("utf-8").hex()
            for text in statements), failure)

    def _add(self, password, database, table, column):
        """Add a table with an `id` key, or a column of nullable text. Existing columns and rows do not change."""
        target = "%s.%s" % (_identifier(database), _identifier(table))
        self._execute(password, [
            "CREATE TABLE %s (`id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY)" % target if column is None
            else "ALTER TABLE %s ADD COLUMN %s TEXT NULL" % (target, _identifier(column))],
            "The table %s could not be changed" % table)

    def _copy_tables(self, password, name, copy):
        """Make a database `copy` with the same tables and no rows. Returns {table or view: columns} and the views."""
        found = self._query(self._admin, password, (
            "SELECT 'collation', HEX(default_collation_name) FROM information_schema.schemata WHERE schema_name=%s;\n"
            "SELECT IF(table_type='BASE TABLE', 'table', 'view'), HEX(table_name) FROM information_schema.tables "
            "WHERE table_schema=%s;\n"
            "SELECT CONCAT('column ', HEX(table_name)), HEX(column_name) FROM information_schema.columns "
            "WHERE table_schema=%s ORDER BY table_name, ordinal_position;\n") % ((_string(name),) * 3),
            "The tables could not be listed")
        rows = [(kind, bytes.fromhex(text).decode("utf-8")) for kind, _, text in
                (line.partition("\t") for line in found.splitlines())]
        tables = [text for kind, text in rows if kind == "table"]
        views = [text for kind, text in rows if kind == "view"]
        if len(tables) + len(views) > MAX_TABLES:
            raise SandboxError("The database has more than %d tables" % MAX_TABLES)
        columns = {table: [] for table in tables + views}
        for kind, text in rows:
            if kind.startswith("column "):
                columns[bytes.fromhex(kind[7:]).decode("utf-8")].append(text)
        target = _identifier(copy)
        statements = ["CREATE DATABASE %s COLLATE %s" % (target, next(text for kind, text in rows if kind == "collation"))]
        statements += ["CREATE TABLE %s.%s LIKE %s.%s" % (target, _identifier(table), _identifier(name),
                                                         _identifier(table)) for table in tables]
        for view in views:  # a table with the same column names: a view can run code of the SQL file
            statements.append("CREATE TABLE %s.%s (%s)" % (target, _identifier(view), ", ".join(
                "%s TEXT NULL" % _identifier(column) for column in columns[view]) or "`id` INT"))
        self._execute(password, statements, "The tables could not be copied")
        return columns, views

    def _explain(self, user, password, database, statements):
        """{position: (error code, message)} for the statements that EXPLAIN refuses."""
        last = "cvm-" + secrets.token_hex(8)
        lines = ["EXECUTE IMMEDIATE CONVERT(X'%s' USING utf8mb4);" % ("EXPLAIN " + text).encode("utf-8").hex()
                 for text in statements]
        argv = ["sh", "-c", CHECK_SCRIPT, "sh", str(CHECK_SECONDS), last, "--user=" + user, "--database=" + database,
                "--init-command=SET SESSION max_statement_time=%d" % CHECK_STATEMENT_SECONDS]
        _, out, err = self._exec("db", argv, user="mysql", env=("MYSQL_PWD=" + password,), timeout=CHECK_SECONDS + 30,
                                 input="\n".join([*lines, "SELECT '%s';\n" % last]).encode())
        if out.decode("utf-8", "replace").strip() != last:
            raise SandboxError("The database did not check all statements")
        found = {}
        for match in re.finditer(r"^ERROR (\d+) \(\w+\) at line (\d+): (.*)$", err.decode("utf-8", "replace"), re.M):
            position = int(match[2]) - 1
            if 0 <= position < len(statements):
                found.setdefault(position, (int(match[1]), match[3]))
        return found

    # One test of a page -----------------------------------------------------------------------------------

    def add_missing(self, check, statements):
        """Add the tables and columns that these statements of the application need. Returns the additions."""
        name = self.app["database"]["name"]
        report = self._find_missing(self._admin_password, name, {**check, "statements": statements, "omitted": 0})
        self._apply(self._admin_password, name, report["additions"])
        return report["additions"]

    def _write_error_mark(self):
        """Let the database refuse a statement of the harness, so that its error log has a known entry."""
        mark = "cvm_mark_" + secrets.token_hex(8)
        code, _, _ = self._exec("db", ["mariadb", "-u" + self._admin, "--batch"], user="mysql",
                                env=("MYSQL_PWD=" + self._admin_password,),
                                input=("SET SESSION sql_log_off=1;\nSELECT %s;\n" % mark).encode())
        if code == 0:
            raise SandboxError("The database accepted a wrong statement of the harness")
        return mark

    def mark_sql(self):
        """Start to record the statements of the application, and those that the database refuses."""
        self._error_mark = self._write_error_mark()
        self.mark_query_log()

    def sql_record(self):
        """(general log, error log) since mark_sql. Both marks must be in the error log. If one is not there, the log
        does not work, and its silence is not evidence that the database accepted a statement."""
        end = self._write_error_mark()
        _, out, _ = self._exec("db", ["tail", "-c", str(ERROR_LOG_READ), DB_ERROR_LOG], user="mysql")
        text = out.decode("utf-8", "replace")
        start, stop = text.rfind(self._error_mark), text.find(end)
        if not 0 <= start < stop:
            raise SandboxError("The record of refused SQL statements does not work")
        return self.query_log(), text[start + len(self._error_mark):stop]

    def read_file(self, path):
        code, out, _ = self._exec("web", ["cat", path], user="www-data")
        return out if code == 0 else None

    def _unpack(self):
        code, _, err = self._exec("web", ["tar", "-x", "-C", APP_ROOT], user="www-data", input=self.files,
                                  timeout=300)
        if code != 0:
            raise SandboxError("The application files could not be unpacked: %s"
                               % err.decode("utf-8", "replace").strip()[-400:])
        self.log("application files unpacked")
