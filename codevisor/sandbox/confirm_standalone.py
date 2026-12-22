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

APP_ROOT = "/var/www"
SOCKET_DIR = "/run/mysqld"
# The only folder where the server may read or write files for SQL (LOAD DATA, LOAD_FILE, INTO OUTFILE). Empty.
DB_FILES_DIR = "/var/lib/mysql-files"
# Apache starts as root and changes to www-data. Found on php:8.2-apache: it does not answer without either.
WEB_CAPS = ("SETUID", "SETGID")
MAX_SQL = 32 * 1024 * 1024
IMPORT_SECONDS = 120
# $1 is the time limit, the rest are client arguments. Output is dropped; only the start of the errors comes back.
IMPORT_SCRIPT = ('limit=$1; shift; timeout -k 5 "$limit" mariadb --batch --binary-mode --sandbox --local-infile=0 '
                 '--max-allowed-packet=64M "$@" >/dev/null 2>/tmp/cvm-import.err; status=$?; '
                 'head -c 2000 /tmp/cvm-import.err >&2; exit $status')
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
        # Files next to the web root stay outside the folder that Apache serves.
        if name.startswith(parent) and name[len(parent):].split("/")[0] != "html":
            return name[len(parent):]
    return None


def site_files(members, app):
    """Tar bytes of the application that unpack at /var/www. The file contents are not changed."""
    prefix = app["web_root"] + "/" if app["web_root"] else ""
    if not any(name.startswith(prefix) and site_target(name, app) and data is not None
               for name, data in members.items()):
        raise SandboxError("The web root has no file in the upload", reason="unusable_archive")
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
    """`app` is a start plan that passed confirm_protocol.validate_app, `files` the tar from site_files and `sql`
    the bytes of the plan's SQL file."""

    web_key = "web"
    address_key = "db"  # The web container uses the database container's network.

    def __init__(self, run_id, *, app_image, db_image, runner_image, app, files, sql=None, runner=run_docker,
                 max_seconds=600, sleep=time.sleep, keep=False):
        super().__init__(run_id, db_image=db_image, runner_image=runner_image, runner=runner,
                         max_seconds=max_seconds, sleep=sleep, keep=keep)
        if sql is not None and len(sql) > MAX_SQL:
            raise SandboxError("The SQL file is larger than %d MiB" % (MAX_SQL // 1024 // 1024),
                               reason="sql_import_failed")
        self.app_image, self.app, self.files, self.sql = app_image, app, files, sql
        self.socket_volume = "cvm-%s-sock" % self._tag
        # The harness's own database account: the application's account can have any password, or none.
        self._admin = "cvm_harness_" + secrets.token_hex(4)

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
                   "--local-infile=0", "--secure-file-priv=" + DB_FILES_DIR, "--max-allowed-packet=64M"]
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
        password = secrets.token_hex(16)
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

    def _import(self, password, database):
        argv = ["sh", "-c", IMPORT_SCRIPT, "sh", str(IMPORT_SECONDS), "--user=" + self._admin,
                "--database=" + database["name"]]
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
                raise SandboxError("The SQL file made no table in the database %s. It uses another database."
                                   % database["name"], reason="sql_import_failed")
        state = self._query(self._admin, password, "SELECT @@global.general_log, @@global.general_log_file, "
                            "@@global.log_output;\n", "The query log could not be checked")
        if state.split("\t") != ["1", DB_LOG, "FILE"]:
            raise SandboxError("The SQL file changed the query log settings")
        self.log("SQL file imported (%d bytes)" % len(self.sql))

    def _unpack(self):
        code, _, err = self._exec("web", ["tar", "-x", "-C", APP_ROOT], user="www-data", input=self.files,
                                  timeout=300)
        if code != 0:
            raise SandboxError("The application files could not be unpacked: %s"
                               % err.decode("utf-8", "replace").strip()[-400:])
        self.log("application files unpacked")
