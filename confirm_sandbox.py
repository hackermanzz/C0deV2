"""Disposable offline WordPress sandbox for one confirmation run (stdlib only, host side, Docker CLI only).

Layout: an `--internal` network (no route out), MariaDB, WordPress (derived image) and a runner container that
sends test requests and hosts the SSRF listener. No published ports, no bind mounts, nothing persistent: every
writable path is tmpfs and every resource carries the label `codevisor.confirm=<run_id>`.
"""

import json
import os
import secrets
import subprocess
import time

LABEL = "codevisor.confirm"
WP_PATH = "/var/www/html"
RUNNER_CMD = ["python", "-I", "/runner/confirm_runner.py"]
RUNNER_ALIAS = "cvm-listener"
BASE_URL = "http://wp"
DB_LOG = "/var/log/cvm/general.log"
ROLES = ("subscriber", "contributor", "author", "editor", "administrator")
MAX_OUTPUT = 8 * 1024 * 1024
MAX_LOG_LINES = 400
# Minimum capabilities found empirically (wordpress 6.8/php8.3-apache and mariadb:11.4 on Docker Desktop 29,
# each capability removed in turn from the working set): the WordPress entrypoint runs as root, copies core into
# the tmpfs and chowns it (CHOWN, DAC_OVERRIDE, FOWNER; setup fails without any of them) and Apache drops to
# www-data (SETUID). Port 80 and setgid worked without NET_BIND_SERVICE/SETGID. MariaDB only needs SETUID and
# SETGID to drop to the mysql user; its tmpfs is already owned by uid 999.
WP_CAPS = ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID")
DB_CAPS = ("SETUID", "SETGID")
EGRESS_PHP = (
    "$o=[];foreach(['1.1.1.1:443'=>['1.1.1.1',443],'8.8.8.8:53'=>['8.8.8.8',53],"
    "'host.docker.internal:80'=>['host.docker.internal',80]] as $k=>$t){$s=@fsockopen($t[0],$t[1],$e,$m,3);"
    "$o[$k]=$s?'open':'blocked';if($s){fclose($s);}}"
    "$o['dns:example.com']=gethostbyname('example.com')==='example.com'?'blocked':'open';echo json_encode($o);")


class SandboxError(Exception):
    """A sandbox operation failed. `result`/`reason` are the confirm_protocol outcome the helper reports."""

    def __init__(self, message, result="harness_error", reason="sandbox_failed"):
        super().__init__(message)
        self.result = result
        self.reason = reason


def run_docker(args, input=None, timeout=60):
    process = subprocess.run(["docker", *args], input=input, capture_output=True, timeout=timeout)
    return process.returncode, process.stdout, process.stderr


def _text(data, limit=400):
    return data.decode("utf-8", "replace").strip()[-limit:] if isinstance(data, bytes) else str(data)[-limit:]


def sweep(runner=run_docker):
    """Remove every resource labelled by any earlier run (crash leftovers). Returns the number removed."""
    removed = 0
    for kind, list_args, remove in (
            ("container", ["ps", "-aq", "--filter", "label=" + LABEL], ["rm", "-f", "-v"]),
            ("network", ["network", "ls", "-q", "--filter", "label=" + LABEL], ["network", "rm"]),
            ("volume", ["volume", "ls", "-q", "--filter", "label=" + LABEL], ["volume", "rm", "-f"])):
        try:
            code, out, _ = runner(list_args, None, 60)
            for item in out.decode().split():
                if runner([*remove, item], None, 120)[0] == 0:
                    removed += 1
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
            continue
    return removed


class Sandbox:
    """Context manager. `plugin_zip` is the repackaged plugin; `dependencies` are dicts with slug and zip bytes."""

    def __init__(self, run_id, *, wp_image, db_image, runner_image, plugin_zip, plugin_slug, php_only=False,
                 dependencies=(), mu_plugin_dir=None, runner=run_docker, max_seconds=600, sleep=time.sleep):
        self.run_id = run_id
        self._tag = run_id[:8]
        self.wp_image, self.db_image, self.runner_image = wp_image, db_image, runner_image
        self.plugin_zip, self.plugin_slug, self.php_only = plugin_zip, plugin_slug, php_only
        self.dependencies = list(dependencies)
        self.mu_plugin_dir = mu_plugin_dir
        self._docker = runner
        self._sleep = sleep
        self._deadline = time.monotonic() + max_seconds
        self.base_url = BASE_URL
        self.users = {}
        self.pretty_permalinks = False
        self.setup_info = {}
        self.log_lines = []
        self._mark = 0
        self._secrets = {"root": secrets.token_hex(16), "db": secrets.token_hex(16)}
        self.network = "cvm-%s-net" % self._tag
        self.names = {key: "cvm-%s-%s" % (self._tag, key) for key in ("db", "wp", "runner")}

    # Plumbing ---------------------------------------------------------------------------------------------

    def log(self, line):
        if len(self.log_lines) < MAX_LOG_LINES:
            self.log_lines.append(str(line)[:500])

    def setup_log(self):
        return "\n".join(self.log_lines) + "\n"

    def _remaining(self):
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise SandboxError("Sandbox wall-time limit reached", reason="timeout")
        return left

    def _run(self, args, input=None, timeout=60):
        timeout = min(timeout, self._remaining())
        try:
            code, out, err = self._docker(args, input, timeout)
        except subprocess.TimeoutExpired as error:
            raise SandboxError("Docker command timed out: %s" % args[0], reason="timeout") from error
        except OSError as error:
            raise SandboxError("Docker is unavailable: %s" % error) from error
        return code, out[:MAX_OUTPUT], err

    def _must(self, args, input=None, timeout=60):
        code, out, err = self._run(args, input, timeout)
        if code != 0:
            raise SandboxError("docker %s failed: %s" % (args[0], _text(err)))
        return out

    def _labels(self):
        return ["--label", "%s=%s" % (LABEL, self.run_id)]

    def _hardening(self, caps, memory, cpus, pids):
        args = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", str(pids),
                "--memory", memory, "--memory-swap", memory, "--cpus", cpus]
        for cap in caps:
            args += ["--cap-add", cap]
        return args

    def _start(self, key, image, alias, extra, caps, memory, cpus, pids, command=()):
        args = ["run", "-d", "--name", self.names[key], *self._labels(), "--network", self.network,
                "--network-alias", alias, *self._hardening(caps, memory, cpus, pids), *extra, image, *command]
        self._must(args, timeout=120)

    def _exec(self, key, argv, *, user=None, env=(), input=None, timeout=60):
        args = ["exec", "-i"]
        if user:
            args += ["-u", user]
        for item in env:
            args += ["-e", item]
        return self._run([*args, self.names[key], *argv], input, timeout)

    # Interface 1 ------------------------------------------------------------------------------------------

    def wp(self, *args, stdin=None, timeout=60):
        data = stdin.encode() if isinstance(stdin, str) else stdin
        code, out, err = self._exec("wp", ["wp", "--path=" + WP_PATH, *map(str, args)], user="www-data",
                                    env=("HOME=/tmp", "WP_CLI_CACHE_DIR=/tmp/wpcli-cache"), input=data,
                                    timeout=timeout)
        if code != 0:
            raise SandboxError("wp %s failed: %s" % (args[0] if args else "", _text(err or out)))
        return out.decode("utf-8", "replace")

    def wp_eval(self, php, payload=None):
        stdin = json.dumps(payload, separators=(",", ":")) if payload is not None else None
        if len(php) < 16000:
            return self.wp("eval", php, stdin=stdin)
        path = "/tmp/cvm-eval-%s.php" % secrets.token_hex(4)
        self.write_file(path, ("<?php\n" + php).encode())
        return self.wp("eval-file", path, stdin=stdin)

    def http(self, requests):
        data = json.dumps(requests, separators=(",", ":")).encode()
        code, out, err = self._exec("runner", [*RUNNER_CMD, "request"], input=data,
                                    timeout=35 * max(1, len(requests)) + 30)
        if code != 0:
            raise SandboxError("runner request failed: %s" % _text(err))
        try:
            return json.loads(out)
        except ValueError as error:
            raise SandboxError("runner returned invalid output", reason="invalid_response") from error

    def read_file(self, path):
        code, out, _ = self._exec("wp", ["sh", "-c", 'test -f "$1" && cat "$1"', "sh", path], user="www-data")
        return out if code == 0 else None

    def write_file(self, path, data, mode=0o644):
        if not path.startswith("/") or "\n" in path:
            raise SandboxError("Invalid sandbox path")
        script = 'mkdir -p "$(dirname "$1")" && cat > "$1" && chmod "$2" "$1"'
        code, _, err = self._exec("wp", ["sh", "-c", script, "sh", path, "%o" % mode], user="www-data",
                                  input=data if isinstance(data, bytes) else data.encode(), timeout=300)
        if code != 0:
            raise SandboxError("Could not write %s: %s" % (path, _text(err)))

    def _db_size(self):
        code, out, _ = self._exec("db", ["stat", "-c", "%s", DB_LOG], user="mysql")
        return int(out.strip() or 0) if code == 0 and out.strip().isdigit() else 0

    def mark_query_log(self):
        self._mark = self._db_size()

    def query_log(self):
        code, out, _ = self._exec("db", ["tail", "-c", "+%d" % (self._mark + 1), DB_LOG], user="mysql")
        return out.decode("utf-8", "replace") if code == 0 else ""

    def _runner_json(self, command):
        code, out, err = self._exec("runner", [*RUNNER_CMD, command])
        if code != 0:
            raise SandboxError("runner %s failed: %s" % (command, _text(err)))
        try:
            return json.loads(out)
        except ValueError as error:
            raise SandboxError("runner returned invalid output", reason="invalid_response") from error

    def listener_hits(self):
        return self._runner_json("hits")

    # Lifecycle --------------------------------------------------------------------------------------------

    def __enter__(self):
        try:
            self._setup()
        except BaseException:
            self.teardown()
            raise
        return self

    def __exit__(self, *exc):
        self.teardown()
        return False

    def teardown(self):
        for kind, list_args, remove in (
                ("container", ["ps", "-aq", "--filter", "label=%s=%s" % (LABEL, self.run_id)], ["rm", "-f", "-v"]),
                ("network", ["network", "ls", "-q", "--filter", "label=%s=%s" % (LABEL, self.run_id)],
                 ["network", "rm"]),
                ("volume", ["volume", "ls", "-q", "--filter", "label=%s=%s" % (LABEL, self.run_id)],
                 ["volume", "rm", "-f"])):
            try:
                code, out, _ = self._docker(list_args, None, 60)
                for item in out.decode().split():
                    self._docker([*remove, item], None, 120)
            except Exception:
                continue

    def _setup(self):
        self._must(["network", "create", "--internal", *self._labels(), self.network])
        db_command = ["mariadbd", "--general-log=1", "--general-log-file=" + DB_LOG, "--log-output=FILE",
                      "--skip-name-resolve", "--innodb-buffer-pool-size=64M", "--max-connections=50"]
        self._start("db", self.db_image, "db", [
            "--tmpfs", "/var/lib/mysql:rw,nosuid,size=512m,uid=999,gid=999", "--tmpfs", "/run/mysqld:rw,nosuid,size=8m",
            "--tmpfs", "/tmp:rw,nosuid,size=64m", "--tmpfs", "/var/log/cvm:rw,nosuid,size=128m,mode=0777",
            "-e", "MARIADB_ROOT_PASSWORD=" + self._secrets["root"], "-e", "MARIADB_DATABASE=wordpress",
            "-e", "MARIADB_USER=wp", "-e", "MARIADB_PASSWORD=" + self._secrets["db"],
            "-e", "MARIADB_AUTO_UPGRADE=0"], DB_CAPS, "512m", "1", 256, db_command)
        extra = ("define('WP_HOME','http://wp');define('WP_SITEURL','http://wp');define('DISABLE_WP_CRON',true);"
                 "define('WP_AUTO_UPDATE_CORE',false);define('FS_METHOD','direct');")
        self._start("wp", self.wp_image, "wp", [
            "--tmpfs", WP_PATH + ":rw,nosuid,size=768m", "--tmpfs", "/tmp:rw,nosuid,size=256m",
            "--tmpfs", "/run/apache2:rw,nosuid,size=8m", "--tmpfs", "/var/lock/apache2:rw,nosuid,size=4m",
            "-e", "WORDPRESS_DB_HOST=db", "-e", "WORDPRESS_DB_USER=wp", "-e", "WORDPRESS_DB_NAME=wordpress",
            "-e", "WORDPRESS_DB_PASSWORD=" + self._secrets["db"], "-e", "WORDPRESS_CONFIG_EXTRA=" + extra],
            WP_CAPS, "1g", "2", 512)
        self._start("runner", self.runner_image, RUNNER_ALIAS, ["--tmpfs", "/tmp:rw,nosuid,size=32m"], (), "128m",
                    "0.5", 64, [*RUNNER_CMD, "serve"])
        self.log("containers started")
        self._wait_db()
        self._wait_for(lambda: self._exec("wp", ["test", "-f", WP_PATH + "/wp-config.php"])[0] == 0,
                       "WordPress files were not prepared")
        self._install_core()
        self._copy_mu_plugins()
        self._install_dependencies()
        self._install_plugin()
        self._wait_for(self._web_ready, "WordPress did not answer HTTP", seconds=60)
        self._probe_permalinks()
        self._check_egress()

    def _wait_for(self, check, message, seconds=90):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self._remaining()
            if check():
                return
            self._sleep(1)
        raise SandboxError(message)

    def _wait_db(self):
        env = ("MYSQL_PWD=" + self._secrets["db"],)
        self._wait_for(lambda: self._exec("db", ["mariadb", "-uwp", "wordpress", "-e", "select 1"], env=env)[0] == 0,
                       "MariaDB did not become ready", seconds=120)

    def _web_ready(self):
        try:
            reply = self.http([{"label": "ready", "method": "GET", "path": "/", "query": {}, "body": None,
                                "json": None, "headers": {}, "cookies": {}}])
        except SandboxError:
            return False
        return bool(reply) and isinstance(reply[0], dict) and isinstance(reply[0].get("status"), int)

    def _probe_permalinks(self):
        try:
            reply = self.http([{"label": "rest", "method": "GET", "path": "/wp-json/", "query": {}, "body": None,
                                "json": None, "headers": {}, "cookies": {}}])
            self.pretty_permalinks = bool(reply) and reply[0].get("status") == 200
        except SandboxError:
            self.pretty_permalinks = False
        self.log("pretty_permalinks=%s" % self.pretty_permalinks)

    def _install_core(self):
        password = secrets.token_hex(12)
        self.wp("core", "install", "--url=" + BASE_URL, "--title=cvm", "--admin_user=cvm_administrator",
                "--admin_password=" + password, "--admin_email=cvm_administrator@example.test", "--skip-email",
                timeout=180)
        self.users["administrator"] = int(self.wp("user", "get", "cvm_administrator", "--field=ID").strip())
        for role in ROLES[:-1]:
            out = self.wp("user", "create", "cvm_" + role, "cvm_%s@example.test" % role, "--role=" + role,
                          "--user_pass=" + secrets.token_hex(12), "--porcelain")
            self.users[role] = int(out.strip())
        try:
            self.wp("rewrite", "structure", "/%postname%/", "--hard")
        except SandboxError as error:
            self.log("permalinks not set: %s" % error)
        self.log("core installed; users %s" % json.dumps(self.users, sort_keys=True))

    def _copy_mu_plugins(self):
        folder = self.mu_plugin_dir
        if not folder or not os.path.isdir(folder):
            return
        for name in sorted(os.listdir(folder)):
            path = os.path.join(folder, name)
            if name.endswith(".php") and os.path.isfile(path) and not os.path.islink(path) \
                    and os.path.getsize(path) <= 1024 * 1024:
                with open(path, "rb") as handle:
                    self.write_file("%s/wp-content/mu-plugins/%s" % (WP_PATH, name), handle.read())
                self.log("mu-plugin %s" % name)

    def _install_package(self, slug, data, label):
        self.write_file("/tmp/cvm-%s.zip" % slug, data)
        try:
            self.wp("plugin", "install", "/tmp/cvm-%s.zip" % slug, timeout=300)
            self.wp("plugin", "activate", slug, timeout=180)
        except SandboxError as error:
            if label == "dependency":
                raise SandboxError("dependency %s: %s" % (slug, error), "not_testable", "missing_dependency")
            if self.php_only and error.reason != "timeout":
                raise SandboxError("activation failed: %s" % error, "not_testable", "incomplete_plugin")
            raise

    def _install_dependencies(self):
        for dependency in self.dependencies:
            self._install_package(dependency["slug"], dependency["zip"], "dependency")
            self.log("dependency %s installed" % dependency["slug"])

    def _install_plugin(self):
        self._install_package(self.plugin_slug, self.plugin_zip, "plugin")
        self.log("plugin %s activated" % self.plugin_slug)
        try:
            self.setup_info["wp_core"] = self.wp("core", "version").strip()
        except SandboxError:
            pass

    def _check_egress(self):
        results = {}
        for key in ("runner", "wp"):
            if key == "runner":
                code, out, err = self._exec("runner", [*RUNNER_CMD, "egress"], timeout=40)
            else:
                code, out, err = self._exec("wp", ["php", "-r", EGRESS_PHP], timeout=40)
            try:
                value = json.loads(out) if code == 0 else None
            except ValueError:
                value = None
            if not isinstance(value, dict) or not value:
                raise SandboxError("egress check unavailable from %s: %s" % (key, _text(err)))
            results[key] = value
        self.setup_info["egress"] = results
        self.log("egress %s" % json.dumps(results, sort_keys=True))
        opened = sorted("%s:%s" % (key, target) for key, value in results.items()
                        for target, state in value.items() if state != "blocked")
        if opened:
            raise SandboxError("sandbox network is not isolated: " + ", ".join(opened))
