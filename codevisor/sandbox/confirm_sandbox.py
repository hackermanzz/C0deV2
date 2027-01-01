"""Disposable offline sandbox for one application (stdlib only, Docker CLI only). `BaseSandbox` holds the network,
the runner, the relay and the cleanup. `Sandbox` here is the WordPress one; confirm_standalone.py has the other.

WordPress layout: an `--internal` network (no route out), MariaDB, WordPress (derived image) and a runner container that
sends test requests and hosts the SSRF listener. No published ports, no bind mounts, nothing persistent: every
writable path is tmpfs and every resource carries the label `codevisor.confirm=<run_id>`.

Kept sandboxes (a test the owner started from Studio) also carry `codevisor.confirm.keep=1`. After the test, a
relay container joins the internal network and publishes one port on 127.0.0.1 that forwards to WordPress only.
WordPress itself stays on the internal network. Kept sandboxes survive the sweep until `close_kept`. A run counts as
kept only once its relay container exists, so the sweep removes a run that stopped before that.

`run_script` runs a PoC script, generated or edited by the operator, in one more container on the internal network of
a kept sandbox. That container has the run's label but not the keep label, and it is removed after each run.
"""

import ipaddress
import json
import os
import re
import secrets
import subprocess
import threading
import time
from pathlib import Path

from codevisor.sandbox.poc_plan import POC_TIMEOUT

LABEL = "codevisor.confirm"
KEEP_LABEL = "codevisor.confirm.keep"
RELAY_PORT = 8081
WP_PATH = "/var/www/html"
RUNNER_CMD = ["python", "-I", "/runner/confirm_runner.py"]
RUNNER_ALIAS = "cvm-listener"
BASE_URL = "http://wp"
DB_LOG = "/var/log/cvm/general.log"
ROLES = ("subscriber", "contributor", "author", "editor", "administrator")
MAX_OUTPUT = 8 * 1024 * 1024
SCRIPT_OUTPUT = 2 * 1024 * 1024  # bytes of each output stream of a script that are kept: the last ones
MAX_LOG_LINES = 400
# Minimum capabilities found empirically (wordpress 6.8/php8.3-apache and mariadb:11.4 on Docker Desktop 29,
# each capability removed in turn from the working set): the WordPress entrypoint runs as root, copies core into
# the tmpfs and chowns it (CHOWN, DAC_OVERRIDE, FOWNER; setup fails without any of them) and Apache drops to
# www-data (SETUID). Port 80 and setgid worked without NET_BIND_SERVICE/SETGID. MariaDB only needs SETUID and
# SETGID to drop to the mysql user; its tmpfs is already owned by uid 999.
WP_CAPS = ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID")
DB_CAPS = ("SETUID", "SETGID")
# The Docker host has no address on the sandbox network. Docker 28.0 added this mode, only for --internal networks.
NO_HOST = [part for version in ("ipv4", "ipv6")
           for part in ("--opt", "com.docker.network.bridge.gateway_mode_%s=isolated" % version)]
OLD_DOCKER = "The sandbox needs Docker Engine 28.0 or later, which can block access to the Docker host. Update Docker."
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


_RESOURCES = (
    ("container", ["ps", "-a", "--filter"], ["rm", "-f", "-v"]),
    ("network", ["network", "ls", "--filter"], ["network", "rm"]),
    ("volume", ["volume", "ls", "--filter"], ["volume", "rm", "-f"]))
_RUN_FORMAT = '{{.Label "%s"}}' % LABEL


def _labelled(runner, list_args, label):
    """(id, run id) of each resource carrying `label`."""
    key = "{{.Name}}" if list_args[0] == "volume" else "{{.ID}}"
    code, out, _ = runner([*list_args, "label=" + label, "--format", key + " " + _RUN_FORMAT], None, 60)
    if code != 0:
        return []
    pairs = []
    for line in out.decode().splitlines():
        parts = line.split()
        if parts:
            pairs.append((parts[0], parts[1] if len(parts) > 1 else ""))
    return pairs


def _kept_runs(runner):
    """Run ids that have the keep label and a relay container (running or stopped), or None when Docker cannot
    list them. A run that stopped before its relay started is not kept: nobody can reach it."""
    try:
        code, out, _ = runner(["ps", "-a", "--filter", "label=" + KEEP_LABEL, "--format",
                               "{{.Names}} " + _RUN_FORMAT], None, 60)
        if code != 0:
            return None
        lines = [line.split() for line in out.decode().splitlines()]
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    return sorted({line[1] for line in lines if len(line) == 2 and re.fullmatch(r"[0-9a-f]{32}", line[1])
                   and line[0] == "cvm-%s-relay" % line[1][:8]})


def list_kept(runner=run_docker):
    """Run ids of sandboxes kept open for their owner."""
    return _kept_runs(runner) or []


def sweep(runner=run_docker):
    """Remove every resource of earlier runs (crash leftovers), except sandboxes kept open for their owner.
    Removes nothing when the kept ones cannot be listed. Returns the number removed."""
    kept = _kept_runs(runner)
    if kept is None:
        return 0
    removed = 0
    for kind, list_args, remove in _RESOURCES:
        try:
            for item, run in _labelled(runner, list_args, LABEL):
                if run in kept:
                    continue
                if runner([*remove, item], None, 120)[0] == 0:
                    removed += 1
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
            continue
    return removed


def close_kept(run_id, runner=run_docker):
    """Remove every resource of one run, kept or not. Idempotent. Returns the number removed."""
    if not re.fullmatch(r"[0-9a-f]{32}", run_id or ""):
        raise ValueError("Invalid run id")
    removed = 0
    for kind, list_args, remove in _RESOURCES:
        try:
            for item, _ in _labelled(runner, list_args, "%s=%s" % (LABEL, run_id)):
                if runner([*remove, item], None, 120)[0] == 0:
                    removed += 1
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
            continue
    return removed


def sandbox_running(run_id, runner=run_docker):
    """True when the run's relay, database and web containers all run. Changes nothing."""
    if not re.fullmatch(r"[0-9a-f]{32}", run_id or ""):
        raise ValueError("Invalid run id")
    code, out, err = runner(["ps", "-a", "--filter", "label=%s=%s" % (LABEL, run_id), "--format",
                             "{{.Names}} {{.State}}"], None, 60)
    if code != 0:
        raise SandboxError("docker ps failed: %s" % _text(err))
    lines = (line.split() for line in out.decode("utf-8", "replace").splitlines())
    running = {line[0] for line in lines if len(line) == 2 and line[1] == "running"}
    prefix = "cvm-%s-" % run_id[:8]
    return {prefix + "relay", prefix + "db"} <= running and bool({prefix + "wp", prefix + "web"} & running)


QUERY_LOG_READ = 8 * 1024 * 1024
QUERY_LOG_REPLY = 400_000
# The first line of each general-log entry: optional "YYMMDD HH:MM:SS", connection id, command, tab.
QUERY_ENTRY = re.compile(r"^(?:\d{6}[ \t]+\d{1,2}:\d\d:\d\d)?[ \t]+\d+[ \t]+[A-Z][A-Za-z ]*\t", re.M)


def read_query_log(run_id, search="", runner=run_docker):
    """The newest entries of a kept sandbox's MariaDB query log, those containing `search` (case ignored) if given.

    Returns {"log", "matched", "shown"}, the log text oldest first and cut to QUERY_LOG_REPLY JSON characters,
    or None when no kept sandbox has that run id. Only the log's last QUERY_LOG_READ bytes are searched.
    """
    if run_id not in list_kept(runner):
        return None
    code, out, _ = runner(["exec", "-u", "mysql", "cvm-%s-db" % run_id[:8], "tail", "-c", str(QUERY_LOG_READ),
                           DB_LOG], None, 60)
    if code != 0:
        return None
    text = out.decode("utf-8", "replace")
    starts = [match.start() for match in QUERY_ENTRY.finditer(text)]
    entries = [text[start:end] for start, end in zip(starts, starts[1:] + [len(text)])]
    if search:
        entries = [entry for entry in entries if search.lower() in entry.lower()]
    shown, size = [], 0
    for entry in reversed(entries):
        size += len(json.dumps(entry))
        if size > QUERY_LOG_REPLY:
            break
        shown.append(entry)
    return {"log": "".join(reversed(shown)), "matched": len(entries), "shown": len(shown)}


# $1 is the time limit, $2 the largest size, $3 the user, $4 the database. One byte more than the limit shows a cut dump.
DUMP_SCRIPT = ('set -o pipefail; timeout -k 5 "$1" mariadb-dump --user="$3" --single-transaction --skip-lock-tables '
               '--routines --triggers --hex-blob --skip-comments --default-character-set=utf8mb4 "$4" '
               '| head -c "$(($2 + 1))"')
DUMP_SECONDS = 50


def dump_database(run_id, database, limit, runner=run_docker):
    """The application's database of a kept sandbox as SQL bytes, read with the application's own account.

    Raises SandboxError with a sentence for the owner."""
    if run_id not in list_kept(runner):
        raise SandboxError("The sandbox is no longer running.")
    code, out, err = runner(["exec", "-u", "mysql", "-e", "MYSQL_PWD=" + database["password"],
                             "cvm-%s-db" % run_id[:8], "bash", "-c", DUMP_SCRIPT, "bash", str(DUMP_SECONDS), str(limit),
                             database["user"], database["name"]], None, DUMP_SECONDS + 15)
    if len(out) > limit:
        raise SandboxError("The database is larger than %d MiB." % (limit // 1024 // 1024))
    if code != 0:
        # The error code only: a message can quote a password.
        found = re.search(rb"(?:error:|ERROR) *(\d+)", err)
        raise SandboxError("The database could not be read (%s). If you changed the database settings, start the "
                           "sandbox again." % ("error " + found[1].decode() if found else "exit code %d" % code))
    if b"CREATE TABLE" not in out:
        raise SandboxError("The database has no table.")
    return out


# Run inside the relay container: exits 0 once WordPress answers HTTP through the relay (redirects not followed).
# The sandbox service runs in its own container, so the published 127.0.0.1 port is not reachable from it.
RELAY_PROBE = ("import http.client,sys;c=http.client.HTTPConnection('127.0.0.1',%d,timeout=5);"
               "c.request('GET','/',headers={'Host':sys.argv[1]});c.getresponse()" % RELAY_PORT)


def hardening(caps, memory, cpus, pids):
    """The `docker run` limits of a sandbox container: read-only, only the capabilities in `caps`."""
    args = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", str(pids),
            "--memory", memory, "--memory-swap", memory, "--cpus", cpus]
    for cap in caps:
        args += ["--cap-add", cap]
    return args


def _run_docker_tail(args, input, timeout):
    """`run_docker` for a script that can print without end: only the end of each stream stays in memory."""
    process = subprocess.Popen(["docker", *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = bytearray(), bytearray()

    def read(stream, tail):
        for chunk in iter(lambda: stream.read1(65536), b""):
            tail += chunk
            del tail[:-SCRIPT_OUTPUT]
        stream.close()

    def write():
        try:
            with process.stdin as stream:
                stream.write(input)
        except OSError:
            pass  # docker ended before it read the script; its exit code and stderr say why.

    threads = [threading.Thread(target=target, args=values, daemon=True) for target, values in
               ((read, (process.stdout, out)), (read, (process.stderr, err)), (write, ()))]
    for thread in threads:
        thread.start()
    try:
        process.wait(timeout)
    except BaseException as error:
        process.kill()
        process.wait()
        if not isinstance(error, subprocess.TimeoutExpired):
            raise
        for thread in threads:
            thread.join(5)
        raise subprocess.TimeoutExpired("docker", timeout, bytes(out), bytes(err)) from None
    for thread in threads:
        thread.join(5)
    return process.returncode, bytes(out), bytes(err)


RECORDER = Path(__file__).with_name("script_recorder.py")


def _recorded(script):
    """(the recorder with the script in it, the mark of its notes)."""
    nonce, text = secrets.token_hex(16), RECORDER.read_text(encoding="utf-8")
    for name, value in (("NONCE", nonce), ("SCRIPT", script)):
        text = text.replace("\n%s = None\n" % name, "\n%s = %s\n" % (name, ascii(value)), 1)
    return text, nonce


def _take_notes(text, nonce):
    """(the text without the notes of the recorder, the last note of each request)."""
    notes, pattern = {}, re.compile("\x1e%s([^\x1e\n]*)\x1e\n" % nonce)
    for match in pattern.finditer(text):
        try:
            note = json.loads(match[1])
            notes[note["id"]] = note
        except (ValueError, TypeError, KeyError):
            pass
    return pattern.sub("", text), [notes[key] for key in sorted(notes)]


def run_script(run_id, script, args, password, runner=run_docker, timeout=POC_TIMEOUT):
    """Run the Python `script` (text) with `args` in a new container on a kept sandbox's internal network.

    Returns (exit code, output, requests), with None as the exit code after `timeout` seconds, or None when no kept
    sandbox has that run id. `requests` are the notes of script_recorder.py about the HTTP requests of the script. The container has no capability, mount or published port, and it is removed in every case.
    """
    if run_id not in list_kept(runner):
        return None
    prefix = "cvm-%s-" % run_id[:8]
    name = prefix + "poc"
    code, out, err = runner(["inspect", "--format", "{{.Image}}", prefix + "runner"], None, 60)
    image = out.decode("utf-8", "replace").strip()
    if code != 0 or not image:
        raise SandboxError("The runner container of the sandbox is missing: %s" % _text(err))
    # No container log: Docker would write all that the script prints to the host's disk.
    command = ["run", "--rm", "-i", "--name", name, "--label", "%s=%s" % (LABEL, run_id), "--network",
               prefix + "net", "--log-driver", "none", *hardening((), "128m", "0.5", 64)]
    if password is not None:
        command += ["-e", "POC_PASSWORD=" + password]
    # -u: the output that a script wrote before a timeout is not lost in a buffer.
    command += [image, "python", "-I", "-u", "-", *args]
    remove = ["rm", "-f", name]
    wrapped, nonce = _recorded(script)
    execute = _run_docker_tail if runner is run_docker else runner  # A test passes its own runner.
    runner(remove, None, 60)  # A leftover of an interrupted run has the same name.
    try:
        code, out, err = execute(command, wrapped.encode(), timeout)
    except subprocess.TimeoutExpired as error:
        # Only the docker CLI stopped. The removal below stops the container.
        code, out, err = None, error.output or b"", error.stderr or b""
    finally:
        runner(remove, None, 60)
    # stderr first: a warning of the docker CLI must not follow the script's last line.
    errors, requests = _take_notes(err.decode("utf-8", "replace"), nonce)
    text = "\n".join(part for part in (errors, out.decode("utf-8", "replace")) if part)
    return code, text[-MAX_OUTPUT:], requests


class BaseSandbox:
    """Context manager. A subclass supplies `_setup` and names its web container."""

    app_name = "The application"
    web_key = "wp"  # The container that runs the web server.
    address_key = "wp"  # The container that owns the web server's address on the sandbox network.

    def __init__(self, run_id, *, db_image, runner_image, runner=run_docker, max_seconds=600, sleep=time.sleep,
                 keep=False):
        self.run_id = run_id
        self.keep = keep
        self.kept = False
        self.logins = []
        self.url = None
        self._tag = run_id[:8]
        self.db_image, self.runner_image = db_image, runner_image
        self._docker = runner
        self._sleep = sleep
        self._deadline = time.monotonic() + max_seconds
        self.base_url = BASE_URL
        self.setup_info = {}
        self.log_lines = []
        self._mark = 0
        self._secrets = {"root": secrets.token_hex(16), "db": secrets.token_hex(16)}
        self.network = "cvm-%s-net" % self._tag
        self.names = {key: "cvm-%s-%s" % (self._tag, key) for key in ("db", self.web_key, "runner", "relay")}
        self.host = "cvm-%s.localhost" % self._tag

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
        labels = ["--label", "%s=%s" % (LABEL, self.run_id)]
        return labels + ["--label", KEEP_LABEL + "=1"] if self.keep else labels

    def _start(self, key, image, alias, extra, caps, memory, cpus, pids, command=(), network=None):
        """Start one container on the sandbox network as `alias`, or in the `network` given instead."""
        joined = ["--network", network] if network else ["--network", self.network, "--network-alias", alias]
        args = ["run", "-d", "--name", self.names[key], *self._labels(), *joined,
                *hardening(caps, memory, cpus, pids), *extra, image, *command]
        self._must(args, timeout=120)

    def _exec(self, key, argv, *, user=None, env=(), input=None, timeout=60):
        args = ["exec", "-i"]
        if user:
            args += ["-u", user]
        for item in env:
            args += ["-e", item]
        return self._run([*args, self.names[key], *argv], input, timeout)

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

    def screenshot(self, item):
        """One page rendered by the runner's headless Chromium: {label, status, path, png (base64), error}."""
        code, out, err = self._exec("runner", [*RUNNER_CMD, "screenshot"],
                                    input=json.dumps(item, separators=(",", ":")).encode(), timeout=90)
        if code != 0:
            raise SandboxError("runner screenshot failed: %s" % _text(err))
        try:
            return json.loads(out)
        except ValueError as error:
            raise SandboxError("runner returned invalid output", reason="invalid_response") from error

    # Lifecycle --------------------------------------------------------------------------------------------

    def __enter__(self):
        try:
            self._setup()
        except BaseException:
            self.teardown()
            raise
        return self

    def __exit__(self, *exc):
        if not self.kept:
            self.teardown()
        return False

    def open_for_owner(self, probe=None):
        """Keep this sandbox after the test and publish its web server on 127.0.0.1 through the relay.

        Returns {"state": "open", "url", "logins"}. Raises SandboxError when the relay cannot be reached, and the
        caller then lets the sandbox be torn down as usual.
        """
        if not self.keep:
            raise SandboxError("This sandbox was not created to be kept")
        # The test may have used most of the run's time budget; opening the relay gets its own short one.
        self._deadline = max(self._deadline, time.monotonic() + 120)
        address = self._must(["inspect", "--format",
                              '{{(index .NetworkSettings.Networks "%s").IPAddress}}' % self.network,
                              self.names[self.address_key]]).decode().strip()
        try:
            ipaddress.ip_address(address)
        except ValueError as error:
            raise SandboxError("%s has no address on the sandbox network" % self.app_name) from error
        args = ["run", "-d", "--name", self.names["relay"], *self._labels(), "--network", "bridge",
                "-p", "127.0.0.1::%d" % RELAY_PORT, *hardening((), "64m", "0.25", 64),
                "--tmpfs", "/tmp:rw,nosuid,size=4m", self.runner_image, *RUNNER_CMD, "relay", address]
        self._must(args, timeout=120)
        self._must(["network", "connect", self.network, self.names["relay"]])
        published = self._must(["port", self.names["relay"], "%d/tcp" % RELAY_PORT]).decode().split()
        match = next((re.fullmatch(r"127\.0\.0\.1:([0-9]{2,5})", item) for item in published
                      if re.fullmatch(r"127\.0\.0\.1:([0-9]{2,5})", item)), None)
        if match is None:
            raise SandboxError("The relay port was not published on 127.0.0.1")
        port = int(match.group(1))
        self.url = "http://%s:%d/" % (self.host, port)
        probe_argv = ["python", "-I", "-c", RELAY_PROBE, "%s:%d" % (self.host, port)]
        check = probe or (lambda: self._exec("relay", probe_argv, timeout=15)[0] == 0)
        self._wait_for(check, "The kept sandbox did not answer through the relay", seconds=30)
        self.kept = True
        self.log("kept open at %s" % self.url)
        return {"state": "open", "url": self.url, "logins": list(self.logins), **self._open_extra()}

    def _open_extra(self):
        """Further keys of the open sandbox's result."""
        return {}

    def teardown(self):
        close_kept(self.run_id, self._docker)

    def _create_network(self):
        code, _, err = self._run(["network", "create", "--internal", *NO_HOST, *self._labels(), self.network])
        if code != 0:
            # Docker 27 knows the option, but not this mode.
            raise SandboxError(OLD_DOCKER if b"gateway" in err.lower() and b"mode" in err.lower()
                               else "docker network failed: %s" % _text(err))
        # An older Docker ignores the option without an error. Then the network has a gateway: the host's address.
        found = self._must(["network", "inspect", "--format", "{{json .IPAM.Config}}", self.network])
        try:
            gateways = [item.get("Gateway") for item in json.loads(found)]
        except (ValueError, TypeError, AttributeError) as error:
            raise SandboxError("Docker did not describe the sandbox network") from error
        if any(gateways):
            raise SandboxError(OLD_DOCKER)

    def _start_runner(self):
        # Room for headless Chromium, which renders the test's screenshots.
        self._start("runner", self.runner_image, RUNNER_ALIAS, ["--tmpfs", "/tmp:rw,nosuid,size=256m",
                    "--shm-size", "64m"], (), "768m", "1", 256, [*RUNNER_CMD, "serve"])

    def _wait_for(self, check, message, seconds=90):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self._remaining()
            if check():
                return
            self._sleep(1)
        raise SandboxError(message)

    def _web_ready(self):
        try:
            reply = self.http([{"label": "ready", "method": "GET", "path": "/", "query": {}, "body": None,
                                "json": None, "headers": {}, "cookies": {}}])
        except SandboxError:
            return False
        return bool(reply) and isinstance(reply[0], dict) and isinstance(reply[0].get("status"), int)

    def _check_egress(self):
        results = {}
        for key in ("runner", self.web_key):
            if key == "runner":
                code, out, err = self._exec("runner", [*RUNNER_CMD, "egress"], timeout=40)
            else:
                code, out, err = self._exec(key, ["php", "-r", EGRESS_PHP], timeout=40)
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


class Sandbox(BaseSandbox):
    """The WordPress sandbox. `plugin_zip` is the repackaged plugin; `dependencies` are dicts with slug and zip
    bytes."""

    app_name = "WordPress"

    def __init__(self, run_id, *, wp_image, db_image, runner_image, plugin_zip, plugin_slug, php_only=False,
                 dependencies=(), mu_plugin_dir=None, runner=run_docker, max_seconds=600, sleep=time.sleep,
                 keep=False):
        super().__init__(run_id, db_image=db_image, runner_image=runner_image, runner=runner,
                         max_seconds=max_seconds, sleep=sleep, keep=keep)
        self.wp_image = wp_image
        self.plugin_zip, self.plugin_slug, self.php_only = plugin_zip, plugin_slug, php_only
        self.dependencies = list(dependencies)
        self.mu_plugin_dir = mu_plugin_dir
        self.users = {}
        self.pretty_permalinks = False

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

    def _setup(self):
        self._create_network()
        db_command = ["mariadbd", "--general-log=1", "--general-log-file=" + DB_LOG, "--log-output=FILE",
                      "--skip-name-resolve", "--innodb-buffer-pool-size=64M", "--max-connections=50"]
        self._start("db", self.db_image, "db", [
            "--tmpfs", "/var/lib/mysql:rw,nosuid,size=512m,uid=999,gid=999", "--tmpfs", "/run/mysqld:rw,nosuid,size=8m",
            "--tmpfs", "/tmp:rw,nosuid,size=64m", "--tmpfs", "/var/log/cvm:rw,nosuid,size=128m,mode=0777",
            "-e", "MARIADB_ROOT_PASSWORD=" + self._secrets["root"], "-e", "MARIADB_DATABASE=wordpress",
            "-e", "MARIADB_USER=wp", "-e", "MARIADB_PASSWORD=" + self._secrets["db"],
            "-e", "MARIADB_AUTO_UPGRADE=0"], DB_CAPS, "512m", "1", 256, db_command)
        home = "define('WP_HOME','http://wp');define('WP_SITEURL','http://wp');"
        if self.keep:
            # Through the relay the owner's browser asks for cvm-<run>.localhost:<port>; links must follow it.
            # The harness's own requests carry Host: wp and see the same site as an unkept run.
            home = (r"$cvm_host=(isset($_SERVER['HTTP_HOST'])&&preg_match('/^cvm-%s\.localhost:[0-9]{2,5}$/',"
                    r"$_SERVER['HTTP_HOST']))?$_SERVER['HTTP_HOST']:'wp';"
                    r"define('WP_HOME','http://'.$cvm_host);define('WP_SITEURL','http://'.$cvm_host);" % self._tag)
        extra = home + ("define('DISABLE_WP_CRON',true);define('WP_AUTO_UPDATE_CORE',false);"
                        "define('FS_METHOD','direct');")
        self._start("wp", self.wp_image, "wp", [
            "--tmpfs", WP_PATH + ":rw,nosuid,size=768m", "--tmpfs", "/tmp:rw,nosuid,size=256m",
            "--tmpfs", "/run/apache2:rw,nosuid,size=8m", "--tmpfs", "/var/lock/apache2:rw,nosuid,size=4m",
            "-e", "WORDPRESS_DB_HOST=db", "-e", "WORDPRESS_DB_USER=wp", "-e", "WORDPRESS_DB_NAME=wordpress",
            "-e", "WORDPRESS_DB_PASSWORD=" + self._secrets["db"], "-e", "WORDPRESS_CONFIG_EXTRA=" + extra],
            WP_CAPS, "1g", "2", 512)
        self._start_runner()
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

    def _wait_db(self):
        env = ("MYSQL_PWD=" + self._secrets["db"],)
        self._wait_for(lambda: self._exec("db", ["mariadb", "-uwp", "wordpress", "-e", "select 1"], env=env)[0] == 0,
                       "MariaDB did not become ready", seconds=120)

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
        logins = [{"role": "administrator", "user": "cvm_administrator", "password": password}]
        for role in ROLES[:-1]:
            secret = secrets.token_hex(12)
            out = self.wp("user", "create", "cvm_" + role, "cvm_%s@example.test" % role, "--role=" + role,
                          "--user_pass=" + secret, "--porcelain")
            self.users[role] = int(out.strip())
            logins.append({"role": role, "user": "cvm_" + role, "password": secret})
        if self.keep:
            # Throwaway passwords of a disposable site, shown to its owner so they can log in as each role.
            self.logins = logins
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
