"""Sandbox service for dynamic confirmation: runs one validated spec in a disposable offline sandbox (WordPress, or a
page of a standalone PHP application), or starts a standalone application in such a sandbox and keeps it open.
It also runs a PoC against a kept sandbox: the file that it renders from a validated plan, or the script that the
operator edited. That script is the only code it receives. It runs only in the locked container of
confirm_sandbox.run_script, never in this process.

Runs as the Compose `sandbox` service, the only component that drives Docker (through the mounted Docker socket).
It reads the retained upload from the revisions volume and answers the review broker on confirm_link's socket.
"""

import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import time
import urllib.parse

from codevisor.sandbox import confirm_environment as environment
from codevisor.sandbox import confirm_plugin as plugin
from codevisor.sandbox import confirm_sandbox as sandbox_module
from codevisor.sandbox.confirm_link import ADDRESS, ConfirmLink
from codevisor.sandbox.confirm_protocol import (CONFIRM_TIMEOUT, LIMITS, MAX_OBSERVATIONS, MAX_OPEN_SANDBOXES, PAGE_ROUTE, PAGE_TEMPLATE,
                              RUN_ID, SAVED_DATABASE_LIMIT, make_result, make_start_result, schema_label, validate_run_request, validate_sandbox, validate_start_request,
                              validate_transcript)
from codevisor.sandbox import poc_plan
from codevisor.sandbox.confirm_standalone import StandaloneSandbox, site_files, site_target

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = "confirmations"
DEPENDENCY_DIR = ROOT / "inputs" / "dependencies"
UPLOAD_DIR = ROOT / "uploads" / "user_upload"
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_EVIDENCE_FILE = 8 * 1024 * 1024
MAX_EVIDENCE_FILES = 200
SANDBOX_SECONDS = CONFIRM_TIMEOUT - 240
# Start problems of a standalone application that the owner must solve before a test can run.
NOT_READY = ("sql_import_failed", "unusable_archive")
PROBLEM_CODES = {"keys", "identity", "finding", "size", "malformed"}


class Outcome(Exception):
    """Stop the run with a protocol outcome."""

    def __init__(self, result, reason, detail=""):
        super().__init__(detail)
        self.result, self.reason, self.detail = result, reason, detail


def utc_stamp(now=None):
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))


def read_upload(request, folder=UPLOAD_DIR):
    """The retained upload from the revisions volume, capped at 64 MiB. Revision and archive names are validated
    by validate_run_request, so the path stays inside the folder."""
    try:
        with open(Path(folder) / request["revision"] / request["archive"], "rb") as handle:
            data = handle.read(MAX_ARCHIVE + 1)
    except OSError:
        raise Outcome("harness_error", "sandbox_failed", "The retained upload could not be read")
    if len(data) > MAX_ARCHIVE:
        raise Outcome("harness_error", "sandbox_failed", "Archive exceeds the size limit")
    if not data:
        raise Outcome("harness_error", "sandbox_failed", "The retained upload could not be read")
    return data


def safe_relative(name):
    """PurePosixPath for an evidence file name, or None when it could leave the run folder."""
    if not isinstance(name, str) or not name or "\\" in name or "\x00" in name or ":" in name:
        return None
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        return None
    return path


class Evidence:
    def __init__(self, root, revision, finding, run_id, now=None):
        self.root, self.revision, self.finding = Path(root), revision, finding
        self.run_id = run_id
        self.stamp = utc_stamp(now)
        self.relative = "%s/%s/%s/%s-%s" % (EVIDENCE_DIR, revision, finding, self.stamp, run_id[:8])
        self.folder = self.root.joinpath(*self.relative.split("/"))
        self.skipped = []

    def write(self, files):
        base = self.folder.resolve()
        base.mkdir(parents=True, exist_ok=True)
        for count, (name, content) in enumerate(sorted(files.items())):
            relative = safe_relative(name)
            data = content.encode("utf-8") if isinstance(content, str) else content
            if relative is None or count >= MAX_EVIDENCE_FILES or not isinstance(data, bytes) \
                    or len(data) > MAX_EVIDENCE_FILE:
                self.skipped.append(str(name)[:80])
                continue
            target = (base / Path(*relative.parts)).resolve()
            if base not in target.parents:
                self.skipped.append(str(name)[:80])
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

    def update_index(self, summary):
        path = self.root / EVIDENCE_DIR / self.revision / "index.json"
        try:
            index = json.loads(path.read_text(encoding="utf-8"))
            runs = index["runs"] if isinstance(index, dict) and isinstance(index.get("runs"), list) else []
        except (OSError, ValueError, KeyError):
            runs = []
        runs.append({"finding": self.finding, "run": self.relative, "run_id": self.run_id,
                     "result": summary["result"], "reason": summary["reason"], "time": self.stamp})
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps({"schema": 1, "revision": self.revision, "runs": runs}, indent=2),
                             encoding="utf-8")
        os.replace(temporary, path)


def _json(value):
    return json.dumps(value, indent=2, sort_keys=True, default=str)


class Helper:
    def __init__(self, *, root=ROOT, fetch=None, runner=None, dependency_dir=DEPENDENCY_DIR, rebuild=False,
                 harness_loader=None, sandbox_factory=sandbox_module.Sandbox, prepare=None, now=time.time,
                 log=lambda line: None, standalone_factory=StandaloneSandbox, prepare_app=None):
        self.root = Path(root)
        self.fetch = fetch
        self.runner = runner or sandbox_module.run_docker
        self.dependency_dir = Path(dependency_dir)
        self.rebuild = rebuild
        self.harness_loader = harness_loader or (lambda: importlib.import_module("codevisor.sandbox.confirm_harness"))
        self.sandbox_factory = sandbox_factory
        self.prepare = prepare or (lambda headers, php: environment.prepare(
            headers, php, runner=lambda args, timeout=1800, data=None: self._env_runner(args, timeout, data),
            rebuild=self.rebuild, log=log))
        self.standalone_factory = standalone_factory
        self.prepare_app = prepare_app or (lambda php: environment.prepare_app(
            php, runner=lambda args, timeout=1800, data=None: self._env_runner(args, timeout, data),
            rebuild=self.rebuild, log=log))
        self.now = now
        self.log = log

    def _env_runner(self, args, timeout, data):
        code, out, err = self.runner(args, data, timeout)
        return code, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")

    # One run ---------------------------------------------------------------------------------------------

    def handle(self, request):
        """Always returns a validated result dict; never raises and never echoes request contents."""
        started = time.monotonic()
        run_id = request.get("run_id") if isinstance(request, dict) else None
        if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{32}", run_id):
            return make_result("0" * 32, "harness_error", "invalid_response", "Malformed run request")
        problem = validate_run_request(request)
        if problem:
            if problem in PROBLEM_CODES:
                return make_result(run_id, "harness_error", "invalid_response", "Malformed run request")
            return make_result(run_id, "not_testable", "spec_rejected", problem)
        state = {"evidence": None, "environment": None, "record": {}, "files": {}, "info": {}, "sandbox": None}
        if request.get("keep") is True:
            state["sandbox"] = {"state": "not_kept", "reason": "The test did not finish, so no sandbox was kept."}
        try:
            page = request["spec"]["template"] == PAGE_TEMPLATE
            result = self._run_page(request, state) if page else self._run(request, state)
        except Exception as error:
            outcome, reason, detail = self._failure(error)
            result = {"result": outcome, "reason": reason, "detail": detail, "observations": [], "evidence": {}}
        duration = int((time.monotonic() - started) * 1000)
        return self._finish(request, state, result, duration)

    def _run(self, request, state):
        data = self.fetch(request)
        if hashlib.sha256(data).hexdigest() != request["archive_sha256"]:
            raise Outcome("not_testable", "digest_mismatch", "The retained upload does not match its recorded digest")
        state["evidence"] = Evidence(self.root, request["revision"], request["finding"]["id"], request["run_id"],
                                     self.now())
        state["info"]["archive"] = {"name": request["archive"], "sha256": request["archive_sha256"],
                                    "bytes": len(data)}
        try:
            inspected = plugin.inspect_upload(data, request["archive"])
        except plugin.PluginError as error:
            raise Outcome("not_testable", "no_plugin_header", "Unusable archive: %s" % error)
        if inspected["outcome"] != "ok":
            names = ", ".join(root["main_file"] for root in inspected["roots"])[:200]
            raise Outcome("not_testable", inspected["outcome"], names)
        root = inspected["root"]
        state["info"]["plugin"] = {key: root[key] for key in ("dir", "main_file", "slug", "headers", "sources")}
        dependencies = self._dependencies(root["headers"], state)
        try:
            package = plugin.build_package(data, request["archive"], root)
        except plugin.PluginError as error:
            raise Outcome("not_testable", "incomplete_plugin", str(error))
        # The operator's choice in Studio wins over the spec author's; neither means the plugin headers decide.
        if request.get("php"):
            php, source = request["php"], "operator"
        elif request["spec"].get("php"):
            php, source = request["spec"]["php"], "test plan"
        else:
            php, source = None, "plugin headers"
        try:
            env = self.prepare(root["headers"], php)
        except environment.BuildError as error:
            if error.missing:
                raise Outcome("not_testable", "unsupported_environment", str(error)[:LIMITS["detail"]])
            raise Outcome("harness_error", "sandbox_failed", str(error)[:LIMITS["detail"]])
        state["environment"] = dict(env, php_source=source)
        try:
            harness = self.harness_loader()
        except ImportError:
            raise Outcome("harness_error", "sandbox_failed", "harness unavailable")
        keep = self._keep(request, state)
        options = {"keep": True} if keep else {}
        box = self.sandbox_factory(
            request["run_id"], wp_image=env["images"]["wordpress"]["tag"], db_image=env["images"]["mariadb"]["tag"],
            runner_image=env["images"]["runner"]["tag"], plugin_zip=package, plugin_slug=root["slug"],
            php_only=inspected["php_only"], dependencies=dependencies, runner=self.runner,
            mu_plugin_dir=getattr(harness, "MU_PLUGIN_DIR", None), max_seconds=SANDBOX_SECONDS, **options)
        try:
            with box as live:
                state["info"]["sandbox"] = live.setup_info
                outcome = harness.run_test(live, request["spec"], request["finding"], request["run_id"])
                if keep:
                    self._open_after_test(live, state)
        finally:
            state["files"]["logs/setup.log"] = box.setup_log()
            state["info"]["sandbox"] = getattr(box, "setup_info", {})
        return outcome

    def _keep(self, request, state):
        """True when the sandbox stays open after this test."""
        if request.get("keep") is not True:
            return False
        if len(sandbox_module.list_kept(self.runner)) < MAX_OPEN_SANDBOXES:
            return True
        state["sandbox"] = {"state": "not_kept",
                            "reason": "%d sandboxes are already open. End one in Studio to keep the next."
                                      % MAX_OPEN_SANDBOXES}
        return False

    @staticmethod
    def _open_after_test(live, state):
        try:
            state["sandbox"] = live.open_for_owner()
        except sandbox_module.SandboxError as error:
            state["sandbox"] = {"state": "not_kept", "reason": (
                "The sandbox could not be opened on this computer, so it was removed: %s"
                % " ".join(str(error).split()))[:LIMITS["reason"]]}

    def _run_page(self, request, state):
        """Test one page of a standalone application. The supplied database is not changed before the test."""
        app, entry = request["app"], next(item for item in request["finding"]["entries"]
                                          if item["id"] == request["spec"]["entry_id"])
        target = site_target(entry["path"], app)
        route = entry.get("route")
        if (target is None or not target.startswith("html/")) and isinstance(route, str) and PAGE_ROUTE.fullmatch(route):
            target = "html/" + route
        if target is None or not target.startswith("html/"):
            raise Outcome("not_testable", "no_request", "The web server of the application does not serve the page %s"
                          % entry["path"][-200:])
        try:
            harness = self.harness_loader()
        except ImportError:
            raise Outcome("harness_error", "sandbox_failed", "harness unavailable")
        box = None
        try:
            box = self._application(request, state, request["finding"]["id"], keep=self._keep(request, state))
            with box as live:
                outcome = harness.run_page_test(live, request["spec"], request["finding"], request["run_id"],
                                                "/" + urllib.parse.quote(target[len("html/"):]),
                                                request.get("schema_check"))
                if live.keep:
                    self._open_after_test(live, state)
                    if outcome.get("logins") and state["sandbox"]["state"] == "open":
                        state["sandbox"] = dict(state["sandbox"], logins=outcome["logins"])
        except (Outcome, sandbox_module.SandboxError) as error:
            if error.reason in NOT_READY:
                raise Outcome("not_testable", "site_not_ready", str(error))
            raise
        finally:
            if box is not None:
                state["files"]["logs/setup.log"] = box.setup_log()
                state["info"]["sandbox"] = getattr(box, "setup_info", {})
        return outcome

    def _failure(self, error):
        """(result, reason, detail) for an exception that stopped a run or a start."""
        if isinstance(error, (Outcome, sandbox_module.SandboxError)):
            return error.result, error.reason, str(error)
        if isinstance(error, (subprocess.TimeoutExpired, TimeoutError)):
            return "harness_error", "timeout", "Run timed out"
        self.log("unexpected %s" % type(error).__name__)
        return "harness_error", "sandbox_failed", "Unexpected %s" % type(error).__name__

    # One standalone application --------------------------------------------------------------------------

    def start(self, request):
        """Start a standalone application and keep its sandbox open. Always returns a validated start result."""
        started = time.monotonic()
        run_id = request.get("run_id") if isinstance(request, dict) else None
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            return make_start_result("0" * 32, "failed", "invalid_response", "Malformed start request")
        problem = validate_start_request(request)
        if problem:
            return make_start_result(run_id, "failed", "invalid_response",
                                     "Malformed start request" if problem in PROBLEM_CODES else problem)
        state = {"evidence": None, "environment": None, "record": {}, "box": None, "info": {}}
        sandbox, reason, detail = None, None, ""
        try:
            sandbox = self._open_application(request, state)
        except Exception as error:
            _, reason, detail = self._failure(error)
        return self._finish_start(request, state, sandbox, reason, detail[:LIMITS["detail"]],
                                  int((time.monotonic() - started) * 1000))

    def _open_application(self, request, state):
        if len(sandbox_module.list_kept(self.runner)) >= MAX_OPEN_SANDBOXES:
            raise Outcome("harness_error", "too_many_sandboxes",
                          "%d sandboxes are already open. End one in Studio, then start this application."
                          % MAX_OPEN_SANDBOXES)
        state["box"] = box = self._application(request, state, "site", keep=True, schema_check=request.get("schema_check"))
        with box as live:
            return live.open_for_owner()

    def _application(self, request, state, subject, **options):
        """The sandbox of the request's application, not started. Records the evidence folder and the environment."""
        app, run_id = request["app"], request["run_id"]
        data = self.fetch(request)
        if hashlib.sha256(data).hexdigest() != request["archive_sha256"]:
            raise Outcome("not_testable", "digest_mismatch", "The retained upload does not match its recorded digest")
        state["evidence"] = Evidence(self.root, request["revision"], subject, run_id, self.now())
        state["info"]["archive"] = {"name": request["archive"], "sha256": request["archive_sha256"],
                                    "bytes": len(data)}
        try:
            members = plugin.members_for(data, request["archive"], lambda name: (
                name == app["sql_file"] or site_target(name, app) is not None))
        except plugin.PluginError as error:
            raise Outcome("not_testable", "unusable_archive", "Unusable archive: %s" % error)
        files = site_files(members, app)
        sql = None
        if "saved_database" in app:
            sql = self._saved_database(request["revision"], app["saved_database"])
        elif app["sql_file"] is not None:
            sql = members.get(app["sql_file"])
            if sql is None:
                raise Outcome("not_testable", "unusable_archive", "The upload has no file %s" % app["sql_file"])
        try:
            env = self.prepare_app(app["php"])
        except environment.BuildError as error:
            raise Outcome(*(("not_testable", "unsupported_environment") if error.missing
                            else ("harness_error", "sandbox_failed")), str(error))
        state["environment"] = {"php": env["php"], "mariadb": env["mariadb"], "url_path": app["url_path"],
                                **{key: app[key] for key in ("php_source", "sql_mode", "sql_server", "sql_file")}}
        if "setup_files" in app:
            state["environment"]["setup_files"] = ", ".join(item["path"] for item in app["setup_files"])
        if "saved_database" in app:
            state["environment"]["saved_database"] = app["saved_database"]
        database = app["database"] and {key: value for key, value in app["database"].items() if key != "password"}
        state["record"] = {**env, **state["environment"], "web_root": app["web_root"], "database": database}
        return self.standalone_factory(
            run_id, app_image=env["images"]["app"]["tag"], db_image=env["images"]["mariadb"]["tag"],
            runner_image=env["images"]["runner"]["tag"], app=app, files=files, sql=sql, runner=self.runner,
            max_seconds=SANDBOX_SECONDS, **options)

    def _saved_folder(self, revision):
        return self.root / EVIDENCE_DIR / revision / "saved-database"

    def _saved_database(self, revision, digest):
        try:
            data = (self._saved_folder(revision) / (digest + ".sql")).read_bytes()
        except OSError:
            data = None
        if data is None or hashlib.sha256(data).hexdigest() != digest:
            raise Outcome("harness_error", "sql_import_failed", "The saved database is missing or changed. Use the "
                          "supplied database, or save it again")
        return data

    def save_database(self, request):
        """Keep the database of an open application for later starts: {"saved": {"sha256", "bytes"} or None, "detail"}."""
        try:
            data = sandbox_module.dump_database(request["run_id"], request["database"], SAVED_DATABASE_LIMIT, self.runner)
            digest = hashlib.sha256(data).hexdigest()
            folder = self._saved_folder(request["revision"])
            folder.mkdir(parents=True, exist_ok=True)
            # The last saved file stays until Studio has recorded the new one. Older files go.
            for old in sorted(folder.glob("*.sql"), key=lambda path: path.stat().st_mtime)[:-1]:
                old.unlink()
            temporary = folder / (digest + ".tmp")
            temporary.write_bytes(data)
            os.replace(temporary, folder / (digest + ".sql"))
        except sandbox_module.SandboxError as error:
            return {"saved": None, "detail": str(error)[:LIMITS["detail"]]}
        except (OSError, subprocess.SubprocessError) as error:
            self.log("saving a database failed: %s" % type(error).__name__)
            return {"saved": None, "detail": "The sandbox service could not save the database."}
        return {"saved": {"sha256": digest, "bytes": len(data)}, "detail": ""}

    def _finish_start(self, request, state, sandbox, reason, detail, duration):
        evidence, box, run_id = state["evidence"], state["box"], request["run_id"]
        status = "open" if sandbox is not None else "failed"
        setup_log = box.setup_log() if box is not None else ""
        schema = getattr(box, "schema", None)
        fields = {"environment": state["environment"], "setup_log": setup_log, "schema": schema,
                  "evidence_path": evidence.relative if evidence is not None else None, "duration_ms": duration}
        # Validate before the evidence is written, so that the run index never says "open" for a closed sandbox.
        try:
            answer = make_start_result(run_id, status, reason, detail, sandbox=sandbox, **fields)
        except ValueError:
            # Never leave a sandbox open that nobody can reach or end.
            self.close(run_id)
            status, reason, detail = "failed", "invalid_response", "The sandbox details were unusable."
            answer = make_start_result(run_id, status, reason, detail)
        if evidence is not None:
            summary = {"schema": 1, "run_id": run_id, "revision": request["revision"], "finding": "site",
                       "state": status, "reason": reason, "detail": detail, "duration_ms": duration,
                       "started": evidence.stamp, "archive": state["info"]["archive"]}
            record = dict(state["record"], egress=(getattr(box, "setup_info", None) or {}).get("egress"))
            try:
                evidence.write({"environment.json": _json(record), "summary.json": _json(summary),
                                "logs/setup.log": setup_log,
                                **({"schema.json": _json(schema)} if schema is not None else {})})
                evidence.update_index({"result": status, "reason": reason})
            except OSError:
                answer["evidence_path"] = None
                self.log("evidence could not be written")
        return answer

    def poc(self, request):
        """Run a PoC in the kept sandbox: the file of the request's plan, or the operator's `script`. Only the file of
        the plan can say that it reproduced the finding. Always returns a validated PoC result; never raises."""
        started = time.monotonic()
        run_id = request.get("run_id") if isinstance(request, dict) else None
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            return poc_plan.make_poc_result("0" * 32, "error", "Malformed PoC request")
        digest = exit_code = None
        requests = []
        try:
            if poc_plan.validate_poc_request(request) is not None:
                return poc_plan.make_poc_result(run_id, "error", "Malformed PoC request")
            custom = request["script"] is not None
            script = request["script"] if custom else poc_plan.render(request["plan"])
            digest = hashlib.sha256(script.encode()).hexdigest()
            values, account = request["values"], request["account"]
            # The --name=value form: a value that starts with "-" is not read as an option.
            args = ["--target=http://wp/" + request["folder"]]
            args += ["%s=%s" % (option, values[key]) for key, option in
                     (("POST_ID", "--post-id"), ("MARKER_FILE", "--file"), ("EXPECT", "--expect")) if key in values]
            if account:
                args.append("--user=" + account["user"])
            args.append("--yes")
            ran = sandbox_module.run_script(run_id, script, args, account["password"] if account else None,
                                            self.runner)
            if ran is None:
                state, output = "missing", "No kept sandbox has this run id."
            else:
                code, output, requests = ran
                if code is None:
                    state = "timeout"
                elif code < 0:  # A signal stopped the docker CLI: the script did not end by itself.
                    state = "error"
                else:
                    exit_code = code
                    state = "finished" if custom else "error"
                    expected = {0: ("reproduced", "RESULT: reproduced"),
                                1: ("not_reproduced", "RESULT: not reproduced")}
                    if not custom and code in expected and output.rstrip().split("\n")[-1] == expected[code][1]:
                        state = expected[code][0]
        except Exception as error:
            self.log("PoC run failed: %s" % type(error).__name__)
            state, output = "error", "The sandbox service could not run the PoC."
        # The end of a long output has the result and the account to remove.
        return poc_plan.make_poc_result(run_id, state, output[-poc_plan.POC_OUTPUT:], digest,
                                        int((time.monotonic() - started) * 1000), exit_code, requests)

    def close(self, run_id):
        """Remove a kept sandbox (or whatever is left of the run). Idempotent."""
        return sandbox_module.close_kept(run_id, self.runner)

    def running(self, run_id):
        """True when the run's sandbox containers run. Raises OSError when Docker does not answer."""
        try:
            return sandbox_module.sandbox_running(run_id, self.runner)
        except sandbox_module.SandboxError as error:
            raise OSError(str(error)) from error

    def query_log(self, run_id, search):
        """A kept sandbox's newest query-log entries ({"log", "matched", "shown"}), or None if it is not kept."""
        return sandbox_module.read_query_log(run_id, search, self.runner)

    def _dependencies(self, headers, state):
        found, record = [], []
        for slug in plugin.split_requires_plugins(headers.get("requires_plugins")):
            hit = plugin.find_dependency(self.dependency_dir, slug)
            if hit is None:
                raise Outcome("not_testable", "missing_dependency", slug[:80])
            data = (self.dependency_dir / hit["file"]).read_bytes()
            try:
                inspected = plugin.inspect_upload(data, hit["file"])
                if inspected["outcome"] != "ok":
                    raise plugin.PluginError(inspected["outcome"])
                zipped = plugin.build_package(data, hit["file"], inspected["root"], slug=slug)
            except plugin.PluginError as error:
                raise Outcome("not_testable", "missing_dependency", "%s: %s" % (slug[:60], error))
            found.append({"slug": slug, "zip": zipped})
            record.append({"slug": slug, "file": hit["file"], "sha256": hashlib.sha256(data).hexdigest(),
                           "version": inspected["root"]["headers"].get("version")})
        state["info"]["dependencies"] = record
        return found

    # Result and evidence ---------------------------------------------------------------------------------

    def _finish(self, request, state, result, duration):
        evidence, run_id = state["evidence"], request["run_id"]
        outcome, reason = result.get("result"), result.get("reason")
        try:
            make_result(run_id, outcome, reason)
        except (ValueError, TypeError):
            result = {"result": "harness_error", "reason": "invalid_response",
                      "detail": "The harness returned an unusable result", "observations": [], "evidence": {}}
        observations = [{"label": str(item.get("label", ""))[:80], "text": str(item.get("text", ""))[:400]}
                        for item in (result.get("observations") or []) if isinstance(item, dict)][:MAX_OBSERVATIONS]
        detail = str(result.get("detail") or "")[:LIMITS["detail"]]
        env = state["environment"]
        page = "app" in request
        compact = env if page else self._compact_environment(env, state["info"])
        schema, access = result.get("schema"), result.get("access")
        path = None
        if evidence is not None:
            files = dict(result.get("evidence") or {})
            files.update(state["files"])
            summary = {"schema": 1, "run_id": run_id, "revision": request["revision"],
                       "finding": request["finding"]["id"], "result": result["result"], "reason": result["reason"],
                       "detail": detail, "observations": observations, "duration_ms": duration,
                       "started": evidence.stamp, "archive": state["info"].get("archive")}
            if schema is not None:
                summary["label"] = schema_label(result["result"], schema, state["environment"])
                files["schema.json"] = _json(schema)
            if access is not None:
                summary["access"] = access
            files.setdefault("spec.json", _json(request["spec"]))
            files["summary.json"] = _json(summary)
            files["environment.json"] = _json({
                **state["record"], "archive": state["info"].get("archive"),
                "egress": (state["info"].get("sandbox") or {}).get("egress")} if page else {
                **(env or {}), "plugin": {**(compact or {}).get("plugin", {}), **(state["info"].get("plugin") or {})},
                "dependencies": state["info"].get("dependencies", []),
                "egress": (state["info"].get("sandbox") or {}).get("egress"),
                "archive": state["info"].get("archive")})
            try:
                evidence.write(files)
                if evidence.skipped:
                    summary["skipped_evidence"] = evidence.skipped
                    (evidence.folder / "summary.json").write_text(_json(summary), encoding="utf-8")
                evidence.update_index(summary)
                path = evidence.relative
            except OSError:
                self.log("evidence could not be written")
        transcript = result.get("transcript") if isinstance(result.get("transcript"), dict) else None
        if transcript is not None:
            transcript = dict(transcript, setup_log=state["files"].get("logs/setup.log", "")[-16000:])
            try:
                validate_transcript(transcript)
            except (ValueError, TypeError):
                transcript = None
        sandbox = state.get("sandbox")
        try:
            validate_sandbox(sandbox) if sandbox is not None else None
        except (ValueError, TypeError):
            sandbox = {"state": "not_kept", "reason": "The kept sandbox's details were unusable."}
        try:
            return make_result(run_id, result["result"], result["reason"], detail, environment=compact,
                               observations=observations, evidence_path=path, duration_ms=duration,
                               transcript=transcript, sandbox=sandbox, schema=schema, access=access)
        except ValueError:
            return make_result(run_id, result["result"], result["reason"], detail, environment=compact,
                               observations=observations, evidence_path=path, duration_ms=duration, sandbox=sandbox,
                               schema=schema, access=access)

    @staticmethod
    def _compact_environment(env, info):
        if not env:
            return None
        headers = (info.get("plugin") or {}).get("headers") or {}
        return {"wordpress": env["wordpress"], "php": env["php"], "mariadb": env["mariadb"],
                "wp_line": env["wp_line"], "php_source": env.get("php_source"),
                "plugin": {"name": headers.get("name"), "version": headers.get("version"),
                           "slug": (info.get("plugin") or {}).get("slug")},
                "dependencies": [item["slug"] for item in info.get("dependencies", [])]}


def status():
    docker = shutil.which("docker")
    code = environment.run_docker(["version", "--format", "{{.Server.Version}}"], timeout=30) if docker else None
    images = {tag: bool(environment.image_id(tag)) for tag in
              (environment.RUNNER_TAG, environment.MARIADB_IMAGE)} if code and code[0] == 0 else {}
    return {"docker": bool(docker), "daemon": bool(code and code[0] == 0), "images": images,
            "dependencies": sorted(item.name for item in DEPENDENCY_DIR.glob("*.zip")) if DEPENDENCY_DIR.is_dir() else []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--status", action="store_true", help="Print Docker and image state, then exit")
    parser.add_argument("--rebuild", action="store_true", help="Rebuild images instead of reusing local tags")
    parser.add_argument("--run-file", help="Run one request JSON file locally (needs --archive)")
    parser.add_argument("--archive", help="Local archive for --run-file")
    parser.add_argument("--keep", action="store_true", help="With --run-file, keep the sandbox open afterwards")
    parser.add_argument("--list-open", action="store_true", help="Print the run ids of kept sandboxes, then exit")
    parser.add_argument("--close", metavar="RUN_ID", help="Remove one kept sandbox, then exit")
    parser.add_argument("--close-all", action="store_true", help="Remove every kept sandbox, then exit")
    args = parser.parse_args()
    if args.list_open or args.close or args.close_all:
        if args.close and not RUN_ID.fullmatch(args.close):
            parser.error("--close needs a 32-character run id")
        runs = sandbox_module.list_kept() if (args.list_open or args.close_all) else [args.close]
        if args.list_open:
            print(json.dumps(runs))
            return
        for run in runs:
            print("Removed %d resources of %s." % (sandbox_module.close_kept(run), run))
        return
    if not shutil.which("docker"):
        parser.error("Install Docker.")
    if args.status:
        print(json.dumps(status()))
        return
    if args.run_file:
        if not args.archive:
            parser.error("--run-file needs --archive")
        request = json.loads(Path(args.run_file).read_text(encoding="utf-8"))
        if args.keep:
            request["keep"] = True
        local = Path(args.archive).read_bytes()
        helper = Helper(fetch=lambda _request: local, rebuild=args.rebuild, log=print)
        sandbox_module.sweep()
        print(json.dumps(helper.handle(request), indent=2))
        return
    # Only this service drives sandboxes, so leftovers of a run cut short by a restart are removed first.
    removed = sandbox_module.sweep()
    if removed:
        print("Removed %d stale sandbox resources." % removed, flush=True)
    os.umask(0o077)
    Path(ADDRESS).unlink(missing_ok=True)
    with ConfirmLink(Helper(fetch=read_upload, rebuild=args.rebuild)) as link:
        print("Sandbox service ready.", flush=True)
        link.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
