"""Records, worker job and queueing for "Start sandbox" of a standalone PHP application.

The worker detects how an upload starts and saves that in the project record. Studio saves the owner's choice
and login steps there. The job builds the start plan, sends it to the sandbox service through the broker and saves the answer in
the site record. Ending a sandbox and its query log use finding_confirm with the site's run id. Database
passwords and request or result content are never logged.
"""

from hashlib import sha256
import json
import logging
import os
import time
import uuid
from pathlib import Path

import rq
from redis import RedisError

from codevisor.pipeline.revision_store import RevisionStore
from codevisor.sandbox import finding_confirm
from codevisor.sandbox.confirm_environment import RECOMMENDED_PHP
from codevisor.sandbox.confirm_plugin import read_members
from codevisor.sandbox.confirm_protocol import (CONFIRM_MAX_RESPONSE, CONFIRM_TIMEOUT, ENV_NAME, LIMITS, PHP_CHOICES,
                                                START_MAX_REQUEST, database_problem, login_steps_problem,
                                                saved_database_problem, setup_files_problem, validate_app,
                                                validate_start_request,
                                                validate_start_result)

PROJECT_NAME = ".project.json"
SITE_NAME = ".site-sandbox.json"
CHOICES = ("automatic", "wordpress_plugin", "standalone")
SITE_STATES = ("queued", "running", "open", "failed", "ended")
SITE_KEYS = ("state", "run_id", "reason", "detail", "sandbox", "environment", "setup_log", "schema_report", "started",
             "finished", "updated")
# The longest a job can live: it waits for a busy service to end the earlier sandbox and to start the new one.
JOB_TIMEOUT = 3 * CONFIRM_TIMEOUT + 600
MEMBER_SUFFIXES = (".php", ".sql", ".json", ".htaccess", ".txt", ".md")
# Values that the sandbox chooses for settings that the application reads only from the environment.
ENV_DEFAULTS = {"host": "localhost", "port": 3306, "user": "app", "password": "", "name": "app"}
log = logging.getLogger(__name__)


def _read_json(path):
    try:
        if path.is_symlink():
            return None
        return json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return None


def _encode(document):
    return json.dumps(document, separators=(",", ":")).encode("utf-8")


# The project record ----------------------------------------------------------------------------------------


def read_record(folder):
    """The saved project record, or None."""
    record = _read_json(Path(folder) / PROJECT_NAME)
    if not isinstance(record, dict) or record.get("schema") != 1 or record.get("choice") not in CHOICES \
            or not isinstance(record.get("archive_sha256"), str) or not isinstance(record.get("settings"), dict) \
            or not isinstance(record.get("detected"), dict) or not isinstance(record["detected"].get("type"), str) \
            or not isinstance(record.get("app"), (dict, type(None))):
        return None
    return record


def saved_login(record):
    """The owner's saved login steps when they are usable, else None."""
    steps = ((record or {}).get("settings") or {}).get("login")
    return None if login_steps_problem(steps) else steps


def saved_setup_files(record):
    """The owner's saved setup files, with paths from the page folder, when they are usable, else []."""
    files = ((record or {}).get("settings") or {}).get("setup_files")
    return [] if setup_files_problem(files) else files


def saved_database(record):
    """The record of the database that the owner saved, {"sha256", "bytes", "time"}, or None."""
    saved = ((record or {}).get("settings") or {}).get("saved_database")
    return None if saved_database_problem(saved) else saved


def effective_type(record):
    return record["detected"]["type"] if record["choice"] == "automatic" else record["choice"]


def declared_tables(folder):
    """The tables of the SQL file of a standalone application (also none), or None for another type of project.

    It is the file that the owner chose, or else the file that the detection found.
    """
    record = read_record(folder)
    if record is None or effective_type(record) != "standalone":
        return None
    from codevisor.analysis.stored_values import table_columns
    try:
        sql = record["app"]["sql"]
        chosen = record["settings"].get("sql_file", sql["file"] if sql["state"] == "found" else None)
        data, name, _ = _retained_upload(Path(folder))
        if not chosen or name.lower().endswith(".php"):
            return {}
        return table_columns(read_members(data, wanted=lambda path: path == chosen)[chosen].decode("utf-8", "replace"))
    except Exception as error:  # without the tables, the scan only does not know the column types
        log.warning("Could not read the tables of the SQL file (%s)", type(error).__name__)
        return {}


def _wanted(name):
    lower = name.lower()
    return lower.endswith(MEMBER_SUFFIXES) or lower.rsplit("/", 1)[-1] == "style.css"


def _detect(data, name, standalone=False):
    from codevisor.analysis.project_type import detect_project
    members = {name: data} if name.lower().endswith(".php") else read_members(data, wanted=_wanted)
    return detect_project(members, name, standalone=standalone)


def _new_record(data, name, digest):
    detected = dict(_detect(data, name))
    app = detected.pop("app")
    return {"schema": 1, "archive_sha256": digest, "detected": detected, "app": app, "choice": "automatic",
            "settings": {}}


def record_project(folder, upload_path):
    """Worker, at upload: detect the type and save it before the revision is published. Returns the record, or
    None when the detection failed. Never raises."""
    try:
        data = Path(upload_path).read_bytes()
        record = _new_record(data, Path(upload_path).name, sha256(data).hexdigest())
        path = Path(folder) / PROJECT_NAME
        path.unlink(missing_ok=True)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(_encode(record))
        return record
    except Exception as error:  # A detection problem must not fail the upload.
        log.warning("Could not record the project type (%s)", type(error).__name__)


def _retained_upload(folder):
    """(bytes, file name, digest) of the retained upload, or None when it is missing or changed."""
    upload = finding_confirm._upload_record(folder)
    if isinstance(upload, str):
        return None
    try:
        return (folder / upload["file"]).read_bytes(), upload["file"], upload["sha256"]
    except OSError:
        return None


def project_for(store, folder, owner):
    """The project record of the owner's revision; detected and saved when there is none for this upload.

    None when the upload is missing or changed, the revision is not the owner's or detection fails.
    """
    folder = Path(folder)
    if not store.can_prepare_explorer(folder.name, owner):
        return None
    upload = finding_confirm._upload_record(folder)
    if isinstance(upload, str):
        return None
    record = read_record(folder)
    if record is not None and record["archive_sha256"] == upload["sha256"]:
        return record
    retained = _retained_upload(folder)
    if retained is None:
        return None
    try:
        record = _new_record(*retained)
    except Exception as error:  # A detection problem must not fail a page.
        log.warning("Could not detect the project type (%s)", type(error).__name__)
        return None
    try:
        store.update_private_artifact(folder.name, owner, PROJECT_NAME, lambda path: _encode(record))
    except (OSError, ValueError) as error:
        log.warning("Could not save the project type (%s)", type(error).__name__)
    return record


def save_choice(store, folder, owner, choice, settings=None):
    """Save the owner's type choice and settings. Raises ValueError with a sentence for the user.

    `settings` may hold `database`, `sql_file` and `login` (the owner's login steps; None removes them). A key that
    is absent keeps its saved value.
    """
    folder = Path(folder)
    if choice not in CHOICES:
        raise ValueError("Select Automatic, WordPress plugin or Standalone app.")
    record = project_for(store, folder, owner)
    if record is None:
        raise ValueError("The uploaded file of this revision is not available, so the type cannot be saved.")
    if choice == "wordpress_plugin" and record["detected"].get("plugin") is None:
        raise ValueError("This upload does not have one WordPress plugin header, so select a different type.")
    if choice == "standalone" and record["app"] is None:
        retained = _retained_upload(folder)
        if retained is not None:
            try:
                record["app"] = _detect(retained[0], retained[1], standalone=True)["app"]
            except Exception as error:
                log.warning("Could not examine the application (%s)", type(error).__name__)
    record["choice"] = choice
    if settings is not None:
        record["settings"] = _merged_settings(record, settings)
    try:
        store.update_private_artifact(folder.name, owner, PROJECT_NAME, lambda path: _encode(record))
    except PermissionError:
        raise ValueError("This revision is not available.") from None
    except OSError:
        raise ValueError("The choice could not be saved. Try again.") from None
    return record


def _merged_settings(record, settings):
    if not isinstance(settings, dict) or not set(settings) <= {"database", "sql_file", "login", "setup_files", "saved_database"}:
        raise ValueError("The settings are not valid.")
    merged = dict(record["settings"])
    app = record["app"] or {}
    if "database" in settings:
        database = settings["database"]
        if database is None:
            merged.pop("database", None)
        else:
            if isinstance(database, dict) and database.get("password") is None:
                known = merged.get("database") or (app.get("connection") or {}).get("values") or {}
                database = {**database, "password": known.get("password", "")}
            problem = database_problem(database)
            if problem:
                raise ValueError(problem)
            merged["database"] = dict(database)
    if "login" in settings:
        steps = settings["login"]
        if steps is None:
            merged.pop("login", None)
        else:
            problem = login_steps_problem(steps)
            if problem:
                raise ValueError(problem)
            merged["login"] = steps
    if "setup_files" in settings:
        files = settings["setup_files"]
        if files is None:
            merged.pop("setup_files", None)
        else:
            problem = setup_files_problem(files)
            if problem:
                raise ValueError(problem)
            merged["setup_files"] = files
    if "saved_database" in settings:
        saved = settings["saved_database"]
        if saved is None:
            merged.pop("saved_database", None)
        elif saved_database_problem(saved):
            raise ValueError(saved_database_problem(saved))
        else:
            merged["saved_database"] = saved
    if "sql_file" in settings:
        sql_file = settings["sql_file"]
        candidates = (app.get("sql") or {}).get("candidates") or []
        if sql_file is None:
            merged.pop("sql_file", None)
        elif sql_file != "" and sql_file not in [item["path"] for item in candidates]:
            raise ValueError("Select one of the listed SQL files, or select an empty database.")
        else:
            merged["sql_file"] = sql_file
    return merged


# The start plan --------------------------------------------------------------------------------------------


def site_plan(record, php=None):
    """(start plan for the sandbox, []) or (None, sentences that say why the application cannot start)."""
    if effective_type(record) != "standalone":
        return None, ["Set the type of this revision to Standalone app before you start the sandbox."]
    app = record["app"]
    if app is None:
        return None, ["Select Standalone app again, so that the application is examined."]
    if app["unsupported"]:
        return None, [app["unsupported"]]
    if app["web_root"] is None:
        return None, ["Upload the complete application, because no folder with PHP pages was found."]
    problems = []
    settings = record["settings"]
    connection = app["connection"]
    database = settings.get("database")
    if database is not None:
        database = {**connection["values"], **database}
    elif connection["state"] == "resolved":
        values = {**{field: ENV_DEFAULTS[field] for field in connection["env"].values()}, **connection["values"]}
        if values.get("user") is None or values.get("name") is None:
            problems.append("Enter the database settings, because the code does not give all of them.")
        else:
            database = {"host": "localhost", "port": ENV_DEFAULTS["port"], "password": "", **values}
    elif connection["state"] == "ask":
        problems.append("Enter the database host, port, user, password and name.")
    env = {}
    if database is not None:
        env = dict(connection["env"])
        problems.extend("The sandbox cannot set the environment variable %s, so change that name in the code and "
                        "upload again." % name[:64] for name in env if not ENV_NAME.fullmatch(name))

    sql = app["sql"]
    sql_file = None
    if "sql_file" in settings:
        sql_file = settings["sql_file"] or None
    elif sql["state"] == "found":
        sql_file = sql["file"]
    elif sql["state"] == "ask" and (database is not None or connection["state"] != "none"):
        problems.append("Select the SQL file to import, or select an empty database.")
    if database is None:
        sql_file = None
    candidate = next((item for item in sql["candidates"] if item["path"] == sql_file), None) or {}

    if php:
        source = "operator"
        if php not in PHP_CHOICES:
            problems.append("Select one of these PHP versions: %s." % ", ".join(PHP_CHOICES))
    elif candidate.get("php"):
        from codevisor.analysis.project_type import nearest_php
        php, source = nearest_php(candidate["php"]), "sql file"
    else:
        php, source = RECOMMENDED_PHP, "default"
    minimum = app.get("php_minimum")
    if minimum and source != "operator" and PHP_CHOICES.index(php) < PHP_CHOICES.index(minimum):
        php, source = minimum, "composer"
    if problems:
        return None, problems
    plan = {"php": php, "php_source": source, "web_root": app["web_root"], "url_path": app["url_path"],
            "siblings": app["siblings"], "database": database, "env": env, "sql_file": sql_file,
            "sql_mode": candidate.get("sql_mode"), "sql_server": candidate.get("server"),
            **({"config_copy": app["config_copy"]} if app.get("config_copy") else {})}
    if saved_database(record) and database is not None:
        plan["saved_database"] = saved_database(record)["sha256"]
    files = saved_setup_files(record)
    if files:
        prefix = app["web_root"] + "/" if app["web_root"] else ""
        plan["setup_files"] = [{**item, "path": prefix + item["path"]} for item in files]
    problem = validate_app(plan)
    return (None, [problem]) if problem else (plan, [])


def schema_statements(data, name, plan):
    """The `schema_check` part of a start request: the SQL statements of the files that the sandbox gets.

    None when there is no database or the code cannot be read; the application then starts without the check.
    """
    from codevisor.analysis.sql_statements import collect_statements
    from codevisor.sandbox.confirm_standalone import site_target
    if plan["database"] is None:
        return None
    try:
        members = {name: data} if name.lower().endswith(".php") else \
            read_members(data, wanted=lambda path: path.lower().endswith(".php"))
        check = collect_statements({path: text for path, text in members.items()
                                    if text is not None and site_target(path, plan) is not None})
    except Exception as error:  # A problem in the uploaded code must not stop the start.
        log.warning("Could not read the SQL statements (%s)", type(error).__name__)
        return None
    # Keep room for the other parts of the request.
    room = START_MAX_REQUEST - 32 * 1024 - len(_encode(check["creates"])) - len(_encode(plan.get("setup_files", [])))
    kept = []
    for item in check["statements"]:
        room -= len(_encode(item)) + 1
        if room < 0:
            break
        kept.append(item)
    return {**check, "statements": kept, "omitted": check["omitted"] + len(check["statements"]) - len(kept)}


# The site record and its job -------------------------------------------------------------------------------


def site_job_id(name):
    return "site-" + sha256(name.encode("utf-8")).hexdigest()[:40]


def _saved_site(folder):
    document = _read_json(Path(folder) / SITE_NAME)
    if not isinstance(document, dict) or document.get("schema") != 1 or document.get("state") not in SITE_STATES:
        return None
    return {key: document.get(key) for key in SITE_KEYS}


def read_site(folder):
    """The site record as Studio shows it, or None."""
    site = _saved_site(folder)
    if site is None:
        return None
    if site["state"] == "open" and site["run_id"] in finding_confirm.read_closed_sandboxes(folder):
        site["state"] = "ended"
    elif site["state"] in ("queued", "running") \
            and (not isinstance(site["updated"], (int, float)) or time.time() - site["updated"] > JOB_TIMEOUT):
        site.update(state="failed", reason="timeout", detail="The start did not finish. Start the sandbox again.")
    return site


def _site(state, **fields):
    return {**dict.fromkeys(SITE_KEYS), "detail": "", "setup_log": "", "state": state, "updated": time.time(), **fields}


def _open_link(folder):
    """{"run_id", "sandbox"} of the site's earlier sandbox that is still open, else {}."""
    site = _saved_site(folder)
    if site and isinstance(site["sandbox"], dict) and site["sandbox"].get("state") == "open" \
            and site["run_id"] not in finding_confirm.read_closed_sandboxes(folder):
        return {"run_id": site["run_id"], "sandbox": site["sandbox"]}
    return {}


def _save_site(store, folder, owner, site):
    """False when the revision or its owner changed, or the record cannot be written."""
    try:
        store.update_private_artifact(folder.name, owner, SITE_NAME, lambda path: _encode({"schema": 1, **site}))
        return True
    except (OSError, ValueError) as error:
        log.warning("Could not save the sandbox state (%s)", type(error).__name__)
        return False


def site_active(connection, name):
    try:
        return rq.job.Job.fetch(site_job_id(name), connection=connection).get_status() in finding_confirm.ACTIVE_JOBS
    except rq.exceptions.NoSuchJobError:
        return False


def enqueue_site(folder, owner, php=None, repair=False, *, queue):
    """Queue the start of the revision's sandbox. False when one is active or on error."""
    folder = Path(folder)
    store = RevisionStore(folder.parent)
    try:
        if site_active(queue.connection, folder.name):
            return False
        previous = _saved_site(folder)
        if not _save_site(store, folder, owner, _site("queued", started=time.time(), **_open_link(folder))):
            return False
        options = {**({"php": php} if php else {}), **({"repair": True} if repair else {})}
        try:
            queue.enqueue_call(open_site, args=(str(folder), owner), kwargs=options or None,
                               job_id=site_job_id(folder.name), timeout=JOB_TIMEOUT, result_ttl=86400,
                               failure_ttl=86400)
        except (RedisError, OSError, ValueError):
            _save_site(store, folder, owner, previous or _site("failed", reason="helper_unavailable",
                                                               detail="The start could not be queued."))
            raise
    except (RedisError, OSError, ValueError):
        log.warning("Could not confirm the sandbox start enqueue")
        return False
    return True


def _close(socket_path, run_id):
    """close_sandbox, waiting for a service that is busy with another operation."""
    deadline = time.monotonic() + CONFIRM_TIMEOUT
    while (outcome := finding_confirm.close_sandbox(socket_path, run_id)) == "busy" and time.monotonic() < deadline:
        time.sleep(finding_confirm.RETRY_DELAY)
    return outcome


def _start(socket_path, request):
    status, payload = finding_confirm._call(socket_path, "POST", "/confirm/start", request, {}, CONFIRM_MAX_RESPONSE,
                                            CONFIRM_TIMEOUT + 60, busy_wait=CONFIRM_TIMEOUT)
    if status == 200:
        try:
            return validate_start_result(payload, request["run_id"])
        except (ValueError, TypeError, KeyError, RecursionError):
            return {"reason": "invalid_response", "detail": "The sandbox service returned an invalid result."}
    reason, detail = {
        -1: ("timeout", "The sandbox did not start in time."),
        0: ("helper_unavailable", "The sandbox service is not connected."),
        404: ("helper_unavailable", "The sandbox service is not connected."),
        503: ("busy", "The sandbox service is busy with another run."),
        400: ("invalid_response", "The start request was refused."),
    }.get(status, ("sandbox_failed", "The sandbox service failed."))
    return {"reason": reason, "detail": detail}


def open_site(folder, owner, php=None, socket_path=None, repair=False):
    """RQ job: start the application's sandbox. Returns "open", "failed" or "stale".

    `repair`: add the tables and columns that the code uses and the supplied database does not have.
    """
    folder = Path(folder)
    store = RevisionStore(folder.parent)
    started = time.time()
    # The link to an earlier open sandbox stays in the record until that sandbox is closed.
    link = _open_link(folder)
    if not _save_site(store, folder, owner, _site("running", started=started, **link)):
        return "stale"

    def failed(reason, detail, **fields):
        site = _site("failed", reason=reason, detail=detail[:LIMITS["detail"]], started=started,
                     finished=time.time(), **{**fields, **link})
        return "failed" if _save_site(store, folder, owner, site) else "stale"

    record = project_for(store, folder, owner)
    upload = finding_confirm._upload_record(folder)
    if record is None or isinstance(upload, str):
        return failed("digest_mismatch", "The uploaded file is missing, changed or could not be examined.")
    plan, problems = site_plan(record, php)
    if problems:
        return failed("unsupported_environment", " ".join(problems))
    socket_path = socket_path or os.getenv("CODEVISOR_CLOUD_SOCKET")
    if not socket_path or not finding_confirm._wait_for_helper(socket_path, finding_confirm.HELPER_WAIT):
        return failed("helper_unavailable", "The sandbox service is not connected.")
    if link and _close(socket_path, link["run_id"]) == "closed":
        try:
            finding_confirm.mark_sandbox_closed(store, folder.name, owner, link["run_id"])
        except (OSError, ValueError) as error:
            log.warning("Could not record the closed sandbox (%s)", type(error).__name__)
        link = {}
        if not _save_site(store, folder, owner, _site("running", started=started)):
            return "stale"
    request = {"run_id": uuid.uuid4().hex, "revision": folder.name, "archive": upload["file"],
               "archive_sha256": upload["sha256"], "app": plan}
    check = schema_statements((folder / upload["file"]).read_bytes(), upload["file"], plan)
    if check is not None:
        request["schema_check"] = {**check, "repair": repair}
    elif repair:
        return failed("schema_repair_failed", "The SQL statements of the application could not be read.")
    if validate_start_request(request) is not None:
        return failed("invalid_response", "The start request is not valid.")
    result = _start(socket_path, request)
    if result.get("state") != "open":
        return failed(result["reason"], result["detail"], run_id=request["run_id"],
                      environment=result.get("environment"), setup_log=result.get("setup_log", ""),
                      schema_report=result.get("schema"))
    report = result.get("schema")
    # The mark stays with the link: a later start that fails replaces the report, and not this sandbox.
    repaired = {"repaired": True} if report and report["repaired"] else {}
    site = _site("open", run_id=request["run_id"], detail=result["detail"],
                 sandbox={**result["sandbox"], "run_id": request["run_id"], **repaired}, environment=result["environment"],
                 setup_log=result["setup_log"], schema_report=report, started=started, finished=time.time())
    if _save_site(store, folder, owner, site):
        return "open"
    # Without a saved link nobody can open or end this sandbox.
    _close(socket_path, request["run_id"])
    return "stale"
