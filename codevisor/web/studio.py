"""Small, digest-backed display windows for the optional Studio reader."""

import json
import re
import time
from hashlib import sha256
from urllib.parse import urljoin

from codevisor.analysis.taint_engine import function_id
from codevisor.sandbox.confirm_protocol import (LOGIN_PLACEHOLDERS, MAX_CONDITIONS, MAX_LOGIN_STEPS, MAX_SETUP_FILES, PAGE_TEMPLATE, ROLES,
                                                PLACEHOLDER, SANDBOX_URL, SITE_PATH, schema_label, validate_access,
                                                validate_schema_report, validate_schema_use)
from codevisor.sandbox.finding_poc import REASONS as POC_REASONS, current_check, current_plan, current_script
from codevisor.sandbox.operator_tests import RESULTS, script_digest as text_digest
from codevisor.sandbox.poc_plan import GROUPS as POC_GROUPS, POC_STATES, clean_requests, script_digest
from codevisor.sandbox.site_sandbox import saved_database, saved_login, saved_setup_files

RADIUS = 10
# The source view shows a complete file. Only a file with more lines than this has Earlier and Later links.
FILE_RADIUS = 10_000
VARIABLE_LIMIT = 50_000
LINE_BYTES = 720
TOKEN = re.compile(
    r"""(?P<comment>//.*|#.*|/\*.*?\*/)|(?P<string>'[^']*'|"[^"]*")|"""
    r"(?P<keyword><\?php|\b(?:function|return|if|elseif|else|foreach|as|while|echo|class|public|static|new|true|false|null)\b)"
    r"|(?P<variable>\$[a-zA-Z_]\w*)|(?P<call>\b\w+(?=\s*\())"
)


def tokens(text):
    offset = 0
    for match in TOKEN.finditer(text):
        yield "", text[offset:match.start()]
        yield match.lastgroup, match.group()
        offset = match.end()
    yield "", text[offset:]


def source_window(data, span, page_line=None, *, radius=RADIUS):
    """Keep byte offsets authoritative. The PHP listing uses LF for physical lines."""
    focus = span["start_line"]
    line = max(1, (page_line or focus) - radius)
    start = 0
    if line > 1:
        # Avoid allocating a list for every line in a large file.
        for number, match in enumerate(re.finditer(b"\n", data), 1):
            if number == line - 1:
                start = match.end()
                break
        else:
            return None
    rows = []
    for number in range(line, line + 2 * radius + 1):
        end = data.find(b"\n", start)
        end = len(data) if end < 0 else end
        active = span["start_line"] <= number <= span["end_line"]
        left = min(end, max(start, span["start_byte"])) if active else start
        right = min(end, max(left, span["end_byte"])) if active else start
        begin = max(start, left - 160) if end - start > LINE_BYTES else start
        stop = min(end, begin + LINE_BYTES)

        def part(a, b):
            return data[a:b].decode("utf-8", errors="replace").rstrip("\r")

        rows.append({"line": number, "active": active,
                     "begin": begin, "left": left, "right": min(right, stop), "stop": stop,
                     "prefix": list(tokens(part(begin, left))), "highlight": part(left, min(right, stop)),
                     "suffix": list(tokens(part(min(right, stop), stop))),
                     "before": begin > start, "after": stop < end})
        if end == len(data):
            break
        start = end + 1
    return {"rows": rows, "previous": max(1, line - radius - 1) if line > 1 else None,
            "following": number + radius + 1 if end < len(data) else None}


def annotate_variables(db, path, data, window):
    """Use original byte positions even for repeated names, non-ASCII text or clipped lines."""
    rows = {row["line"]: row for row in window["rows"]}
    found = {line: [] for line in rows}
    count = 0
    for ident, line, start, end, name in db.execute("""
            SELECT v.id,v.line,v.start,v.end,v.name FROM scopes s JOIN variables v ON v.scope_id=s.id
            WHERE s.path=? AND v.line BETWEEN ? AND ? ORDER BY v.start LIMIT ?""",
            (path, min(rows), max(rows), VARIABLE_LIMIT + 1)):
        if start < rows[line]["begin"] or end > rows[line]["stop"]:
            continue
        if count == VARIABLE_LIMIT:
            window["variable_limit"] = True
            break
        if data[start:end] == name.encode("utf-8"):
            found[line].append((start, end, ident, name))
            count += 1

    for row in rows.values():
        def styled(begin, end):
            for tag, text in tokens(data[begin:end].decode("utf-8", "replace").rstrip("\r")):
                if text:
                    yield tag, text, None

        def pieces(begin, end, marked=False):
            # Index spans also cover PHP identifiers inside interpolated strings.
            for start, stop, ident, name in found[row["line"]]:
                if start < begin or stop > end:
                    continue
                yield from styled(begin, start)
                if marked and "selected" not in window:
                    window["selected"] = (ident, name)
                yield "variable", name, ident
                begin = stop
            yield from styled(begin, end)

        row["parts"] = (list(pieces(row["begin"], row["left"])),
                        list(pieces(row["left"], row["right"], True)),
                        list(pieces(row["right"], row["stop"])))


def block_previews(view, data):
    if not view:
        return
    current = view["current"]
    for block in [current, *(edge["block"] for edge in current["successors"])]:
        if block:
            block["preview"] = [(line, data[start:min(end, start + 160)].decode("utf-8", errors="replace").strip()
                                 + ("…" if end - start > 160 else ""))
                                for line, start, end in block["lines"]]


CONFIRM_LABELS = {"confirmed": "Confirmed", "not_reproduced": "Not reproduced", "not_testable": "Not testable",
                  "harness_error": "Harness error", "queued": "Queued", "running": "Running"}
# Filter values: the four results, work in progress, and findings with no confirmation record.
CONFIRM_GROUPS = ("confirmed", "not_reproduced", "not_testable", "harness_error", "pending", "none")
CONFIRM_REASON_TEXT = {
    "oracle_observed": "The test observed the effect the finding describes, in a disposable sandbox with no network.",
    "oracle_silent": "The test ran but saw no effect. Settings, missing data or an imperfect test can cause this, "
                     "so this is not a safety verdict.",
    "compare_silent": "Even the more privileged comparison role saw no effect, so the test did not reach the code. "
                      "Claude retried with that feedback. This is not a safety verdict.",
    "control_matched": "A control request, or the plugin's ordinary use of the same request, gave the same result, "
                       "so the effect is not evidence of the finding. This is not a safety verdict.",
    "no_template": "No test template exists for how this code is reached.",
    "no_oracle": "No automatic check exists for this kind of finding.",
    "incomplete_plugin": "The plugin could not be activated, usually because files are missing from the upload.",
    "missing_dependency": "A plugin this one requires was not found. Place its ZIP in inputs/dependencies/.",
    "no_plugin_header": "The upload has no WordPress plugin header, so it cannot be installed.",
    "multiple_plugins": "The upload holds more than one plugin, so the one to test is unclear.",
    "unsupported_environment": "No WordPress and PHP combination the plugin supports is available.",
    "plugin_crashed": "The plugin stopped with a PHP fatal error before the test could observe anything, so the "
                      "code under test may never have run. A different PHP version may help; see the detail below.",
    "spec_rejected": "The test plan written by Claude did not pass validation.",
    "digest_mismatch": "The kept upload no longer matches the one that was analysed.",
    "provider_unavailable": "Claude was not available to write the test plan.",
    "helper_unavailable": "The confirmation helper on this computer was not reachable.",
    "sandbox_failed": "The sandbox could not be set up or run. Try again.",
    "timeout": "The test took too long and was stopped. Try again.",
    "busy": "Another confirmation was running. Try again shortly.",
    "invalid_response": "The helper returned an unusable answer. Try again.",
    "site_not_ready": "The application cannot start in the sandbox until its settings are complete. "
                      "See the project panel.",
    "no_request": "The test could not build a request from the code.",
    "condition_unmet": "A condition before this code was not met, so the code did not run. "
                       "This is not a safety verdict.",
    "statement_refused": "The value left its string, or the page sent the statement, but the database refused it. "
                         "This is not a confirmation and not a safety verdict.",
    "page_crashed": "The page stopped with a PHP fatal error before the test could observe anything. "
                    "This is not a safety verdict.",
    "login_unknown": "The test needs a login, and it could not get one, because it found no login steps. You can "
                     "enter the steps in the project panel. This is not a safety verdict.",
    "login_failed": "The test needs a login, and it could not get one, because the login steps did not work. You can "
                    "enter the steps in the project panel. This is not a safety verdict.",
}
# A page test of a standalone application: these replace the texts that name a plugin, WordPress or Claude.
PAGE_REASON_TEXT = {
    "control_matched": "A control request gave the same result, so the effect is not evidence of the finding. "
                       "This is not a safety verdict.",
    "unsupported_environment": "No PHP and database environment is available for this test.",
    "spec_rejected": "The request that the test built from the code did not pass validation.",
}
CONFIRM_ENVIRONMENT_KEYS = (("wordpress", "WordPress"), ("php", "PHP"), ("php_source", "PHP chosen by"),
                            ("mariadb", "MariaDB"))
PAGE_ENVIRONMENT_KEYS = (("php", "PHP"), ("php_source", "PHP chosen by"), ("mariadb", "MariaDB"),
                         ("sql_mode", "SQL mode"), ("sql_file", "SQL file"), ("setup_files", "Setup files"),
                         ("saved_database", "Saved database"))


def confirm_key(record, active=True):
    """Display key for one confirmation record, or None when there is nothing to show."""
    if not isinstance(record, dict):
        return None
    state, result = record.get("state"), record.get("result")
    if result in CONFIRM_LABELS:
        return result
    if state in {"queued", "running"} and active:
        return state
    if state == "failed":
        return "harness_error"
    return None


def confirm_group(record, active=True):
    key = confirm_key(record, active)
    return "pending" if key in {"queued", "running"} else (key or "none")


def confirm_environment(environment):
    """Version rows for the detail panel. Unknown keys are ignored; values are shown as text."""
    if not isinstance(environment, dict):
        return []
    rows = []
    # A standalone application: no WordPress and no plugin. An empty SQL mode is a mode of its own.
    if "wordpress" not in environment and ("url_path" in environment or "sql_mode" in environment):
        for key, label in PAGE_ENVIRONMENT_KEYS:
            value = environment.get(key)
            if isinstance(value, str) and (value or key == "sql_mode"):
                value = PHP_SOURCE_TEXT.get(value, value) if key == "php_source" else value
                rows.append((label, value[:300] or "empty"))
        return rows
    for key, label in CONFIRM_ENVIRONMENT_KEYS:
        value = environment.get(key)
        if isinstance(value, (str, int, float)) and str(value):
            rows.append((label, str(value)[:60]))
    plugin = environment.get("plugin")
    if isinstance(plugin, dict):
        name, version = plugin.get("name") or plugin.get("slug"), plugin.get("version")
    else:
        name, version = plugin if isinstance(plugin, str) else environment.get("plugin_name"), environment.get("plugin_version")
    if name:
        rows.append(("Plugin", (str(name)[:80] + (" " + str(version)[:30] if version else ""))))
    return rows


def confirm_sandbox_view(record, closed, running=True):
    """The kept sandbox of one finding's latest test: {"state": "open"|"stopped"|"ended"|"not_kept", ...} or None.

    `running` False means that its containers are stopped. None (not known) counts as open."""
    sandbox = (record or {}).get("sandbox") if isinstance(record, dict) else None
    if not isinstance(sandbox, dict):
        return None
    if sandbox.get("state") == "not_kept":
        return {"state": "not_kept", "reason": str(sandbox.get("reason") or "")[:300]}
    url = sandbox.get("url")
    if sandbox.get("state") != "open" or not isinstance(url, str) or not SANDBOX_URL.fullmatch(url):
        return None
    if sandbox.get("run_id") in closed:
        return {"state": "ended"}
    path = sandbox.get("path")
    if isinstance(path, str):
        # A standalone application: its folder below the address, and no WordPress links.
        if path and not SITE_PATH.fullmatch(path):
            return None
    if running is False:
        # No address and no accounts: nothing answers there.
        return {"state": "stopped"}
    logins = [item for item in sandbox.get("logins") or [] if isinstance(item, dict)
              and all(isinstance(item.get(key), str) for key in ("role", "user", "password"))]
    if isinstance(path, str):
        return {"state": "open", "url": url + path, "admin": None, "login": None, "logins": logins}
    return {"state": "open", "url": url, "admin": url + "wp-admin/", "login": url + "wp-login.php", "logins": logins}


def _places(item):
    return ["%s:%d" % (place["path"], place["line"]) for place in item["at"]]


def schema_use_view(holder, result):
    """The database that one test used, or None. `holder` is a finding record or a transcript.

    "label" is None when the result has no database label."""
    try:
        schema = validate_schema_use(holder.get("schema") if isinstance(holder, dict) else None)
    except (ValueError, TypeError):
        return None
    additions = [{"name": item["table"] if item["column"] is None else "%s.%s" % (item["table"], item["column"]),
                  "column": item["column"] is not None, "places": _places(item)} for item in schema["additions"]]
    return {"label": schema_label(result, schema, holder.get("environment")), "additions": additions, "guessed_type": schema["guessed_type"]}


LOGIN_SOURCE_TEXT = {"code": "The program wrote the login steps from the code.",
                     "owner": "The test used your login steps."}


def confirm_access(record):
    """What one test did without and with a login, as display text, or None."""
    try:
        access = validate_access(record.get("access") if isinstance(record, dict) else None)
    except (ValueError, TypeError):
        return None
    without, with_login = access["without_login"], access["with_login"]
    suffix = " with login" if with_login == "confirmed" else " without login" if without == "confirmed" else ""
    return {"line": "Without login: %s. With login: %s." % (CONFIRM_LABELS[without],
                                                            CONFIRM_LABELS.get(with_login, "not tested")),
            "source": LOGIN_SOURCE_TEXT.get(access["source"]), "suffix": suffix}


def _pretty(value, limit=200_000):
    text = value if isinstance(value, str) else json.dumps(value, indent=2, sort_keys=False, default=str)
    return text if len(text) <= limit else text[:limit] + "\n… (cut here)"


def _database_evidence(oracle):
    """The SQL statement of each request of a page test, with the database's answer. Malformed parts are left out."""
    database = oracle.get("database") if isinstance(oracle, dict) else None
    if not isinstance(database, dict):
        return []
    rows = []
    for key, label in (("neutral", "Neutral request"), ("marker", "Marker request")):
        if key not in database:
            continue
        item = database[key]
        if item is None:
            rows.append({"label": label, "sql": None, "answer": "No statement of this finding was seen."})
            continue
        if not isinstance(item, dict) or not isinstance(item.get("sql"), str) \
                or not isinstance(item.get("accepted"), bool):
            continue
        error = item.get("error")
        answer = "accepted by the database" if item["accepted"] else "refused"
        if not item["accepted"] and isinstance(error, dict) and isinstance(error.get("code"), int) \
                and isinstance(error.get("message"), str):
            answer = "refused: error %d %s" % (error["code"], error["message"][:300])
        rows.append({"label": label, "sql": _pretty(item["sql"], 2000), "answer": answer})
    return rows


def confirm_attempts_view(entry):
    """What each attempt of a finding's latest test used, as display text. Nothing here is executed."""
    attempts = (entry or {}).get("attempts") if isinstance(entry, dict) else None
    shown = []
    for item in attempts if isinstance(attempts, list) else []:
        if not isinstance(item, dict):
            continue
        transcript = item.get("transcript") if isinstance(item.get("transcript"), dict) else {}
        steps = []
        for step in transcript.get("steps") or []:
            if isinstance(step, dict):
                steps.append({"script": str(step.get("script", ""))[:40], "purpose": str(step.get("purpose", ""))[:200],
                              "payload": _pretty(step.get("payload")), "result": _pretty(step.get("result"))})
        requests = []
        for exchange in transcript.get("requests") or []:
            if not isinstance(exchange, dict):
                continue
            sent = exchange.get("request") if isinstance(exchange.get("request"), dict) else {}
            got = exchange.get("response") if isinstance(exchange.get("response"), dict) else {}
            line = "%s %s" % (str(sent.get("method") or "GET").upper()[:10], str(sent.get("path") or "/")[:300])
            requests.append({"label": str(exchange.get("label", ""))[:40], "title": str(exchange.get("title", ""))[:200],
                             "role": str(exchange.get("role", ""))[:40], "line": line, "request": _pretty(sent),
                             "status": got.get("status"), "error": got.get("error"),
                             "headers": _pretty(got.get("headers") or {}),
                             "body": str(got.get("body") or ""), "body_length": got.get("body_length"),
                             "body_shown": got.get("body_shown", len(str(got.get("body") or ""))),
                             "elapsed_ms": got.get("elapsed_ms")})
        scripts = transcript.get("scripts") if isinstance(transcript.get("scripts"), dict) else {}
        screenshots = []
        for number, shot in enumerate(transcript.get("screenshots") or [], 1):
            if isinstance(shot, dict):
                screenshots.append({"number": number, "label": str(shot.get("label") or "")[:60],
                                    "role": str(shot.get("role") or "")[:20], "when": str(shot.get("when") or "")[:10],
                                    "path": str(shot.get("path") or "")[:300], "status": shot.get("status"),
                                    "error": str(shot.get("error") or "")[:200],
                                    "image": isinstance(shot.get("file"), str) and bool(item.get("evidence_path"))})
        shown.append({
            "attempt": item.get("attempt"), "result": item.get("result"), "reason": item.get("reason"),
            "schema": schema_use_view(transcript, item.get("result")),
            "detail": str(item.get("detail") or "")[:500], "model": item.get("model"), "ran": bool(item.get("run_id")),
            "spec": _pretty(transcript["spec"]) if "spec" in transcript else None,
            "values_text": _pretty(transcript["values"]) if transcript.get("values") else None,
            "fixtures": _pretty(transcript["fixtures"]) if transcript.get("fixtures") else None,
            "scripts": [(str(name)[:40], _pretty(text)) for name, text in scripts.items()],
            "steps": steps, "requests": requests, "screenshots": screenshots,
            "run_values": transcript["values"] if isinstance(transcript.get("values"), dict) else {},
            "oracle": _pretty(transcript["oracle"]) if transcript.get("oracle") is not None else None,
            "database": _database_evidence(transcript.get("oracle")),
            "setup_log": str(transcript.get("setup_log") or "")})
    return shown


def confirm_manual_view(spec, attempts, sandbox):
    """The steps of the spec for repeating the test by hand, with this run's values in place of the placeholders.

    `attempts` is confirm_attempts_view(); the latest attempt that ran supplies the values. {{SITE_URL}} becomes
    the open sandbox's address, or a stand-in when no sandbox is open. Shown as text; nothing here is followed.
    """
    manual = spec.get("manual") if isinstance(spec, dict) else None
    if not isinstance(manual, dict):
        return None
    ran = [item for item in attempts or [] if item.get("ran") and item.get("run_values")]
    values = {key: str(value) for key, value in (ran[-1]["run_values"] if ran else {}).items()}
    # The pages in the steps include the application's URL folder, so the address here must not.
    values["SITE_URL"] = urljoin(sandbox["url"], "/") if (sandbox or {}).get("state") == "open" else "<sandbox site>/"
    fill = lambda text: PLACEHOLDER.sub(lambda match: values.get(match.group(1), match.group(0)), str(text))
    lists = {key: [fill(text) for text in manual.get(key) or [] if isinstance(text, str)][:20]
             for key in ("setup", "steps")}
    return {**lists, "vulnerable_if": fill(manual.get("vulnerable_if") or ""), "safe_if": fill(manual.get("safe_if") or ""),
            "filled": bool(ran)}


POC_CHECK_TEXT = {
    "html_marker": "Check that the answer is HTML and holds the marker tag.",
    "redirect": "Check that the answer redirects to the marker address.",
    "file_read": "Check that the answer holds the text that you expect from the file.",
    "differential_content": "Check that the answer holds the text that you expect.",
}
POC_STATE_TEXT = {"reproduced": "Reproduced.", "not_reproduced": "Not reproduced.",
                  "error": "The script stopped with an error.", "timeout": "The script took too long and was stopped.",
                  "finished": "The script ended.", "missing": "The sandbox of the test was not running."}


def poc_blocks(plan):
    """What the script does, one sentence for each step."""
    request, login = plan["request"], plan["login"]
    blocks = []
    if login:
        blocks.append("Register a new account and log in." if login["registers"]
                      else "Log in with the %s account that you give." % plan["role"])
        blocks.append("Check that the login works.")
    if plan["page_token"]:
        blocks.append("Get the nonce from the page /%s." % plan["page_token"]["path"])
    if plan["rest_token"]:
        blocks.append("Get the REST token.")
    send = "%s /%s" % (request["method"], request["path"])
    blocks.append("Send the request: %s." % send if plan["check"] == "differential_content"
                  else "Send a control request, then the marker request: %s." % send)
    blocks.append(POC_CHECK_TEXT[plan["check"]])
    blocks.append("List what the script created. It removes nothing.")
    return blocks


def poc_command(finding_id, plan):
    """An example command line. The password is never part of it."""
    parts = ["python3 poc-%s.py --target https://target.example/" % finding_id]
    if plan["login"] and not plan["login"]["registers"]:
        parts.append("--user NAME")
    options = {"POST_ID": "--post-id NUMBER", "MARKER_FILE": "--file /path/on/the/server",
               "EXPECT": "--expect 'TEXT'"}
    parts += [options[name] for name in plan["inputs"]]
    # The precondition of a shortcode page tells the operator to give its path.
    if plan["page_token"] and any("--token-page" in note for note in plan["preconditions"]):
        parts.append("--token-page PATH")
    return " ".join(parts)


def poc_fields(base, plan):
    """The editable values in the order of the base plan. A change to GET moves body fields into the query."""
    fields = []
    for group in POC_GROUPS:
        for index, (name, value) in enumerate((base["request"][group] or {}).items()):
            current = plan["request"][group]
            if current is None or name not in current:
                current = plan["request"]["query"]
            value = current.get(name, value)
            fields.append({"input": "field_%s_%d" % (group, index), "group": group, "name": name, "value": value,
                           "rows": min(6, value.count("\n") + 1 + len(value) // 60)})
    return fields


def poc_run_view(run):
    """One saved run of a PoC as display text, or None."""
    if not run or run.get("state") not in POC_STATES:
        return None
    when, duration = run.get("time"), run.get("duration_ms")
    try:
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(when)) if isinstance(when, (int, float)) else ""
    except (OverflowError, OSError, ValueError):
        when = ""
    return {"text": POC_STATE_TEXT.get(run["state"], "The result of the run is not known."), "time": when,
            "output": str(run.get("output") or ""), "exit_code": run.get("exit_code"),
            "requests": clean_requests(run.get("requests")),
            "duration": "%.1f s" % (duration / 1000) if type(duration) is int else ""}


def own_test_view(ident, test):
    """One of the operator's own tests as display values."""
    result = test.get("result") if test.get("result") in RESULTS else ""
    script = test.get("script")
    return {"id": ident, "title": test["title"], "path": test.get("path") or "", "line": test.get("line") or "",
            "result": result, "result_text": RESULTS[result], "note": test.get("note") or "",
            # The operator gave the result for another text of the script.
            "outdated": bool(result) and (script is None or test.get("result_script") != text_digest(script)),
            "last": poc_run_view(test.get("check"))}


def poc_view(finding_id, built, entry, sandbox):
    """The proof of concept panel of one finding: a reason sentence, or the current plan and its last run.

    `built` is the result of build_poc, `entry` the saved edit and run, `sandbox` the view of the kept sandbox."""
    if built["reason"]:
        return {"reason": POC_REASONS.get(built["reason"], POC_REASONS["no_record"]),
                "script_edited": current_script(None, entry)[0] is not None}
    base = built["plan"]
    plan, edited = current_plan(base, entry)
    run = current_check(base, entry)
    check, current = poc_run_view(run), bool(run) and run.get("script_sha256") == script_digest(plan)
    script_edited = current_script(base, entry)[0] is not None
    token = plan["page_token"]
    return {"reason": None, "edited": edited, "check": check, "current": current, "script_edited": script_edited,
            # The badge is for the generated file only, so a saved edit of the script removes it.
            "verified": current and run["state"] == "reproduced" and not script_edited,
            "token_path": token["path"] if token else None,
            "summary": [("Software", plan["software"]), ("Tested on", plan["tested"]), ("Role", plan["role"])],
            "blocks": poc_blocks(plan), "preconditions": plan["preconditions"],
            "command": poc_command(finding_id, plan), "method": plan["request"]["method"],
            "path": plan["request"]["path"], "role": plan["role"],
            "roles": ROLES if plan["platform"] == "wordpress" else None, "fields": poc_fields(base, plan),
            "open": bool(sandbox) and sandbox["state"] == "open"}


def confirm_spec_summary(spec):
    if not isinstance(spec, dict):
        return None
    oracle = spec.get("oracle") if isinstance(spec.get("oracle"), dict) else {}
    fixtures = spec.get("fixtures") if isinstance(spec.get("fixtures"), list) else []
    observe = oracle.get("observe") if isinstance(oracle.get("observe"), dict) else {}
    watches = None
    if observe.get("type"):
        parts = [observe.get("type"), observe.get("name"), observe.get("key"), observe.get("expect")]
        watches = " ".join(str(part)[:60] for part in parts if isinstance(part, str) and part)
    return {"template": spec.get("template"), "role": spec.get("role"), "oracle": oracle.get("kind"),
            "page": spec.get("template") == PAGE_TEMPLATE, "method": str(spec.get("method") or "")[:10],
            "fixtures": len(fixtures), "rationale": spec.get("rationale"), "watches": watches,
            "baseline": isinstance(oracle.get("baseline"), list)}


def confirm_conditions(spec):
    """(place, text) of the conditions of a page test that depend on data that the test does not control."""
    conditions = spec.get("conditions") if isinstance(spec, dict) else None
    return [("%s:%d" % (item["path"][:300], item["line"]), item["text"][:300])
            for item in (conditions if isinstance(conditions, list) else [])[:MAX_CONDITIONS]
            if isinstance(item, dict) and isinstance(item.get("path"), str) and type(item.get("line")) is int
            and isinstance(item.get("text"), str)]


PROJECT_TYPES = {"wordpress_plugin": "WordPress plugin", "standalone": "Standalone app", "unsupported": "Not supported"}
PHP_SOURCE_TEXT = {"operator": "you chose it", "sql file": "from the SQL file", "composer": "needed by the Composer packages",
                   "default": "the default"}
SITE_START_TEXT = {
    "unsupported_environment": "No PHP and database environment is available for this start.",
    "unusable_archive": "The upload cannot be used. It has unsafe names or too many files.",
    "digest_mismatch": "The kept upload no longer matches the one that was analysed.",
    "sql_import_failed": "The database did not import the SQL file.",
    "schema_repair_failed": "The sandbox could not add the missing tables and columns. You can start with the "
                            "database as supplied.",
    "too_many_sandboxes": "Too many sandboxes are open. End one, then start again.",
    "sandbox_failed": "The sandbox could not be set up or run. Try again.",
    "timeout": "The start took too long and was stopped. Try again.",
    "helper_unavailable": "The sandbox service was not reachable.",
    "busy": "The sandbox service was busy. Try again shortly.",
    "invalid_response": "The sandbox service returned an unusable answer. Try again.",
}


def site_state(site, active):
    """The state to show for a start. A queued or running record of a dead job is "interrupted"."""
    state = (site or {}).get("state")
    if active:
        return state or "queued"
    return "interrupted" if state in {"queued", "running"} else state


def site_signature(site, active):
    """Changes when a queued or running start changes, so the page knows when to reload the panel."""
    value = json.dumps([site_state(site, active) or "none", (site or {}).get("run_id")])
    return sha256(value.encode("utf-8")).hexdigest()[:16]


def schema_report(site):
    """The valid schema report of a site record, or None. Older records have none."""
    try:
        return validate_schema_report((site or {}).get("schema_report"))
    except (ValueError, TypeError):
        return None


def _count(number, word):
    return "%d %s%s" % (number, word, "" if number == 1 else "s")


def site_schema_view(report, saved=False):
    """The schema report for the project panel: a summary, the number of issues and the additions by table.

    `saved`: the start used the database that the owner saved."""
    if report is None:
        return None
    tables = {}
    for item in report["additions"]:
        table = tables.setdefault(item["table"], {"name": item["table"], "new": False, "places": [], "columns": []})
        if item["column"] is None:
            table.update(new=True, places=_places(item))
        else:
            table["columns"].append({"name": item["column"], "places": _places(item)})
    counts = "%s and %s" % (_count(sum(table["new"] for table in tables.values()), "table"),
                            _count(sum(len(table["columns"]) for table in tables.values()), "column"))
    if report["repaired"]:
        summary = "Repaired database. The sandbox added %s that the supplied database does not have. " \
                  "The types are guesses (nullable text)." % counts
    elif tables:
        summary = "Database as %s. The code uses %s that the database does not have." % (
            "saved by you" if saved else "supplied", counts)
    elif not report["complete"]:
        summary = "The check found no missing table or column, but it is not complete."
    elif report["checked"]:
        summary = "The database has every table and column that the checked statements use."
    else:
        summary = "The check found no statement to compare with the database."
    return {**report, "summary": summary, "tables": list(tables.values()),
            "issues": len(report["additions"]) + len(report["broken"])}


def site_view(record, kind, plan, problems, site, active, connected, closed, running=True):
    """The project panel of the findings view. The database password never leaves this function."""
    detected, app = record.get("detected") or {}, record.get("app") or {}
    connection, sql = app.get("connection") or {}, app.get("sql") or {}
    settings = record.get("settings") or {}
    found, supplied = connection.get("values") or {}, settings.get("database") or {}
    known = {**found, **supplied, **((plan or {}).get("database") or {})}
    sql_file = settings.get("sql_file", sql.get("file") if sql.get("state") == "found" else None)
    if sql.get("state") == "none":
        sql_file = sql_file or ""
    database = bool(app.get("api")) or connection.get("state") in {"resolved", "ask"} or bool(supplied)
    # A saved setting that repeats the value of the source is not the owner's own password.
    typed = "password" in supplied and supplied["password"] != found.get("password")
    facts = []
    if plan:
        facts.append(("PHP", "%s (%s)" % (plan["php"], PHP_SOURCE_TEXT.get(plan["php_source"], plan["php_source"]))))
    if database:
        facts += [("Database API", app.get("api") or "not known"), ("Database name", known.get("name") or "not known"),
                  ("Database user", known.get("user") or "not known"),
                  ("Database host", known.get("host") or "not known"),
                  ("Password", "password: set by you" if typed else
                   "password: from the source" if "password" in found else "password: not known"),
                  ("SQL file", "not chosen" if sql_file is None else sql_file or "none, an empty database")]
    if connection.get("state") == "resolved" and connection.get("reason"):
        facts.append(("Database settings", connection["reason"]))
    if plan and plan.get("config_copy"):
        facts.append(("Configuration file", "%(to)s, a copy of %(from)s" % plan["config_copy"]))
    if plan:
        facts.append(("SQL mode", "the server default" if plan["sql_mode"] is None else plan["sql_mode"] or "empty"))
    if app:
        folder = app.get("web_root") or "the top folder of the upload"
        url_path = app.get("url_path")
        facts.append(("Page folder", folder + (", at the URL folder /%s/" % url_path if url_path else "")))
    state = site_state(site, active)
    reason = "Solve the problems listed under Issues first." if problems else \
        "A start is already queued or running." if active else \
        "Waiting for the sandbox. Check that the Docker sandbox service is running." if not connected else ""
    # A queued, running or failed start keeps the earlier sandbox until the service removes it.
    opened = confirm_sandbox_view(site, closed, running)
    report = schema_report(site)
    # The saved login steps and one empty step, or two empty steps.
    steps = [{"method": step["method"], "path": step["path"],
              "fields": "\n".join("%s=%s" % (param["name"], param["value"]) for param in step["params"])}
             for step in saved_login(record) or []]
    steps = (steps + [{"method": "POST", "path": "", "fields": ""}] * (1 if steps else 2))[:MAX_LOGIN_STEPS]
    setup_files = saved_setup_files(record)
    if setup_files and app:
        facts.append(("Setup files", ", ".join(item["path"] for item in setup_files)))
    kept = saved_database(record) if plan and plan["database"] else None
    if kept:
        kept = {"size": "%d KB" % max(1, kept["bytes"] // 1024),
                "time": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(kept["time"]))}
        facts.append(("Saved database", "used instead of the SQL file, saved on " + kept["time"]))
    if opened and opened["state"] == "open":
        opened["repaired"] = site["sandbox"].get("repaired") is True
        environment = site.get("environment") or {} if state == "open" else {}
        opened["rows"] = [(label, str(environment[key])[:300] or "empty") for key, label in (
            ("php", "PHP"), ("mariadb", "MariaDB"), ("sql_mode", "SQL mode"), ("sql_file", "SQL file"),
            ("setup_files", "Setup files"))
            if environment.get(key) is not None]
        # The report of a later start does not describe an earlier sandbox that is still open.
        if state == "open" and report:
            opened["rows"].append(("Database", "repaired: " + _count(len(report["additions"]), "addition")
                                   if report["repaired"] else "saved by you" if environment.get("saved_database")
                                   else "as supplied"))
    elif not opened or opened["state"] != "stopped":
        opened = None
    schema = site_schema_view(report, bool(((site or {}).get("environment") or {}).get("saved_database")))
    # A start that is queued or running makes a new report.
    shown = schema if opened or state in {"open", "ended", "failed"} else None
    issues = (len(problems) if kind == "standalone" else 0) + (state == "failed") + (shown["issues"] if shown else 0)
    return {"type": kind, "type_label": PROJECT_TYPES.get(kind, "Not supported"),
            "choice": record.get("choice") or "automatic", "plugin": detected.get("type") == "wordpress_plugin",
            "reason": detected.get("reason"), "evidence": detected.get("evidence") or [],
            "facts": facts, "problems": problems, "database": database, "signature": site_signature(site, active),
            "ask": connection.get("state") == "ask", "password_set": "password" in supplied or "password" in found,
            "fields": {key: str(known.get(key, default)) for key, default in (
                ("host", "localhost"), ("port", 3306), ("user", ""), ("name", ""))},
            "sql_file": sql_file, "sql_reason": sql.get("reason") if sql.get("state") != "found" else "",
            "sql_candidates": sql.get("candidates") or [], "disabled": reason,
            "state": state, "opened": opened, "schema": schema, "report": shown, "issues": issues,
            "start_text": SITE_START_TEXT.get((site or {}).get("reason"), ""),
            "detail": str((site or {}).get("detail") or "")[:500],
            "setup_log": str((site or {}).get("setup_log") or ""), "login": steps,
            "kept_database": kept, "can_save": bool(plan and plan["database"]),
            # The saved files and one empty row.
            "setup_files": (setup_files + [{"path": "", "text": ""}])[:MAX_SETUP_FILES],
            "login_placeholders": [("{{%s}}" % name, text) for name, text in LOGIN_PLACEHOLDERS.items()]}


VALIDATOR_KINDS = {"returns_clean": "Returns a safe value", "true_if_safe": "Returns true only for a safe value",
                   "false_if_safe": "Returns false only for a safe value",
                   "exits_if_unsafe": "Stops the request for an unsafe value", "not_a_validator": "Not a validator"}
VALIDATOR_STATES = {"none": "Not reviewed", "queued": "Queued", "running": "Running", "failed": "Failed",
                    "reviewed": "Reviewed", "rejected": "Rejected", "outdated": "Out of date"}


def project_functions(db, query="", limit=-1, offset=0):
    """Functions and methods of the explorer index, with the ids the taint engine uses."""
    rows = db.execute("""
        SELECT s.id, s.name, s.path, a.start_byte, a.start_line
        FROM scopes s JOIN anchors a ON a.scope_id=s.id AND a.kind='declaration'
        WHERE s.kind IN ('function','method') AND instr(s.search_text, ?)>0
        ORDER BY s.path COLLATE BINARY, s.id LIMIT ? OFFSET ?""", (query.casefold(), limit, offset))
    return [{"id": function_id(path, start), "scope_id": scope_id, "name": name, "path": path, "line": line}
            for scope_id, name, path, start, line in rows]


def validator_cards(ids, report, reviews, active, functions):
    """One display card per function id. Model text stays plain text for the template to escape.

    `functions` is the explorer index by function id; `active` says whether a validator review job is live.
    """
    validators = report.get("validators") or {}
    known = {item["id"]: item for item in validators.get("functions", [])}
    cards = []
    for ident in ids:
        record, function, indexed = reviews.get(ident) or {}, known.get(ident) or {}, functions.get(ident) or {}
        review = record.get("review")
        state = record.get("state")
        if state in {"queued", "running"} and active:
            shown = state
        elif record.get("rejected"):
            shown = "rejected"
        elif state in {"queued", "running", "failed"}:
            shown = "failed"
        elif not review:
            shown = "none"
        elif ident in validators.get("ignored", []) or function.get("digest") not in (None, record.get("digest")):
            shown = "outdated"
        else:
            shown = "reviewed"
        parameter, names = (review or {}).get("parameter"), function.get("parameters") or []
        if isinstance(parameter, int):
            parameter = names[parameter] if 0 <= parameter < len(names) else "number %d" % (parameter + 1)
        cards.append({
            "id": ident, "state": shown, "label": VALIDATOR_STATES[shown], "review": review,
            "kind": VALIDATOR_KINDS.get((review or {}).get("kind"), "Unknown"), "parameter": parameter,
            "name": function.get("name") or record.get("name") or indexed.get("name") or ident,
            "path": function.get("path") or record.get("path") or indexed.get("path") or "",
            "line": (function.get("span") or {}).get("start_line") or record.get("line") or indexed.get("line"),
            "scope_id": indexed.get("scope_id"), "model": record.get("model"),
            "error": record.get("error_code") if shown == "failed" else None,
            "suppresses": sum(any(entry["function_id"] == ident for entry in item.get("suppressed_by", []))
                              for item in report.get("suppressed", [])),
            # A rejected review that the last scan still used can be rejected again, which runs the scan again.
            "can_reject": bool(review) and (not record.get("rejected") or ident in validators.get("applied", [])),
        })
    return cards
