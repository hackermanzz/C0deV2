"""Small, digest-backed display windows for the optional Studio reader."""

import json
import re

from codevisor.analysis.taint_engine import function_id
from codevisor.sandbox.confirm_protocol import PLACEHOLDER, SANDBOX_URL

RADIUS = 10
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
            WHERE s.path=? AND v.line BETWEEN ? AND ? ORDER BY v.start LIMIT 2001""",
            (path, min(rows), max(rows))):
        if start < rows[line]["begin"] or end > rows[line]["stop"]:
            continue
        if count == 2000:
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
}
CONFIRM_ENVIRONMENT_KEYS = (("wordpress", "WordPress"), ("php", "PHP"), ("php_source", "PHP chosen by"),
                            ("mariadb", "MariaDB"))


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


def confirm_sandbox_view(record, closed):
    """The kept sandbox of one finding's latest test: {"state": "open"|"ended"|"not_kept", ...} or None."""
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
    logins = [item for item in sandbox.get("logins") or [] if isinstance(item, dict)
              and all(isinstance(item.get(key), str) for key in ("role", "user", "password"))]
    return {"state": "open", "url": url, "admin": url + "wp-admin/", "login": url + "wp-login.php", "logins": logins}


def _pretty(value, limit=200_000):
    text = value if isinstance(value, str) else json.dumps(value, indent=2, sort_keys=False, default=str)
    return text if len(text) <= limit else text[:limit] + "\n… (cut here)"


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
            "detail": str(item.get("detail") or "")[:500], "model": item.get("model"), "ran": bool(item.get("run_id")),
            "spec": _pretty(transcript["spec"]) if "spec" in transcript else None,
            "values_text": _pretty(transcript["values"]) if transcript.get("values") else None,
            "fixtures": _pretty(transcript["fixtures"]) if transcript.get("fixtures") else None,
            "scripts": [(str(name)[:40], _pretty(text)) for name, text in scripts.items()],
            "steps": steps, "requests": requests, "screenshots": screenshots,
            "run_values": transcript["values"] if isinstance(transcript.get("values"), dict) else {},
            "oracle": _pretty(transcript["oracle"]) if transcript.get("oracle") is not None else None,
            "setup_log": str(transcript.get("setup_log") or "")})
    return shown


def confirm_manual_view(spec, attempts, sandbox):
    """The model's steps for repeating the test by hand, with this run's values in place of the placeholders.

    `attempts` is confirm_attempts_view(); the latest attempt that ran supplies the values. {{SITE_URL}} becomes
    the open sandbox's address, or a stand-in when no sandbox is open. Shown as text; nothing here is followed.
    """
    manual = spec.get("manual") if isinstance(spec, dict) else None
    if not isinstance(manual, dict):
        return None
    ran = [item for item in attempts or [] if item.get("ran") and item.get("run_values")]
    values = {key: str(value) for key, value in (ran[-1]["run_values"] if ran else {}).items()}
    values["SITE_URL"] = sandbox["url"] if (sandbox or {}).get("state") == "open" else "<sandbox site>/"
    fill = lambda text: PLACEHOLDER.sub(lambda match: values.get(match.group(1), match.group(0)), str(text))
    lists = {key: [fill(text) for text in manual.get(key) or [] if isinstance(text, str)][:20]
             for key in ("setup", "steps")}
    return {**lists, "vulnerable_if": fill(manual.get("vulnerable_if") or ""), "safe_if": fill(manual.get("safe_if") or ""),
            "filled": bool(ran)}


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
            "fixtures": len(fixtures), "rationale": spec.get("rationale"), "watches": watches,
            "baseline": isinstance(oracle.get("baseline"), list)}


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
