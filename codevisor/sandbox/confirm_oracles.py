"""Oracles for dynamic confirmation: pure functions over observations (stdlib only).

Every oracle returns (result, reason, detail) with a pair valid under confirm_protocol.REASONS.
`obs` is a dict; the response dicts have the runner's shape {status, headers, body, error}.
Common keys: marker, control_token, values (expanded placeholders), control, marker_response,
compare, query_log, hits, probe_log, before, after, write_exists.
"""

import json
import re

from codevisor.sandbox.schema_check import TOKEN

CONFIRMED = ("confirmed", "oracle_observed")
SILENT = ("not_reproduced", "oracle_silent")
CONTROL = ("not_reproduced", "control_matched")
COMPARE_SILENT = ("not_reproduced", "compare_silent")


def _body(response):
    return (response or {}).get("body") or ""


def _status(response):
    return (response or {}).get("status")


def _header(response, name):
    headers = (response or {}).get("headers") or {}
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return ""


def _control_has(obs, needle):
    control = obs.get("control")
    return bool(control) and needle in _body(control)


def differential_content(obs):
    marker = obs["marker"]
    response, compare = obs.get("marker_response"), obs.get("compare")
    if _control_has(obs, marker):
        return CONTROL + ("The control response already contained the marker, so the request is not what exposed it.",)
    if marker in _body(response):
        extra = ""
        if compare is not None:
            extra = " The compare role %s the marker." % ("also saw" if marker in _body(compare) else "did not show")
        return CONFIRMED + ("The marker was present in the response for the tested role (HTTP %s).%s"
                            % (_status(response), extra),)
    if compare is not None and marker not in _body(compare):
        # The privileged role should see its own content; if it does not, the request missed the code path.
        excerpt = re.sub(r"\s+", " ", _body(compare))[:160]
        return COMPARE_SILENT + ("Neither the tested role (HTTP %s) nor the compare role (HTTP %s) saw the marker, "
                                 "so the request did not reach the content; the handler probably needs other "
                                 "parameters or fixtures. Compare response starts: %s"
                                 % (_status(response), _status(compare), excerpt),)
    return SILENT + ("The marker was not present in the response for the tested role (HTTP %s)." % _status(response),)


def html_marker(obs):
    tag = obs["values"]["MARKER_TAG"]
    response = obs.get("marker_response")
    if _control_has(obs, tag):
        return CONTROL + ("The control response already contained the marker element.",)
    body = _body(response)
    if tag not in body:
        name = tag[1:tag.index(">")]
        escaped = any(form + name in body for form in ("&lt;", "&#60;", "&#x3c;", "\\u003c", "\\u003C"))
        return SILENT + ("The marker element was not in the response%s." % (" (escaped form seen)" if escaped else ""),)
    kind = _header(response, "content-type").lower()
    if kind and "html" not in kind:
        return SILENT + ("The marker appears verbatim but the response type is %s, not HTML." % kind.split(";")[0],)
    return CONFIRMED + ("The marker element appeared unescaped in an HTML response (HTTP %s)." % _status(response),)


def listener(obs):
    marker = obs["marker"]
    for hit in obs.get("hits") or ():
        text = " ".join(str(hit.get(key, "")) for key in ("path", "query", "body"))
        if marker in text:
            return CONFIRMED + ("The listener received %s %s carrying the marker." % (hit.get("method"), hit.get("path")),)
    return SILENT + ("The listener received no request carrying the marker (%d hit(s) recorded)." % len(obs.get("hits") or ()),)


def file_read(obs):
    marker = obs["marker"]
    if _control_has(obs, marker):
        return CONTROL + ("The control response already contained the marker.",)
    if marker in _body(obs.get("marker_response")):
        return CONFIRMED + ("The response contained the content of the marker file.",)
    return SILENT + ("The response did not contain the marker file content (HTTP %s)." % _status(obs.get("marker_response")),)


def file_write(obs):
    if obs.get("write_exists"):
        return CONFIRMED + ("The marker path exists after the request.",)
    return SILENT + ("The marker path was not created by the request.",)


def unserialize(obs):
    cls = "Cvm_" + obs["marker"]
    lines = (obs.get("probe_log") or "").splitlines()
    if cls in (line.strip() for line in lines):
        return CONFIRMED + ("The probe recorded an autoload request for the marker class.",)
    return SILENT + ("The probe recorded no autoload request for the marker class.",)


def redirect(obs):
    prefix = obs["values"]["MARKER_URL"]
    response = obs.get("marker_response")
    location = _header(response, "location")
    status = _status(response)
    if location.startswith(prefix) and isinstance(status, int) and 300 <= status < 400:
        return CONFIRMED + ("HTTP %s redirected to the marker URL." % status,)
    return SILENT + ("No redirect to the marker URL (HTTP %s, Location %r)." % (status, location[:80]),)


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _gone(value):
    """Absent, or a post moved to the trash."""
    return value is None or (isinstance(value, dict) and value.get("status") == "trash")


def made_change(before, after, expect):
    """True when before -> after is the change the finding claims."""
    if expect == "changed":
        return before != after
    if expect == "removed":
        return not _gone(before) and _gone(after)
    if expect in ("increased", "decreased"):
        a, b = _count(before), _count(after)
        if a is None or b is None:
            return False
        return b > a if expect == "increased" else b < a
    return False


def _shown(value):
    if isinstance(value, dict) and "status" in value:
        return "status %s" % value.get("status")
    text = json.dumps(value, default=str)
    return text if len(text) <= 60 else text[:59] + "…"


def state_change(obs):
    """Confirmed only for the claimed change (`expect`) on the watched state, and only when the plugin's
    ordinary use of the same request (the baseline, when given) did not already make that change."""
    expect = obs.get("expect") or "changed"
    what = obs.get("observed") or "The observed state"
    before, after = obs.get("before"), obs.get("after")
    status = _status(obs.get("marker_response"))
    if "baseline_after" in obs:
        normal = obs["baseline_after"]
        if made_change(before, normal, expect):
            return CONTROL + (("%s. The ordinary request (baseline) made the same change (%s to %s), so it is "
                               "the feature's normal behaviour, not the finding." % (what, _shown(before),
                                                                                   _shown(normal)))[:500],)
        before = normal
    if made_change(before, after, expect):
        return CONFIRMED + (("%s. It went from %s to %s after the request (HTTP %s)."
                             % (what, _shown(before), _shown(after), status))[:500],)
    if before != after:
        return SILENT + (("%s. It changed from %s to %s, which is not the claimed change (HTTP %s)."
                          % (what, _shown(before), _shown(after), status))[:500],)
    return SILENT + (("%s. It was unchanged after the request (HTTP %s)." % (what, status))[:500],)


# --- SQL query log -------------------------------------------------------------------------

_HEADER = re.compile(
    r"^(?:\d{4}-\d\d-\d\d[T ][0-9:.+Z-]+\s+)?\s*\d+\s+(?:Query|Execute|Prepare|Connect|Init DB|Quit|Statistics|Ping)\b[ \t]*",
    re.M)


def split_entries(log):
    """Split a general-log text into statements; a log without headers is one statement per line."""
    marks = list(_HEADER.finditer(log))
    if not marks:
        return log.splitlines() or [log]
    return [log[mark.end():(marks[index + 1].start() if index + 1 < len(marks) else len(log))]
            for index, mark in enumerate(marks)]


def lex_events(sql, token):
    """Walk the statement and report how the marker token sits relative to SQL syntax.

    Returns a list of events: "quote_closes" (a quote right after the token ends a string literal),
    "quote_opens" (the token is outside a string and a quote follows it), "comment_outside" (a block or
    line comment carrying the token starts outside any literal), "escaped" (the quote after the token
    stayed inside a literal) .
    """
    events = []
    state = None  # None, "'", '"', "`"
    i, n = 0, len(sql)
    while i < n:
        char = sql[i]
        if state is None:
            if sql.startswith(token, i):
                after = i + len(token)
                if after < n and sql[after] == "'":
                    events.append("quote_opens")
                i = after
                continue
            if char in "'\"`":
                state = char
            elif sql.startswith("/*", i):
                end = sql.find("*/", i + 2)
                end = n if end < 0 else end
                if token in sql[i:end]:
                    events.append("comment_outside")
                i = end + 2
                continue
            elif sql.startswith("--", i) or char == "#":
                end = sql.find("\n", i)
                end = n if end < 0 else end
                if token in sql[i:end]:
                    events.append("comment_outside")
                i = end
                continue
            i += 1
        else:
            if sql.startswith(token, i):
                after = i + len(token)
                i = after
                if state == "'" and after < n and sql[after] == "'":
                    if after + 1 < n and sql[after + 1] == "'":
                        i = after + 2  # doubled quote: still inside the literal
                        events.append("escaped")
                    else:
                        events.append("quote_closes")
                        state = None
                        i = after + 1
                elif state == "'" and after + 1 < n and sql[after] == "\\" and sql[after + 1] == "'":
                    events.append("escaped")
                    i = after + 2
                continue
            if char == "\\" and state != "`":
                i += 2
                continue
            if char == state:
                if i + 1 < n and sql[i + 1] == state:
                    i += 2
                    continue
                state = None
            i += 1
    return events


def query_log(obs):
    token = obs["marker"]
    log = obs.get("query_log") or ""
    seen = 0
    escaped = False
    for entry in split_entries(log):
        if token not in entry:
            continue
        seen += 1
        events = lex_events(entry, token)
        if "quote_closes" in events or "quote_opens" in events:
            return CONFIRMED + ("The marker's quote ended a string literal in a logged query.",)
        if "comment_outside" in events:
            return CONFIRMED + ("The marker's comment appeared outside any string literal in a logged query.",)
        escaped = escaped or "escaped" in events
    if not seen:
        return SILENT + ("No logged query carried the marker.",)
    return SILENT + ("The marker reached %d logged query(ies) only inside escaped string literals%s."
                     % (seen, " (escaped quote)" if escaped else ""),)


# --- SQL statement of a page: left its string, and accepted by the database -------------------

# One entry of the MariaDB general log: optional time, connection id, command, tab, text.
_SENT = re.compile(r"^(?:\d{6}[ \t]+\d{1,2}:\d\d:\d\d)?[ \t]+(\d+) ([A-Z][A-Za-z ]*)\t", re.M)
# One entry of the MariaDB error log for SQL (plugin sql_errlog). The server cuts a long statement, and then the next
# entry starts on the same line.
_REFUSED = re.compile(r"\d{4}-\d\d-\d\d +\d{1,2}:\d\d:\d\d (\d+) [^\n]*? ERROR (\d+): ")
STATEMENT_SHOWN = 2000
NO_SUCH_NAME = (1049, 1054, 1109, 1146)  # no such database, column, table of the statement, table


def _flat(text):
    return " ".join(text.split())


def _bodies(pattern, text):
    """(match, text up to the next entry) for each entry of a log."""
    marks = list(pattern.finditer(text))
    return [(mark, text[mark.end():(marks[at + 1].start() if at + 1 < len(marks) else len(text))])
            for at, mark in enumerate(marks)]


def read_statements(log, errors):
    """The statements of one request: [{"sql", "connection", "error": None or {"code", "message"}}].

    The general log has each statement that the application ran, also one that failed. The error log has each
    statement that the database refused. A refused `prepare` is only in the error log."""
    found = [{"sql": body.strip(), "connection": int(mark[1]), "error": None}
             for mark, body in _bodies(_SENT, log) if mark[2] in ("Query", "Execute")]
    for mark, body in _bodies(_REFUSED, errors):
        connection, text = int(mark[1]), _flat(body).rstrip("\ufffd")
        # `message : statement`. A message can contain the separator, so try each place.
        cuts = [match.start() for match in re.finditer(" : ", text)]
        for cut in cuts:
            matching = [item for item in found if item["connection"] == connection and text[cut + 3:] in _flat(item["sql"])]
            if matching:
                break
        else:
            if not cuts:
                continue
            cut = cuts[0]
            matching = [{"sql": text[cut + 3:], "connection": connection, "error": None}]
            found += matching
        for item in matching:
            item["error"] = {"code": int(mark[2]), "message": text[:cut][:300]}
    return found


def is_statement(texts, sql):
    """True when `sql` is one of the finding's statements. Each text is a list of constant parts in order."""
    sql = _flat(sql)
    for parts in texts:
        parts = [_flat(part) for part in parts]
        if len(parts) == 1:
            if sql == parts[0]:
                return True
            continue
        at, end = len(parts[0]), len(sql) - len(parts[-1])
        if not sql.startswith(parts[0]) or not sql.endswith(parts[-1]) or end < at:
            continue
        for part in parts[1:-1]:
            at = sql.find(part, at, end)
            if at < 0:
                break
            at += len(part)
        else:
            return True
    return False


def value_place(sql, value):
    """Where the value stands in the statement: "'" or '"' (in that string), "" (outside a string), "`" (in a name),
    "comment", or None when it is not there."""
    for match in TOKEN.finditer(sql):
        if value in match.group():
            return {"string": match.group()[0], "name": "`", "comment": "comment"}.get(match.lastgroup, "")
    return None


def page_statements(obs, name):
    """The finding's statements in one of the two requests, those with the value of that request first."""
    request = obs[name]
    found = [dict(item, present=request["value"] in item["sql"]) for item in request["statements"]
             if is_statement(obs["statement"]["texts"], item["sql"])]
    return sorted(found, key=lambda item: (not item["present"], item["error"] is not None))


def _refusal(item):
    return "error %d: %s" % (item["error"]["code"], item["error"]["message"][:160])


def query_accepted(obs):
    """Confirmed only when the value leaves its string in the finding's own statement and the database accepts that
    statement, and when it accepts the same statement with a neutral value too. For a value in the name of a table
    or column, an error about the shortened name is the acceptance."""
    token, place = obs["marker"], "%s line %d" % (obs["statement"]["path"][-120:], obs["statement"]["line"])
    neutral, marked = page_statements(obs, "neutral"), page_statements(obs, "attack")
    if not marked and not neutral:
        return "not_testable", "condition_unmet", "The page did not send the statement at %s." % place
    outside = [item for item in marked if "comment_outside" in lex_events(item["sql"], token)]
    refused = next((item for item in [*outside, *marked, *neutral] if item["error"]), None)
    if any(not item["error"] for item in outside):
        accepted = next((item for item in neutral if item["present"] and not item["error"]), None)
        if accepted and value_place(accepted["sql"], obs["neutral"]["value"]) in ("'", '"', ""):
            return CONFIRMED + ("The value left its place in the statement at %s, and the database accepted the "
                                "statement. The database also accepted it with a neutral value." % place,)
        if accepted:
            return SILENT + ("The value is in a comment or a name of the statement at %s, so the marker is not "
                             "evidence." % place,)
        return ("not_testable", "statement_refused", "The database did not accept the statement at %s with a neutral "
                "value%s." % (place, ", " + _refusal(refused) if refused else ""))
    changed = next((item for item in outside if item["error"] and item["error"]["code"] in NO_SUCH_NAME
                    and obs["attack"]["value"] in item["error"]["message"]), None)
    if changed:
        # The database looks for a name only after it read the whole statement, so its new structure was accepted.
        return CONFIRMED + ("The value ended the name of a table or column in the statement at %s and added a comment. "
                            "The database read the changed statement and looked for the shorter name (%s)."
                            % (place, _refusal(changed)),)
    if refused:
        return "not_testable", "statement_refused", "%s at %s (%s)." % (
            "The value left its place, but the database refused the statement" if outside
            else "The database refused the statement", place, _refusal(refused))
    if any(token in item["sql"] for item in marked):
        return SILENT + ("The marker stayed inside a string of the statement at %s." % place,)
    return SILENT + ("The statement at %s did not contain the marker." % place,)


def _page_record(obs):
    """The database evidence of both requests for oracle.json and Studio."""
    shown = {}
    for name, key in (("neutral", "neutral"), ("marker", "attack")):
        item = next(iter(page_statements(obs, key)), None)
        shown[name] = item and {"sql": item["sql"][:STATEMENT_SHOWN], "connection": item["connection"],
                                "accepted": item["error"] is None, "error": item["error"]}
    return shown


ORACLES = {
    "query_accepted": query_accepted,
    "differential_content": differential_content, "state_change": state_change, "query_log": query_log,
    "html_marker": html_marker, "listener": listener, "file_read": file_read, "file_write": file_write,
    "unserialize": unserialize, "redirect": redirect,
}


def decide(kind, obs):
    """(result, reason, detail) for an oracle kind; never raises for a known kind."""
    func = ORACLES.get(kind)
    if func is None:
        return "not_testable", "no_oracle", "Unknown oracle %s." % kind
    try:
        return func(obs)
    except (KeyError, TypeError, AttributeError) as error:
        return "harness_error", "invalid_response", "Oracle input was incomplete: %s" % str(error)[:120]


def summarize(kind, obs, decision):
    """JSON-safe record of oracle inputs and decision for oracle.json."""
    def short(response):
        if response is None:
            return None
        return {"status": response.get("status"), "error": response.get("error"),
                "body_length": len(response.get("body") or ""), "body_truncated": response.get("body_truncated")}
    return {**({"database": _page_record(obs)} if kind == "query_accepted" else {}),
            "kind": kind, "decision": {"result": decision[0], "reason": decision[1], "detail": decision[2]},
            "marker": obs.get("marker"), "control_token": obs.get("control_token"),
            "values": obs.get("values"), "control": short(obs.get("control")),
            "marker_response": short(obs.get("marker_response")), "compare": short(obs.get("compare")),
            "observed": obs.get("observed"), "expect": obs.get("expect"),
            "baseline": short(obs.get("baseline_response")), "baseline_after": obs.get("baseline_after"),
            "before": obs.get("before"), "after": obs.get("after"), "write_exists": obs.get("write_exists"),
            "listener_hits": len(obs.get("hits") or ()) if "hits" in obs else None,
            "json": json.loads(json.dumps(obs.get("extra") or {}, default=str))}
