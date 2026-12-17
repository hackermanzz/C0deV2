"""Oracles for dynamic confirmation: pure functions over observations (stdlib only).

Every oracle returns (result, reason, detail) with a pair valid under confirm_protocol.REASONS.
`obs` is a dict; the response dicts have the runner's shape {status, headers, body, error}.
Common keys: marker, control_token, values (expanded placeholders), control, marker_response,
compare, query_log, hits, probe_log, before, after, write_exists.
"""

import json
import re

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


def state_change(obs):
    before, after = obs.get("before"), obs.get("after")
    if before != after:
        return CONFIRMED + ("The observed state changed after the request.",)
    return SILENT + ("The observed state was unchanged after the request (HTTP %s)." % _status(obs.get("marker_response")),)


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


ORACLES = {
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
    return {"kind": kind, "decision": {"result": decision[0], "reason": decision[1], "detail": decision[2]},
            "marker": obs.get("marker"), "control_token": obs.get("control_token"),
            "values": obs.get("values"), "control": short(obs.get("control")),
            "marker_response": short(obs.get("marker_response")), "compare": short(obs.get("compare")),
            "before": obs.get("before"), "after": obs.get("after"), "write_exists": obs.get("write_exists"),
            "listener_hits": len(obs.get("hits") or ()) if "hits" in obs else None,
            "json": json.loads(json.dumps(obs.get("extra") or {}, default=str))}
