"""Small, digest-backed display windows for the optional Studio reader."""

import re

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
    "control_matched": "The control request without the marker gave the same result, so the effect could not be "
                       "attributed to the marker. This is not a safety verdict.",
    "no_template": "No test template exists for how this code is reached.",
    "no_oracle": "No automatic check exists for this kind of finding.",
    "incomplete_plugin": "The plugin could not be activated, usually because files are missing from the upload.",
    "missing_dependency": "A plugin this one requires was not found. Place its ZIP in inputs/dependencies/.",
    "no_plugin_header": "The upload has no WordPress plugin header, so it cannot be installed.",
    "multiple_plugins": "The upload holds more than one plugin, so the one to test is unclear.",
    "unsupported_environment": "No WordPress and PHP combination the plugin supports is available.",
    "spec_rejected": "The test plan written by Claude did not pass validation.",
    "digest_mismatch": "The kept upload no longer matches the one that was analysed.",
    "provider_unavailable": "Claude was not available to write the test plan.",
    "helper_unavailable": "The confirmation helper on this computer was not reachable.",
    "sandbox_failed": "The sandbox could not be set up or run. Try again.",
    "timeout": "The test took too long and was stopped. Try again.",
    "busy": "Another confirmation was running. Try again shortly.",
    "invalid_response": "The helper returned an unusable answer. Try again.",
}
CONFIRM_ENVIRONMENT_KEYS = (("wordpress", "WordPress"), ("php", "PHP"), ("mariadb", "MariaDB"))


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


def confirm_spec_summary(spec):
    if not isinstance(spec, dict):
        return None
    oracle = spec.get("oracle") if isinstance(spec.get("oracle"), dict) else {}
    fixtures = spec.get("fixtures") if isinstance(spec.get("fixtures"), list) else []
    return {"template": spec.get("template"), "role": spec.get("role"), "oracle": oracle.get("kind"),
            "fixtures": len(fixtures), "rationale": spec.get("rationale")}
