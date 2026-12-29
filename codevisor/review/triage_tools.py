"""Read-only MCP server (stdio) over one triage bundle.

Standard library only. Launch: python -I triage_tools.py --bundle <path>

The server reads the bundle file named on the command line and nothing else:
no other paths, no network, no subprocesses. Source text is data and is
returned verbatim.
"""

import argparse
import json
import sys

SERVER_NAME = "codevisor"
SERVER_VERSION = "1.0"
DEFAULT_PROTOCOL = "2025-06-18"
TOOL_BUDGET = 20
RESULT_LIMIT = 16 * 1024
READ_MAX_LINES = 150
FUNCTION_MAX_LINES = 200
SEARCH_MAX_HITS = 40
LINE_PREVIEW = 200
EXHAUSTED = "Tool budget exhausted; give your verdict now."
NOT_INCLUDED = "not included in bundle"

TOOLS = [
    {"name": "get_finding",
     "description": "The finding under triage: rule, class, CWE, severity, confidence, source, sink, steps, "
                    "sanitizers, reachability and limitations.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "read_source",
     "description": "Numbered source lines of a bundle file (at most 150 lines per call).",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string", "maxLength": 500},
         "start_line": {"type": "integer", "minimum": 1},
         "end_line": {"type": "integer", "minimum": 1}},
         "required": ["path", "start_line", "end_line"], "additionalProperties": False}},
    {"name": "search_source",
     "description": "Literal, case-insensitive search over the bundle's source text (at most 40 hits).",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "minLength": 1, "maxLength": 200},
         "path": {"type": "string", "maxLength": 500}},
         "required": ["text"], "additionalProperties": False}},
    {"name": "list_functions",
     "description": "Functions and methods known to the bundle, optionally for one file.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string", "maxLength": 500}},
                     "additionalProperties": False}},
    {"name": "get_function",
     "description": "Span and numbered body (at most 200 lines) of a function, by name or key.",
     "inputSchema": {"type": "object", "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 300}},
                     "required": ["name"], "additionalProperties": False}},
    {"name": "get_callers",
     "description": "Call sites in the bundle that call the named function.",
     "inputSchema": {"type": "object", "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 300}},
                     "required": ["name"], "additionalProperties": False}},
    {"name": "get_callees",
     "description": "Calls made by the named function.",
     "inputSchema": {"type": "object", "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 300}},
                     "required": ["name"], "additionalProperties": False}},
    {"name": "get_guards",
     "description": "Conditions and early exits before the sink (default), or in the function containing path:line.",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string", "maxLength": 500},
         "line": {"type": "integer", "minimum": 1}},
         "additionalProperties": False}},
    {"name": "get_entry_points",
     "description": "Web entry points that reach this finding, with authentication and guard information. "
                    "assumed: true means that the path follows a guessed call target; check it in the source.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
]


class ToolError(Exception):
    pass


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def cap_result(text: str) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= RESULT_LIMIT:
        return text
    marker = f"\n[truncated: result exceeded {RESULT_LIMIT} bytes]"
    room = RESULT_LIMIT - len(marker.encode("utf-8"))
    return raw[:room].decode("utf-8", errors="ignore") + marker


class Bundle:
    def __init__(self, data: dict):
        self.data = data
        self.finding = data.get("finding") or {}
        self.files = data.get("files") or {}
        self.functions = data.get("functions") or []
        self.calls = data.get("calls") or []
        self.guards = data.get("guards") or []
        self.entries = data.get("entries") or []
        self.scope_key = data.get("scope_key")
        self._lines = {}

    def lines_of(self, path):
        cached = self._lines.get(path)
        if cached is None:
            entry = self.files[path]
            cached = entry["text"].split("\n")[: entry["lines"]]
            self._lines[path] = cached
        return cached

    def included(self, path, number) -> bool:
        entry = self.files[path]
        if not entry.get("partial"):
            return 1 <= number <= entry["lines"]
        return any(lo <= number <= hi for lo, hi in entry.get("windows") or [])

    def line_text(self, path, number) -> str:
        return self.lines_of(path)[number - 1].rstrip("\r")

    def numbered(self, path, start, end) -> str:
        out, gap = [], None
        for n in range(start, end + 1):
            if self.included(path, n):
                if gap:
                    out.append(f"[lines {gap[0]}-{gap[1]} {NOT_INCLUDED}]")
                    gap = None
                out.append(f"{n:>6}: {self.line_text(path, n)}")
            else:
                gap = (gap[0], n) if gap else (n, n)
        if gap:
            out.append(f"[lines {gap[0]}-{gap[1]} {NOT_INCLUDED}]")
        return "\n".join(out)

    def find_path(self, raw):
        if not isinstance(raw, str) or not raw:
            raise ToolError("path must be a non-empty string")
        path = raw.replace("\\", "/")
        while path.startswith("./"):
            path = path[2:]
        if path in self.files:
            return path
        raise ToolError(f"path is not part of this bundle: {raw[:200]}")

    def match_functions(self, name):
        if not isinstance(name, str) or not name.strip():
            raise ToolError("name must be a non-empty string")
        wanted = name.strip().lower()
        exact = [f for f in self.functions if f["key"].lower() == wanted or f["name"].lower() == wanted]
        if exact:
            return exact
        return [f for f in self.functions
                if f["name"].lower().endswith("::" + wanted) or f["name"].lower().endswith("\\" + wanted)]

    def function_at(self, path, line):
        best = None
        for f in self.functions:
            if f["path"] == path and f["start_line"] <= line <= f["end_line"]:
                if best is None or (f["end_line"] - f["start_line"]) < (best["end_line"] - best["start_line"]):
                    best = f
        return best


def _int(arguments, key, default=None, minimum=1):
    value = arguments.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ToolError(f"{key} must be an integer")
    return max(minimum, value)


def _loc(item):
    span = item.get("span") or {}
    return f"{item.get('path')}:{span.get('start_line')}"


def tool_get_finding(bundle, arguments):
    f = bundle.finding
    view = {key: f.get(key) for key in ("id", "rule", "class", "cwe", "title", "severity", "confidence",
                                        "priority", "interprocedural") if key in f}
    for key in ("source", "sink"):
        item = f.get(key) or {}
        view[key] = {**{k: v for k, v in item.items() if k != "span"}, "at": _loc(item)}
    scope = f.get("scope") or {}
    view["scope"] = {"name": scope.get("name"), "kind": scope.get("kind"), "at": _loc(scope)}
    view["steps"] = [{"at": _loc(s), "reason": s.get("reason")} for s in f.get("steps") or []]
    view["sanitizers"] = f.get("sanitizers") or []
    view["reachability"] = f.get("reachability")
    stored = f.get("stored")
    if stored:
        # One write only: the other writes of the column would fill the result.
        view["stored"] = {"table": stored["table"], "column": stored["column"], "type": stored.get("type"),
                          "write_at": _loc(stored["writes"][0]), "read_at": _loc(stored["read"]),
                          "output_reachability": stored.get("output_reachability")}
    view["limitations"] = f.get("limitations") or []
    view["bundle_limitations"] = bundle.data.get("limitations") or []
    view["bundle_truncated"] = bool(bundle.data.get("truncated"))
    return compact(view)


def tool_read_source(bundle, arguments):
    path = bundle.find_path(arguments.get("path"))
    entry = bundle.files[path]
    total = entry["lines"]
    start = _int(arguments, "start_line")
    end = _int(arguments, "end_line", start)
    if total == 0 or start > total:
        raise ToolError(f"start_line {start} is beyond the end of {path} ({total} lines)")
    notes = []
    if end < start:
        end = start
    if end > total:
        end = total
        notes.append(f"end_line clamped to {total}")
    if end - start + 1 > READ_MAX_LINES:
        end = start + READ_MAX_LINES - 1
        notes.append(f"range limited to {READ_MAX_LINES} lines; continue from line {end + 1}")
    header = f"{path} lines {start}-{end} of {total}" + (" (partial file)" if entry.get("partial") else "")
    body = bundle.numbered(path, start, end)
    return "\n".join([header, body] + [f"[{n}]" for n in notes])


def tool_search_source(bundle, arguments):
    text = arguments.get("text")
    if not isinstance(text, str) or not text:
        raise ToolError("text must be a non-empty string")
    needle = text.lower()
    paths = [bundle.find_path(arguments["path"])] if arguments.get("path") else sorted(bundle.files)
    hits, more = [], False
    for path in paths:
        for number, line in enumerate(bundle.lines_of(path), 1):
            if needle in line.lower() and bundle.included(path, number):
                if len(hits) >= SEARCH_MAX_HITS:
                    more = True
                    break
                hits.append(f"{path}:{number}: {line.rstrip(chr(13)).strip()[:LINE_PREVIEW]}")
        if more:
            break
    if not hits:
        return "no matches"
    return "\n".join(hits + ([f"[more than {SEARCH_MAX_HITS} hits; narrow the search]"] if more else []))


def tool_list_functions(bundle, arguments):
    path = bundle.find_path(arguments["path"]) if arguments.get("path") else None
    rows = [{"key": f["key"], "name": f["name"], "lines": f"{f['start_line']}-{f['end_line']}",
             "signature": f["signature"]} for f in bundle.functions if path is None or f["path"] == path]
    return compact(rows) if rows else "no functions"


def tool_get_function(bundle, arguments):
    matches = bundle.match_functions(arguments.get("name"))
    if not matches:
        raise ToolError("no function with that name or key in the bundle")
    if len(matches) > 1:
        return "ambiguous; call again with one of these keys:\n" + "\n".join(f["key"] for f in matches)
    f = matches[0]
    header = f"{f['key']} {f['path']}:{f['start_line']}-{f['end_line']}\n{f['signature']}"
    if f["path"] not in bundle.files:
        return header + f"\n[file {NOT_INCLUDED}]"
    end = min(f["end_line"], f["start_line"] + FUNCTION_MAX_LINES - 1)
    note = f"\n[body limited to {FUNCTION_MAX_LINES} lines]" if end < f["end_line"] else ""
    return header + "\n" + bundle.numbered(f["path"], f["start_line"], end) + note


def tool_get_callers(bundle, arguments):
    keys = {f["key"] for f in bundle.match_functions(arguments.get("name"))}
    if not keys:
        raise ToolError("no function with that name or key in the bundle")
    rows = [{"caller": c["caller"], "spelling": c["spelling"], "at": f"{c['path']}:{c['line']}"}
            for c in bundle.calls if c.get("callee") in keys]
    return compact(rows) if rows else "no callers in the bundle"


def tool_get_callees(bundle, arguments):
    keys = {f["key"] for f in bundle.match_functions(arguments.get("name"))}
    if not keys:
        raise ToolError("no function with that name or key in the bundle")
    rows = [{"callee": c.get("callee"), "spelling": c["spelling"], "at": f"{c['path']}:{c['line']}"}
            for c in bundle.calls if c["caller"] in keys]
    return compact(rows) if rows else "no calls recorded"


def tool_get_guards(bundle, arguments):
    path, line = arguments.get("path"), arguments.get("line")
    if path is None and line is None:
        key, label = bundle.scope_key, "sink scope"
    else:
        if path is None or line is None:
            raise ToolError("give both path and line, or neither")
        path = bundle.find_path(path)
        function = bundle.function_at(path, _int(arguments, "line"))
        if function is None:
            raise ToolError("no function in the bundle contains that location")
        key, label = function["key"], function["key"]
    rows = [{"at": f"{g['path']}:{g['line']}", "kind": g["kind"], "text": g["text"], "exits": g["exits"],
             "dominates_sink": g["dominates_sink"]} for g in bundle.guards if g["scope"] == key]
    if not rows:
        return f"no guards recorded for {label}"
    return compact(rows)


def tool_get_entry_points(bundle, arguments):
    rows = []
    for e in bundle.entries:
        rows.append({
            "id": e["id"], "kind": e["kind"], "hook": e.get("hook"), "route": e.get("route"),
            "methods": e.get("methods"), "unauthenticated": e.get("unauthenticated"),
            "permission_callback": e.get("permission_callback"),
            "registered_at": _loc(e["registration"]),
            "handler": {"name": e["handler"].get("name"), "at": _loc(e["handler"]) if e["handler"].get("path") else None},
            "guards": {k: [f"{g['path']}:{g['span']['start_line']}" for g in v]
                       for k, v in (e.get("guards") or {}).items()},
            **({"assumed": True} if e.get("assumed") else {}),
        })
    return compact(rows) if rows else "no web entry point reaches this finding"


HANDLERS = {
    "get_finding": tool_get_finding, "read_source": tool_read_source, "search_source": tool_search_source,
    "list_functions": tool_list_functions, "get_function": tool_get_function, "get_callers": tool_get_callers,
    "get_callees": tool_get_callees, "get_guards": tool_get_guards, "get_entry_points": tool_get_entry_points,
}


# A function review has no finding, so these tools have nothing to serve.
FINDING_TOOLS = frozenset({"get_finding", "get_guards", "get_entry_points"})


class Server:
    def __init__(self, bundle: Bundle):
        self.bundle = bundle
        self.hidden = FINDING_TOOLS if "function" in bundle.data else frozenset()
        self.calls = 0

    def reply(self, ident, result=None, error=None):
        message = {"jsonrpc": "2.0", "id": ident}
        if error is not None:
            message["error"] = error
        else:
            message["result"] = result
        return message

    def call_tool(self, params):
        name = params.get("name")
        if name not in HANDLERS or name in self.hidden:
            raise LookupError(f"unknown tool: {str(name)[:100]}")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return {"content": [{"type": "text", "text": "arguments must be an object"}], "isError": True}
        self.calls += 1
        if self.calls > TOOL_BUDGET:
            return {"content": [{"type": "text", "text": EXHAUSTED}], "isError": False}
        try:
            text, is_error = HANDLERS[name](self.bundle, arguments), False
        except ToolError as exc:
            text, is_error = f"error: {exc}", True
        except (KeyError, TypeError, ValueError, IndexError):
            text, is_error = "error: the bundle is missing data for this request", True
        return {"content": [{"type": "text", "text": cap_result(text)}], "isError": is_error}

    def handle(self, message):
        """Return the response dict for one parsed message, or None for notifications."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            ident = message.get("id") if isinstance(message, dict) else None
            return self.reply(ident, error={"code": -32600, "message": "Invalid Request"})
        method, ident = message["method"], message.get("id")
        notification = "id" not in message
        params = message.get("params")
        if params is None:
            params = {}
        if method.startswith("notifications/"):
            return None
        if not isinstance(params, dict):
            return None if notification else self.reply(ident, error={"code": -32602, "message": "Invalid params"})
        if method == "initialize":
            version = params.get("protocolVersion")
            return self.reply(ident, {
                "protocolVersion": version if isinstance(version, str) else DEFAULT_PROTOCOL,
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "capabilities": {"tools": {}}})
        if method == "ping":
            return self.reply(ident, {})
        if method == "tools/list":
            return self.reply(ident, {"tools": [tool for tool in TOOLS if tool["name"] not in self.hidden]})
        if method == "tools/call":
            try:
                return self.reply(ident, self.call_tool(params))
            except LookupError as exc:
                return self.reply(ident, error={"code": -32602, "message": str(exc)})
        if notification:
            return None
        return self.reply(ident, error={"code": -32601, "message": "Method not found"})


def serve(bundle: Bundle, stdin, stdout) -> None:
    server = Server(bundle)
    for raw in stdin:
        line = raw.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            try:
                response = server.handle(message)
            except Exception:  # noqa: BLE001 - one bad request must not end the session
                ident = message.get("id") if isinstance(message, dict) else None
                response = {"jsonrpc": "2.0", "id": ident, "error": {"code": -32603, "message": "Internal error"}}
        if response is not None:
            stdout.write(json.dumps(response, separators=(",", ":")).encode("ascii") + b"\n")
            stdout.flush()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Read-only triage tools over one bundle.")
    parser.add_argument("--bundle", required=True)
    options = parser.parse_args(argv)
    with open(options.bundle, "rb") as stream:
        bundle = Bundle(json.loads(stream.read().decode("utf-8")))
    serve(bundle, sys.stdin.buffer, sys.stdout.buffer)
    return 0


if __name__ == "__main__":
    sys.exit(main())
