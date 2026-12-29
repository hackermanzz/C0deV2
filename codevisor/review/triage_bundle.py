"""Per-finding evidence bundle for read-only triage, and the bundle for one function review.

The bundle is a self-contained JSON document: the finding, the source text that
matters for it, the functions and project call graph around the sink, the
guards that precede the sink, and the web entry points that reach it. The
triage tools serve this document and nothing else.

Partial-file convention: a file entry with ``partial: true`` keeps ``text`` with
the original line structure (``text.split("\\n")[n - 1]`` is line ``n``) but the
lines outside ``windows`` are empty strings. ``windows`` is a sorted list of
inclusive, one-based ``[start_line, end_line]`` ranges that hold real text.
"""

from __future__ import annotations

import json
import re

from codevisor.analysis import entry_points as ep
from codevisor.analysis.input_inventory import source_bytes
from codevisor.review.validator_protocol import MAX_CALL_SITES

BUNDLE_SCHEMA = 1
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_FILES = 40
MAX_FUNCTIONS = 60
MAX_CALLS = 1000
MAX_CALLS_PER_FUNCTION = 150
HOP_FANOUT = 10
MARGINS = (60, 25, 8)
SAFETY = 4096

FN_NODES = frozenset({"function_definition", "method_declaration", "anonymous_function",
                      "arrow_function", "class_declaration", "trait_declaration",
                      "interface_declaration", "enum_declaration", "anonymous_class"})
KNOWN_GUARD_CALLS = frozenset({
    "current_user_can", "user_can", "is_super_admin", "is_user_logged_in", "check_ajax_referer",
    "check_admin_referer", "wp_verify_nonce", "is_numeric", "in_array", "filter_var", "preg_match",
    "ctype_digit", "ctype_alnum", "is_int", "absint", "wp_validate_redirect",
})
EXIT_CALLS = frozenset({"wp_die", "die", "exit", "wp_send_json", "wp_send_json_error",
                        "wp_send_json_success"})
EXIT_TYPES = frozenset({"return_statement", "exit_statement", "throw_expression", "continue_statement",
                        "break_statement"})


def _compact(value) -> int:
    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _squash(text: str, limit: int = 200) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def _line_count(text: str) -> int:
    return text.count("\n") + (0 if not text or text.endswith("\n") else 1)


def _contains_byte(node, byte: int) -> bool:
    return node is not None and node.start_byte <= byte < node.end_byte


def _shared_state(folder, report: dict) -> dict:
    """Verified sources, project parse and entry discovery, reusable across findings of one report."""
    digests = report.get("sources") or {}
    sources, missing = [], []
    for path in sorted(digests):
        data = source_bytes(folder, path, digests[path])
        if data is None:
            missing.append(path)
        else:
            sources.append((path, data))
    limitations = [f"{path}: missing or did not match its saved digest; omitted from the bundle."
                   for path in missing[:20]]
    if len(missing) > 20:
        limitations.append(f"{len(missing) - 20} more source file(s) failed digest verification.")
    return {"digests": digests, "sources": sources, "data": dict(sources), "limitations": limitations,
            "project": ep._Project(sources), "entries_report": ep.discover_entry_points(sources),
            "reverse": None}


class _Builder:
    def __init__(self, folder, report: dict, finding: dict, shared: dict | None = None):
        self.finding = finding
        shared = shared if shared is not None else _shared_state(folder, report)
        self.shared = shared
        self.limitations: list[str] = list(shared["limitations"])
        self.digests = shared["digests"]
        self.sources = shared["sources"]
        self.data = shared["data"]
        self.project = shared["project"]
        self.entries_report = shared["entries_report"]
        self._reverse = shared["reverse"]
        self.keys: dict[tuple, str] = {}

    # -- units ---------------------------------------------------------
    def unit_at(self, path: str, span: dict | None, kind: str | None = None):
        f = self.project.files.get(path)
        if f is None or not f.valid or not span:
            return None
        if kind == "file":
            return (path, 0)
        index = f.by_span.get((span["start_byte"], span["end_byte"]))
        if index:
            return (path, index)
        best = None
        for i, decl in enumerate(f.decls):
            if i and ep._contains(decl.span, span) and (
                    best is None or decl.span["end_byte"] - decl.span["start_byte"]
                    < f.decls[best].span["end_byte"] - f.decls[best].span["start_byte"]):
                best = i
        return (path, best) if best else (path, 0)

    def unit_span(self, unit) -> dict:
        return self.project.unit_span(unit)

    def reverse_graph(self) -> dict:
        if self._reverse is None:
            reverse: dict = {}
            for path, f in self.project.files.items():
                if not f.valid:
                    continue
                for index in range(len(f.decls)):
                    unit = (path, index)
                    for target, _ in self.project.callees(unit):
                        reverse.setdefault(target, set()).add(unit)
            self._reverse = self.shared["reverse"] = reverse
        return self._reverse

    def hop_units(self, start, direction: str, depth: int = 2) -> list[tuple[int, tuple]]:
        graph = self.reverse_graph() if direction == "callers" else None
        seen, frontier, found = {start}, [start], []
        for hop in range(1, depth + 1):
            nxt = []
            for unit in frontier:
                if direction == "callers":
                    neighbours = sorted(graph.get(unit, ()))
                else:
                    neighbours = sorted({t for t, _ in self.project.callees(unit)})
                for n in neighbours:
                    if n not in seen and n[1] != 0:
                        seen.add(n)
                        nxt.append(n)
            nxt = nxt[:HOP_FANOUT]
            found.extend((hop, n) for n in nxt)
            frontier = nxt
        return found

    # -- functions -----------------------------------------------------
    def select_units(self, entries: list[dict]) -> tuple[list, dict]:
        finding = self.finding
        scope = finding.get("scope") or {}
        ordered: list = []
        hops: dict = {}

        def add(unit, hop=0):
            if unit is not None and unit not in hops and unit[0] in self.project.files:
                hops[unit] = hop
                ordered.append(unit)

        scope_unit = self.unit_at(scope.get("path"), scope.get("span"), scope.get("kind"))
        add(scope_unit)
        source = finding.get("source") or {}
        if source.get("path") and source.get("span"):
            add(self.unit_at(source["path"], source["span"]))
        for point in _stored_places(finding):
            add(self.unit_at(point["path"], point["span"]))
        for step in finding.get("steps") or []:
            add(self.unit_at(step.get("path"), step.get("span")))
        for entry in entries:
            handler = entry["handler"]
            if handler["path"]:
                handler_unit = self.unit_at(handler["path"], handler["span"],
                                            "file" if entry["kind"] == "script" else None)
                add(handler_unit, 1)
        if scope_unit is not None:
            for hop, unit in self.hop_units(scope_unit, "callers"):
                add(unit, hop)
            for hop, unit in self.hop_units(scope_unit, "callees"):
                add(unit, hop)
        # functions that transform the value between the source and the sink
        flow_units = [self.unit_at(source["path"], source["span"])] if source.get("path") and source.get("span") else []
        flow_units += [self.unit_at(step.get("path"), step.get("span")) for step in finding.get("steps") or []]
        for flow_unit in flow_units:
            if flow_unit is not None and flow_unit[0] in self.project.files:
                for hop, unit in self.hop_units(flow_unit, "callees", depth=1):
                    add(unit, hop)
        ordered = ordered[:MAX_FUNCTIONS]
        return ordered, scope_unit

    def make_functions(self, units: list) -> list[dict]:
        records, seen_keys = [], {}
        for unit in units:
            decl = self.project.decl(unit)
            f = self.project.files[unit[0]]
            if unit[1] == 0:
                name, signature, cls = "{main}", "{main}", None
                span = {"start_line": 1, "end_line": _line_count(self.data[unit[0]].decode("utf-8", "replace")) or 1}
            else:
                name = decl.name
                raw = f.data[decl.span["start_byte"]:decl.span["end_byte"]].decode("utf-8", "replace")
                head = re.split(r"[{]|=>", raw, maxsplit=1)[0]
                signature = _squash(head) or _squash(raw)
                cls = name.rsplit("::", 1)[0] if decl.kind == "method" and "::" in name else None
                span = decl.span
            key = f"{unit[0]}::{name}"
            if key in seen_keys:
                key = f"{key}@{span['start_line']}"
            seen_keys[key] = unit
            self.keys[unit] = key
            records.append({"key": key, "name": name, "path": unit[0], "start_line": span["start_line"],
                            "end_line": span["end_line"], "signature": signature, "class": cls})
        order = sorted(range(len(records)), key=lambda i: (records[i]["path"], records[i]["start_line"],
                                                           records[i]["key"]))
        return [records[i] for i in order]

    def make_calls(self, units: list) -> list[dict]:
        calls = []
        for unit in units:
            f = self.project.files[unit[0]]
            per = []
            for call in self.project.unit_calls(unit):
                target = self.project.resolve_call(f, call)
                callee = self.keys.get(target) if target is not None else None
                per.append({"caller": self.keys[unit], "callee": callee, "spelling": call.spelling,
                            "path": unit[0], "line": call.span["start_line"]})
            per.sort(key=lambda c: (c["callee"] is None, c["line"]))
            calls.extend(per[:MAX_CALLS_PER_FUNCTION])
        calls.sort(key=lambda c: (c["callee"] is None, c["path"], c["line"], c["spelling"], c["caller"]))
        calls = calls[:MAX_CALLS]
        calls.sort(key=lambda c: (c["path"], c["line"], c["spelling"], c["caller"], c["callee"] or ""))
        return calls

    # -- guards --------------------------------------------------------
    def guards_for(self, unit, ref_byte: int) -> list[dict]:
        path = unit[0]
        f = self.project.files[path]
        if not f.valid or unit not in self.keys:
            return []
        if unit[1] == 0:
            root = f.root
        else:
            span = f.decls[unit[1]].span
            node = f.root.descendant_for_byte_range(span["start_byte"], span["end_byte"])
            while node is not None and (node.start_byte, node.end_byte) != (span["start_byte"], span["end_byte"]):
                node = node.parent
            if node is None:
                return []
            root = node
        sink_node = f.root.descendant_for_byte_range(ref_byte, ref_byte + 1)
        results, recorded_conditions = [], set()
        stack = [root]
        while stack:
            node = stack.pop()
            if node is not root and node.type in FN_NODES:
                continue
            stack.extend(reversed(node.named_children))
            if node.start_byte >= ref_byte:
                continue
            if node.type == "if_statement":
                results.append(self._if_guard(f, node, ref_byte, self.keys[unit]))
                cond = node.child_by_field_name("condition")
                if cond is not None:
                    recorded_conditions.add((cond.start_byte, cond.end_byte))
            elif node.type == "else_if_clause":
                cond = node.child_by_field_name("condition") or next(
                    (c for c in node.named_children if c.type == "parenthesized_expression"), None)
                if cond is not None:
                    recorded_conditions.add((cond.start_byte, cond.end_byte))
            elif node.type == "function_call_expression" and node.end_byte <= ref_byte:
                name_node = node.child_by_field_name("function")
                if name_node is not None and ep._function_name(f.text(name_node)) in KNOWN_GUARD_CALLS:
                    results.append(self._call_guard(f, node, sink_node, ref_byte, self.keys[unit]))
        # drop call guards that live inside a condition already recorded as an if/elseif guard
        kept = []
        for guard in results:
            inside = guard.pop("_node", None)
            if inside is not None:
                parent, covered = inside, False
                while parent is not None:
                    if (parent.start_byte, parent.end_byte) in recorded_conditions:
                        covered = True
                        break
                    parent = parent.parent
                if covered:
                    continue
            kept.append(guard)
        kept.sort(key=lambda g: (g["path"], g["line"], g["text"]))
        return kept

    @staticmethod
    def _exits(f, body) -> bool:
        if body is None:
            return False
        statements = body.named_children if body.type in {"compound_statement", "colon_block"} else [body]
        for statement in statements:
            if statement.type in EXIT_TYPES:
                return True
            if statement.type == "expression_statement":
                for child in statement.named_children:
                    if child.type == "throw_expression":
                        return True
                    if child.type == "function_call_expression":
                        name = child.child_by_field_name("function")
                        if name is not None:
                            called = ep._function_name(f.text(name))
                            if called in EXIT_CALLS or called.startswith("wp_send_json"):
                                return True
        return False

    def _if_guard(self, f, node, ref_byte: int, scope_key: str) -> dict:
        condition = node.child_by_field_name("condition")
        body = node.child_by_field_name("body")
        text = _squash(f.text(condition)) if condition is not None else _squash(f.text(node))
        exits = self._exits(f, body)
        if node.end_byte > ref_byte:
            dominates, kind = True, "condition"
        else:
            parent = node.parent
            dominates = exits and parent is not None and parent.start_byte <= ref_byte < parent.end_byte
            kind = "early_exit" if exits else "condition"
        return {"path": f.path, "line": node.start_point.row + 1, "scope": scope_key, "kind": kind,
                "text": text, "exits": exits, "dominates_sink": bool(dominates)}

    def _call_guard(self, f, node, sink_node, ref_byte: int, scope_key: str) -> dict:
        statement = node.parent
        while statement is not None and statement.type != "expression_statement":
            if statement.type in {"compound_statement", "program", "if_statement"}:
                statement = None
                break
            statement = statement.parent
        dominates = (statement is not None and statement.end_byte <= ref_byte
                     and statement.parent is not None
                     and statement.parent.start_byte <= ref_byte < statement.parent.end_byte
                     and statement.child_count and statement.named_children[0] is node)
        text = _squash(f.text(statement if dominates else node))
        return {"path": f.path, "line": node.start_point.row + 1, "scope": scope_key, "kind": "condition",
                "text": text, "exits": False, "dominates_sink": bool(dominates), "_node": node}

    def member_lines(self, unit) -> set:
        """Lines of the constants and properties of the class that declares this method."""
        f = self.project.files[unit[0]]
        span = f.decls[unit[1]].span
        node = f.root.descendant_for_byte_range(span["start_byte"], span["end_byte"])
        while node is not None and node.type != "declaration_list":
            node = node.parent
        lines: set = set()
        for child in node.named_children if node is not None else ():
            if child.type in {"const_declaration", "property_declaration"}:
                lines.update(range(child.start_point.row + 1, child.end_point.row + 2))
        return lines

    # -- files ---------------------------------------------------------
    def file_order(self, entries: list[dict], units: list, scope_unit) -> list[str]:
        finding = self.finding
        order: list[str] = []

        def add(path):
            if path and path in self.data and path not in order:
                order.append(path)

        for step in finding.get("steps") or []:
            add(step.get("path"))
        for key in ("source", "sink", "scope"):
            add((finding.get(key) or {}).get("path"))
        ranked = sorted(units, key=lambda u: (u not in self.keys, 0 if u == scope_unit else 1))
        for unit in ranked:
            add(unit[0])
        for entry in entries:
            add(entry["registration"]["path"])
            add(entry["handler"]["path"])
        return order[:MAX_FILES]

    def relevant_lines(self, entries: list[dict], functions: list[dict], guards: list[dict]) -> dict:
        finding = self.finding
        lines: dict[str, set] = {}

        def add(path, start, end=None):
            if path and start:
                lines.setdefault(path, set()).update(range(start, (end or start) + 1))

        for step in finding.get("steps") or []:
            span = step.get("span") or {}
            add(step.get("path"), span.get("start_line"), min(span.get("end_line") or 0, (span.get("start_line") or 0) + 6) or None)
        for item in (finding.get("source") or {}, finding.get("sink") or {}, *_stored_places(finding)):
            span = item.get("span") or {}
            add(item.get("path"), span.get("start_line"), span.get("end_line"))
        scope = finding.get("scope") or {}
        span = scope.get("span") or {}
        add(scope.get("path"), span.get("start_line"))
        for entry in entries:
            reg = entry["registration"]
            add(reg["path"], reg["span"]["start_line"])
            if entry["handler"]["path"]:
                add(entry["handler"]["path"], entry["handler"]["span"]["start_line"])
        for function in functions:
            add(function["path"], function["start_line"])
        for guard in guards:
            add(guard["path"], guard["line"])
        return lines

    def build_file(self, path: str, relevant: set, budget: int):
        data = self.data[path]
        text = data.decode("utf-8", errors="replace")
        lines = _line_count(text)
        sha = self.digests[path]
        full = {"sha256": sha, "text": text, "lines": lines, "partial": False, "windows": None}
        cost = _compact(full) + len(path) + 8
        if cost <= budget:
            return full, cost
        parts = text.split("\n")
        for margin in MARGINS:
            wanted = sorted(n for n in relevant if 1 <= n <= lines)
            windows = []
            for n in wanted:
                lo, hi = max(1, n - margin), min(lines, n + margin)
                if windows and lo <= windows[-1][1] + 1:
                    windows[-1][1] = max(windows[-1][1], hi)
                else:
                    windows.append([lo, hi])
            if not windows:
                windows = [[1, min(lines, 2 * margin)]]
            keep = set()
            for lo, hi in windows:
                keep.update(range(lo, hi + 1))
            blank = "\n".join(p if (i + 1) in keep else "" for i, p in enumerate(parts))
            entry = {"sha256": sha, "text": blank, "lines": lines, "partial": True, "windows": windows}
            cost = _compact(entry) + len(path) + 8
            if cost <= budget:
                return entry, cost
        return None, 0


def _stored_places(finding: dict) -> tuple:
    """A stored finding's database calls: the first write and the read. Empty for other findings."""
    stored = finding.get("stored")
    return (stored["writes"][0], stored["read"]) if stored else ()


def build_bundle(folder, findings_report: dict, finding_id: str) -> dict:
    return _bundle(folder, findings_report, finding_id, None)


def build_bundles(folder, findings_report: dict, finding_ids) -> dict:
    """Bundles for several findings from one project parse. Each equals ``build_bundle`` byte for byte."""
    shared = _shared_state(folder, findings_report)
    return {ident: _bundle(folder, findings_report, ident, shared) for ident in finding_ids}


def bundle_factory(folder, findings_report: dict):
    """Return ``make(finding_id)`` that shares one project parse; output equals ``build_bundle``."""
    shared = _shared_state(folder, findings_report)
    return lambda finding_id: _bundle(folder, findings_report, finding_id, shared)


def _bundle(folder, findings_report: dict, finding_id: str, shared) -> dict:
    finding = next((f for f in findings_report.get("findings", []) if f.get("id") == finding_id), None)
    if finding is None:
        raise KeyError(f"finding {finding_id!r} is not in the report")
    builder = _Builder(folder, findings_report, finding, shared)
    limitations = builder.limitations
    truncated = False

    # entries relevant to this finding
    reached = (finding.get("reachability") or {}).get("entries", [])
    wanted = {item["id"] for item in reached}
    if finding.get("entry_id"):
        wanted.add(finding["entry_id"])
    pool = builder.entries_report["entries"]
    if not wanted and finding.get("scope"):
        matched, _ = ep._entries_for_scope([e for e in pool if e.get("reach")], finding["scope"])
        wanted = {e["id"] for e in matched}
    # A stored finding also needs the entries of the page that prints the value.
    stored = finding.get("stored")
    if stored:
        output = (stored.get("output_reachability") or {}).get("entries", [])
        wanted |= {item["id"] for item in output}
        reached = [*reached, *output]
    assumed = ({item["id"] for item in reached if item.get("assumed")}
               - {item["id"] for item in reached if not item.get("assumed")})
    entries = []
    for entry in pool:
        if entry["id"] in wanted:
            item = {k: v for k, v in entry.items() if k not in ("reach", "assumed_reach")}
            if entry["id"] in assumed:
                item["assumed"] = True
            entries.append(item)
    entries = entries[:16 if stored else 8]

    units, scope_unit = builder.select_units(entries)
    if scope_unit is None:
        limitations.append("The sink scope could not be located in a verified, parseable source file.")
    functions = builder.make_functions(units)
    calls = builder.make_calls(units)

    guards = []
    sink = finding.get("sink") or {}
    if scope_unit is not None and sink.get("span"):
        guards.extend(builder.guards_for(scope_unit, sink["span"]["start_byte"]))
    source = finding.get("source") or {}
    # Guards before the source and, for a stored finding, before its database calls. The last place of a unit
    # covers the earlier ones.
    before: dict = {}
    for point in (source, *_stored_places(finding)):
        if point.get("path") and point.get("span"):
            unit = builder.unit_at(point["path"], point["span"])
            if unit is not None and unit != scope_unit:
                before[unit] = max(before.get(unit, 0), point["span"]["start_byte"])
    for unit, ref_byte in before.items():
        guards.extend(builder.guards_for(unit, ref_byte))
    guards.sort(key=lambda g: (g["path"], g["line"], g["text"], g["scope"]))

    scope_key = builder.keys.get(scope_unit) if scope_unit is not None else None
    for key in ("source", "sink", "scope"):
        path = (finding.get(key) or {}).get("path")
        if path and path not in builder.data:
            limitations.append(f"{path}: needed for the {key} but unavailable (digest mismatch or missing).")

    bundle = {
        "schema": BUNDLE_SCHEMA, "finding": finding, "files": {}, "functions": functions, "calls": calls,
        "guards": guards, "entries": entries, "scope_key": scope_key, "limitations": limitations,
        "truncated": False,
    }
    # shrink the skeleton first if it alone is too big
    while _compact(bundle) > MAX_BUNDLE_BYTES // 2 and bundle["calls"]:
        bundle["calls"] = bundle["calls"][: len(bundle["calls"]) // 2]
        truncated = True

    relevant = builder.relevant_lines(entries, functions, guards)
    _add_files(bundle, builder, builder.file_order(entries, units, scope_unit), relevant, truncated)
    return bundle


def _add_files(bundle: dict, builder: _Builder, order: list, relevant: dict, truncated: bool) -> None:
    """Fill ``bundle["files"]`` in ``order`` within the size cap and set ``truncated``."""
    limitations = bundle["limitations"]
    remaining = MAX_BUNDLE_BYTES - _compact(bundle) - SAFETY
    files = {}
    for path in order:
        item, cost = builder.build_file(path, relevant.get(path, set()), remaining)
        if item is None:
            truncated = True
            limitations.append(f"{path}: omitted because the bundle size cap was reached.")
            continue
        files[path] = item
        remaining -= cost
        if item["partial"]:
            truncated = True
    if len(order) >= MAX_FILES:
        truncated = True
        limitations.append(f"File selection stopped at {MAX_FILES} files.")
    bundle["files"] = dict(sorted(files.items()))
    bundle["truncated"] = truncated
    if truncated and not any("partial" in x for x in limitations) and any(v["partial"] for v in files.values()):
        limitations.append("Some files are partial: only the listed line windows hold text.")
    while _compact(bundle) > MAX_BUNDLE_BYTES and bundle["files"]:
        bundle["files"].pop(sorted(bundle["files"])[-1])
        bundle["truncated"] = True


def function_bundle_factory(folder, findings_report: dict):
    """Return ``make(function)`` for an entry of ``describe_functions``; all calls share one project parse."""
    shared = _shared_state(folder, findings_report)
    return lambda function: _function_bundle(folder, findings_report, function, shared)


def _function_bundle(folder, findings_report: dict, function: dict, shared: dict) -> dict:
    """The evidence to review one function: the function, its callees and its call sites."""
    builder = _Builder(folder, findings_report, {}, shared)
    limitations = builder.limitations
    path, span = function["path"], function["span"]
    unit = builder.unit_at(path, span)
    if unit is None:
        limitations.append("The function could not be located in a verified, parseable source file.")

    callees = [u for _, u in builder.hop_units(unit, "callees")] if unit is not None else []
    sites = []
    if unit is not None:
        for caller in builder.reverse_graph().get(unit, ()):
            sites.extend((caller[0], call.span["start_line"], caller)
                         for target, call in builder.project.callees(caller) if target == unit)
        sites = sorted(set(sites))[:MAX_CALL_SITES]
        if not sites:
            limitations.append("No call site of the function was resolved.")
    units = list(dict.fromkeys(([unit] if unit is not None else []) + callees + [s[2] for s in sites]))
    functions = builder.make_functions(units)

    near = [unit, *(t for t, _ in builder.project.callees(unit))] if unit is not None else []
    near += [t for u in near[1:] for t, _ in builder.project.callees(u)]
    absent = sorted({builder.project.decl(u).name for u in near if u[1] and u not in builder.keys})
    if absent:
        limitations.append("Project callees that are not in the bundle: " + ", ".join(absent[:20])[:1000])

    bundle = {
        "schema": BUNDLE_SCHEMA,
        "function": {"id": function["id"], "name": function["name"], "path": path, "span": span,
                     "parameters": function["parameters"],
                     "call_sites": [{"path": p, "line": line} for p, line, _ in sites]},
        "files": {}, "functions": functions, "calls": builder.make_calls(units), "guards": [], "entries": [],
        "scope_key": builder.keys.get(unit), "limitations": limitations, "truncated": False,
    }
    truncated = False
    while _compact(bundle) > MAX_BUNDLE_BYTES // 2 and bundle["calls"]:
        bundle["calls"] = bundle["calls"][: len(bundle["calls"]) // 2]
        truncated = True

    # Bodies of the function and of its callees must be complete, also in a partial file.
    relevant = builder.relevant_lines([], functions, [])
    bodies = [(builder.project.decl(u).name, u[0], builder.project.unit_span(u))
              for u in units[:1 + len(callees)]]
    for _, body_path, body in bodies:
        relevant.setdefault(body_path, set()).update(range(body["start_line"], body["end_line"] + 1))
    for site_path, line, _ in sites:
        relevant.setdefault(site_path, set()).add(line)
    if unit is not None:
        relevant.setdefault(unit[0], set()).update(builder.member_lines(unit))
    order = builder.file_order([], units, unit)
    if path in builder.data and path not in order:
        order.insert(0, path)
    _add_files(bundle, builder, order, relevant, truncated)

    missing = sorted({name for name, body_path, _ in bodies if body_path not in bundle["files"]})
    if missing:
        limitations.append("The source is not in the bundle for: " + ", ".join(missing[:20])[:1000])
        bundle["truncated"] = True
    while _compact(bundle) > MAX_BUNDLE_BYTES and bundle["files"]:
        bundle["files"].pop(sorted(bundle["files"])[-1])
    return bundle
