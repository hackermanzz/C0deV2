"""Bounded, local evidence packets for human defensive review."""

from collections import defaultdict, deque

from codevisor.analysis.review_model import REQUEST_GLOBALS


MAX_CANDIDATES = 256
MAX_ANALYSIS_SCOPES = 5_000
MAX_PACKET_EVENTS = 300
MAX_PACKET_EDGES = 600
MAX_PACKET_CALLS = 32
MAX_PACKET_DIAGNOSTICS = 48
MAX_PATH_STEPS = 24

LIMITATIONS = [
    "Candidates cover a modeled path per output from a direct request-global read in the same scope. Array reads use a literal index.",
    "A candidate is potential flow evidence, not proof of attacker control, runtime reachability, or a vulnerability.",
    "The local pass stops at call boundaries. Aliases, object state, framework inputs, and sanitization semantics require manual review.",
    "Comparisons and unsupported value operations stop propagation.",
    "Paths requiring more than 24 evidence steps are omitted from candidates.",
]
VALUE_TRANSFORMS = {"FETCH_DIM_R", "ASSIGN", "CONCAT", "ADD", "SUB", "MUL", "QM_ASSIGN"}
REQUEST_REFERENCES = {**REQUEST_GLOBALS, "'_FILES'": "$_FILES", "'_SERVER'": "$_SERVER"}


def request_reference_locations(instructions):
    """Group compiled global reads by distinct file and physical line."""
    locations = defaultdict(set)
    for scope in instructions["scopes"]:
        for row in scope["instructions"]:
            if row["opcode"] not in {"FETCH_R", "FETCH_IS"} or row["fetch"] != "global" or row["span"] is None:
                continue
            name = REQUEST_REFERENCES.get(row["operands"])
            if name is not None:
                locations[name].add((scope["path"], row["line"]))
    return dict(locations)


def request_reference_counts(instructions):
    return {name: len(lines) for name, lines in sorted(request_reference_locations(instructions).items())}


def _instruction_index(instructions):
    return {scope["id"]: scope for scope in instructions.get("scopes", [])}


def _candidate_paths(ins_scope, review_scope):
    if not review_scope["edges"]:
        return
    rows = {row["index"]: row for row in ins_scope["instructions"]}
    events = {event["index"]: event for event in review_scope["events"]}
    edges_from = defaultdict(list)
    for edge in review_scope["edges"]:
        edges_from[edge["definition"]].append(edge)
    sources = {index: REQUEST_GLOBALS[row["operands"]] for index, row in rows.items()
               if row["opcode"] == "FETCH_R" and row["fetch"] == "global"
               and row["operands"] in REQUEST_GLOBALS and row["span"] is not None and index in edges_from}
    queue = deque((index, 0) for index in sources)
    visited = set(sources)
    predecessor = {}
    while queue:
        definition, depth = queue.popleft()
        if depth >= MAX_PATH_STEPS - 1:
            continue
        for edge in edges_from[definition]:
            use = edge["use"]
            if use in visited:
                continue
            visited.add(use)
            predecessor[use] = edge
            event = events[use]
            opcode = event["opcode"]
            if opcode in VALUE_TRANSFORMS and event["definitions"]:
                queue.append((use, depth + 1))
            if opcode != "ECHO" or event["span"] is None:
                continue

            path = []
            cursor = use
            while cursor not in sources:
                previous = predecessor[cursor]
                path.append(previous)
                cursor = previous["definition"]
            label = sources[cursor]
            source = _point(rows[cursor], f"Read {label}")
            steps = [{**source, "reason": "VLD reports a direct read of a recognized request global."}]
            for link in reversed(path):
                step = events[link["use"]]
                operation = step["opcode"]
                if operation == "ECHO":
                    reason = "The ECHO instruction reads the value for output."
                else:
                    reason = f"The modeled {operation} reads the value and defines a local result."
                steps.append({**_point(step, operation), "reason": f"{link['reason']} {reason}"})
            yield {"scope_id": review_scope["id"], "path": review_scope["path"],
                   "origin": _point(rows[cursor], f"{label} read"),
                   "sink": _point(event, f"ECHO at {review_scope['name']}"),
                   "steps": steps, "reason": "Modeled local value links connect this request-global read to an ECHO in the same scope."}


def _point(row, label):
    return {"index": row["index"], "line": row["line"], "span": row["span"], "label": label}


def build_candidates(instructions, review):
    """Return source-anchored potential request-input-to-ECHO evidence."""
    if instructions.get("schema") != 1 or review.get("schema") != 1:
        raise ValueError("Potential-flow evidence requires schema version one.")
    ins_by_id = _instruction_index(instructions)
    reviews = {scope["id"]: scope for scope in review.get("scopes", [])}
    items, output_limited = [], False
    scope_limited = len(reviews) > MAX_ANALYSIS_SCOPES
    limitations = list(LIMITATIONS)
    if scope_limited:
        limitations.append("Scope analysis reached its fixed limit; remaining scopes were omitted.")
    missing_identity = has_diagnostics = False
    for scope_id in sorted(reviews)[:MAX_ANALYSIS_SCOPES]:
        scope = reviews[scope_id]
        ins_scope = ins_by_id.get(scope_id)
        if ins_scope is None or scope.get("source_sha256") is None or scope.get("file_sha256") is None:
            missing_identity = True
            continue
        if scope.get("diagnostics"):
            has_diagnostics = True
        for item in _candidate_paths(ins_scope, scope):
            if len(items) >= MAX_CANDIDATES:
                output_limited = True
                break
            items.append(item)
        if output_limited:
            break
    if output_limited:
        limitations.append("Candidate output reached its fixed item limit; additional candidates were omitted.")
    if missing_identity:
        limitations.append("One or more scopes lack verified source identity; candidates from them were omitted.")
    if has_diagnostics:
        limitations.append("One or more scopes have local flow diagnostics; candidate evidence may be incomplete.")
    return {"schema": 1, "items": items, "truncated": scope_limited or output_limited,
            "limitations": list(dict.fromkeys(limitations))}


def build_model_packet(instructions, review, scope_id, *, candidate_refs=None):
    """Build a bounded JSON-ready packet for one scope; source text is excluded."""
    if instructions.get("schema") != 1 or review.get("schema") != 1:
        raise ValueError("Model packets require schema version one.")
    ins_scope = next((scope for scope in instructions.get("scopes", []) if scope["id"] == scope_id), None)
    scope = next((item for item in review.get("scopes", []) if item["id"] == scope_id), None)
    if ins_scope is None or scope is None:
        raise ValueError("The selected scope is not present in both evidence models.")
    candidates = candidate_refs or []
    if isinstance(candidates, dict):
        candidates = candidates.get("items", [])
    candidates = [item for item in candidates if item["scope_id"] == scope_id]
    preferred = {point["index"] for item in candidates for point in (item["origin"], item["sink"])}
    order = sorted(scope["events"], key=lambda event: (event["index"] not in preferred, event["index"]))
    events = sorted(order[:MAX_PACKET_EVENTS], key=lambda event: event["index"])
    indices = {event["index"] for event in events}
    scope_edges = [edge for edge in scope["edges"] if edge["definition"] in indices and edge["use"] in indices]
    edges = scope_edges[:MAX_PACKET_EDGES]
    scope_calls = [call for call in instructions.get("calls", []) if call["caller_key"] == scope["key"]]
    calls = [{**call, "targets": call["targets"][:6], "target_count": len(call["targets"])}
             for call in scope_calls[:MAX_PACKET_CALLS]]
    candidate_refs = [{"origin_index": item["origin"]["index"], "sink_index": item["sink"]["index"]}
                      for item in candidates if item["origin"]["index"] in indices and item["sink"]["index"] in indices]
    limitations = list(review.get("limitations", []))
    limitations.extend(item["message"] for item in scope.get("diagnostics", [])[:MAX_PACKET_DIAGNOSTICS])
    if len(events) < len(scope["events"]):
        limitations.append("Scope event list was truncated to the packet budget.")
    if len(edges) < len(scope_edges):
        limitations.append("Scope edge list was truncated to the packet budget.")
    return {"schema": 1, "scope": {"id": scope["id"], "key": scope["key"], "kind": scope["kind"],
                                      "name": scope["name"], "path": scope["path"],
                                      "file_sha256": scope["file_sha256"], "source_sha256": scope["source_sha256"],
                                      "opcode_sha256": scope["opcode_sha256"], "span": scope["span"]},
            "anchors": [{"id": f"scope-{scope_id}-instruction-{event['index']}", "index": event["index"],
                         "line": event["line"], "opcode": event["opcode"], "span": event["span"],
                         "definitions": event["definitions"], "uses": event["uses"]} for event in events],
            "edges": edges, "calls": calls, "candidate_refs": candidate_refs,
            "diagnostics": scope.get("diagnostics", [])[:MAX_PACKET_DIAGNOSTICS],
            "limitations": list(dict.fromkeys(limitations)),
            "truncated": (len(events) < len(scope["events"]) or len(edges) < len(scope_edges)
                          or len(scope_calls) > MAX_PACKET_CALLS
                          or any(call["target_count"] > len(call["targets"]) for call in calls)
                          or len(scope.get("diagnostics", [])) > MAX_PACKET_DIAGNOSTICS)}
