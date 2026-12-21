"""Conservative value transfers for resolved PHP functions and static methods."""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
import re
from urllib.parse import unquote_plus

from codevisor.analysis.php_symbols import php_fold
from codevisor.analysis.review_assistance import MAX_ANALYSIS_SCOPES, MAX_PATH_STEPS, VALUE_TRANSFORMS
from codevisor.analysis.review_model import OPERAND, REGISTER, REQUEST_GLOBALS, OperandRoles, local_operand_roles, scope_evidence


LIMITATIONS = (
    "Cross-file review covers resolved global functions and explicit public static methods with verified positional frames.",
    "Named arguments, unpacking, nested call frames, reference bindings, and runtime dispatch require manual review.",
    "The model follows bounded may-flow evidence. It does not establish runtime reachability or output context.",
)
FUNCTION_INIT = {"INIT_FCALL", "INIT_FCALL_BY_NAME"}
STATIC_INIT = "INIT_STATIC_METHOD_CALL"
INIT = FUNCTION_INIT | {STATIC_INIT}
FINISH = {"DO_FCALL", "DO_FCALL_BY_NAME", "DO_UCALL"}
SEND = {"SEND_VAR", "SEND_VAR_EX", "SEND_VAL", "SEND_VAL_EX"}
FRAME_LOCALS = VALUE_TRANSFORMS | {"FETCH_R", "NOP"}
GLOBAL_NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
QUALIFIED_NAME = re.compile(r"[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)*", re.ASCII)
STATIC_OPERANDS = re.compile(r"'([^']+)',\s*'([^']+)'")
MAX_FRAME = 32
MAX_DEPTH = 4
MAX_STATES = 80_000
MAX_CROSS_FILE_LEADS = 128


@dataclass(frozen=True)
class Transfer:
    caller: int
    callee: int
    result: int | None
    arguments: tuple[tuple[int, int], ...]
    position: tuple[int, int]


def _compiled_target(row):
    opcode, operands = row["opcode"], row["operands"]
    if opcode == STATIC_INIT:
        parts = STATIC_OPERANDS.fullmatch(operands)
        if parts:
            receiver, method = (unquote_plus(value) for value in parts.groups())
            receiver = receiver.removeprefix("\\")
            if QUALIFIED_NAME.fullmatch(receiver) and GLOBAL_NAME.fullmatch(method):
                return "method", php_fold(f"{receiver}::{method}")
    elif opcode in FUNCTION_INIT and operands.startswith("'") and operands.endswith("'"):
        name = unquote_plus(operands[1:-1])
        if GLOBAL_NAME.fullmatch(name):
            return "function", php_fold(name)
    return None


def _parameters(scope):
    rows = scope["instructions"]
    if (scope["kind"] not in {"function", "method"} or scope.get("reference_bindings") or not scope.get("source_sha256")
            or any(row["opcode"] in {"RECV_INIT", "RECV_VARIADIC", "RETURN_BY_REF"} for row in rows)):
        return None
    parameters = tuple(row["index"] for row in rows if row["opcode"] == "RECV")
    if parameters != tuple(range(len(parameters))):
        return None
    if any(not rows[index]["result"].startswith("!") or not rows[index]["span"] for index in parameters):
        return None
    return parameters


def _call_frame(rows, start, block_end, parameters):
    """Recognize one non-nested frame within a verified normal-flow block."""
    call_roles = {start: OperandRoles()}
    arguments = []
    for row in rows[start + 1:min(block_end + 1, start + MAX_FRAME)]:
        index, opcode = row["index"], row["opcode"]
        if opcode in FRAME_LOCALS and local_operand_roles(row) is not None:
            continue
        if opcode in SEND and OPERAND.fullmatch(row["operands"]) and row["span"]:
            register = REGISTER.fullmatch(row["operands"])
            call_roles[index] = OperandRoles(uses=(row["operands"],) if register else ())
            arguments.append(index)
            continue
        if (opcode in FINISH and row["span"] and not row["operands"] and len(arguments) == len(parameters)
                and (not row["result"] or REGISTER.fullmatch(row["result"]))):
            call_roles[index] = OperandRoles(definitions=(row["result"],) if row["result"] else ())
            return call_roles, tuple(zip(arguments, parameters)), index if row["result"] else None
        break
    return None


def _transfers(instructions, flow_by_id, scopes, source_arity):
    keys = {scope["key"]: scope for scope in scopes.values()}
    calls = defaultdict(list)
    for call in instructions["calls"]:
        calls[call["caller_key"]].append(call)
    roles, transfers = defaultdict(dict), []
    for caller_id, scope in scopes.items():
        flow = flow_by_id.get(caller_id)
        if flow is None or scope.get("reference_bindings") or not scope.get("source_sha256"):
            continue
        options = defaultdict(list)
        for call in calls[scope["key"]]:
            if call["status"] != "resolved" or len(call["targets"]) != 1:
                continue
            target = keys.get(call["targets"][0])
            if target is None or target["id"] == caller_id:
                continue
            if target["kind"] == "function" and not GLOBAL_NAME.fullmatch(call["spelling"]):
                continue
            # Source resolution admits only explicit public static method targets.
            signature = target["kind"], php_fold(target["name"])
            options[call["span"]["start_line"], signature].append((call, target))
        rows = scope["instructions"]
        starts = [(row, target) for row in rows if (target := _compiled_target(row)) and row["line"] is not None]
        counts = Counter((row["line"], target) for row, target in starts)
        block_ends = {index: block["end"] for block in flow["blocks"]
                      for index in range(block["start"], block["end"] + 1) if rows[index]["opcode"] in INIT}
        for row, signature in starts:
            point = row["line"], signature
            origin = row["index"]
            if counts[point] != 1 or len(options[point]) != 1 or origin not in block_ends or row["span"] is None:
                continue
            (call, target), = options[point]
            arity = call.get("positional_arity")
            if "positional_arity" not in call or (target["kind"] == "method" and arity is None):
                arity = source_arity(scope, call)
            parameters = _parameters(target)
            if parameters is None or arity != len(parameters):
                continue
            frame = _call_frame(rows, origin, block_ends[origin], parameters)
            if frame is None:
                continue
            effects, arguments, result = frame
            roles[caller_id].update(effects)
            transfers.append(Transfer(caller_id, target["id"], result, arguments, (caller_id, origin)))
    return roles, transfers


def _coverage(instructions, transfers):
    scopes = {scope["key"]: scope["path"] for scope in instructions["scopes"]}
    paths = {scope["id"]: scope["path"] for scope in instructions["scopes"]}
    resolved = sum(
        scopes.get(call["caller_key"]) != scopes.get(call["targets"][0])
        for call in instructions["calls"]
        if call["status"] == "resolved" and len(call["targets"]) == 1
    )
    eligible = sum(paths[call.caller] != paths[call.callee] for call in transfers)
    return {"resolved_cross_file_calls": resolved, "eligible_cross_file_calls": eligible}


def build_cross_file_leads(instructions, control_flow, review, source_arity=lambda scope, call: None):
    """Follow verified local links and matched call frames, with bounded context."""
    admitted = instructions["scopes"][:MAX_ANALYSIS_SCOPES]
    scopes = {scope["id"]: scope for scope in admitted}
    flow_by_id = {flow["id"]: flow for flow in control_flow["scopes"] if flow["id"] in scopes}
    roles, transfers = _transfers(instructions, flow_by_id, scopes, source_arity)
    coverage = _coverage(instructions, transfers)
    if not transfers:
        return [], len(admitted) < len(instructions["scopes"]), coverage

    calls = {item.position: item for item in transfers}
    sends, return_to = {}, defaultdict(list)
    for transfer in transfers:
        for position, (send, receive) in enumerate(transfer.arguments, 1):
            sends[transfer.caller, send] = transfer, receive, position
        if transfer.result is not None:
            return_to[transfer.callee].append(transfer)

    participating = {item.caller for item in transfers} | {item.callee for item in transfers}
    local, points, roots = defaultdict(list), {}, {}
    for item in review["scopes"]:
        scope_id = item["id"]
        if scope_id not in participating:
            continue
        scope = scopes[scope_id]
        events, edges = item["events"], item["edges"]
        if scope_id in roles:
            events, edges, _ = scope_evidence(scope, flow_by_id[scope_id], roles[scope_id])
        definitions = {edge["definition"] for edge in edges}
        for event in events:
            node = scope_id, event["index"]
            points[node] = event
            row = scope["instructions"][event["index"]]
            source = REQUEST_GLOBALS.get(row["operands"]) if row["opcode"] == "FETCH_R" else None
            if source and row["fetch"] == "global" and event["definitions"] and event["span"] and event["index"] in definitions:
                roots[node] = source
        for edge in edges:
            local[scope_id, edge["definition"]].append(((scope_id, edge["use"]), edge["reason"]))

    def successors(node, stack):
        event = points[node]
        if event["opcode"] == "RETURN":
            # Match an argument-derived return to its original call. A direct
            # source inside a callee can return to any verified caller.
            available = [calls[stack[-1]]] if stack else return_to[node[0]]
            for call in available:
                if call.callee == node[0] and call.result is not None:
                    yield (call.caller, call.result), stack[:-1], "The callee's return supplies this matched call result."
        elif node in sends:
            call, receive, position = sends[node]
            if len(stack) < MAX_DEPTH and call.position not in stack:
                yield (call.callee, receive), (*stack, call.position), (
                    f"Positional argument {position} supplies the by-value parameter in the resolved callee."
                )
        elif event["definitions"]:
            for target, reason in local[node]:
                operation = points[target]["opcode"]
                if operation in VALUE_TRANSFORMS | {"ECHO", "RETURN"} or target in sends:
                    yield target, stack, reason

    def describe(node, label, reason):
        event = points[node]
        return {"scope_id": node[0], "path": scopes[node[0]]["path"], "index": node[1],
                "line": event["line"], "span": event["span"], "label": label, "reason": reason}

    queue = deque((root, root, ()) for root in roots)
    prior = {state: (None, "", 0) for state in queue}
    leads, reported = [], set()
    truncated = len(admitted) < len(instructions["scopes"])
    while queue:
        state = queue.popleft()
        root, node, stack = state
        parent, reason, depth = prior[state]
        event = points[node]
        if event["opcode"] == "ECHO" and event["span"]:
            pair = root, node
            if pair in reported:
                continue
            steps = []
            while parent is not None:
                current = state[1]
                steps.append(describe(current, points[current]["opcode"], reason))
                state = parent
                parent, reason, _ = prior[state]
            origin = describe(root, f"{roots[root]} read", "VLD records a direct request-global read.")
            sink = describe(node, f"ECHO at {scopes[node[0]]['name']}", "This instruction consumes the modeled value.")
            if all(step["path"] == origin["path"] for step in steps):
                continue
            leads.append({"scope_id": node[0], "path": sink["path"], "origin": origin, "sink": sink,
                          "steps": [origin, *reversed(steps)], "cross_file": True,
                          "reason": "Verified local value links and matched PHP calls connect the input to output across files."})
            reported.add(pair)
            if len(leads) >= MAX_CROSS_FILE_LEADS:
                return leads, True, coverage
            continue
        if depth >= MAX_PATH_STEPS - 1:
            truncated = True
            continue
        for next_node, context, evidence in successors(node, stack):
            next_state = root, next_node, context
            if next_state not in prior:
                if len(prior) >= MAX_STATES:
                    return leads, True, coverage
                prior[next_state] = state, evidence, depth + 1
                queue.append(next_state)
    return leads, truncated, coverage
