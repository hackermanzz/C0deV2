"""Revision evidence and bounded, intraprocedural definition-to-use links."""

from collections import defaultdict, deque
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import Literal, TypedDict

from codevisor.analysis.control_flow import Block, ControlFlowModel, ScopeFlow
from codevisor.analysis.instruction_model import Call, Diagnostic, Instruction, InstructionModel, Scope, SourceRecord
from codevisor.analysis.php_symbols import Span, php_fold


MAX_SCOPE_INSTRUCTIONS = 4_000
MAX_REGISTERS = 256
MAX_WORK = 150_000
MAX_DEFINITIONS_PER_USE = 64
MAX_SCOPE_EDGES = 16_000
MAX_SLICE_INSTRUCTIONS = 256
MAX_SLICE_EDGES = 1_024
MAX_DIAGNOSTICS = 64
UNKNOWN_DEFINITION = -1

LIMITATIONS = (
    "Definition-to-use links describe modeled local values on verified normal-flow edges. A missing link does not establish absence of a dependency.",
    "Aliases, reference parameters and captures, callee behavior, exception flow, object state, and framework dispatch are outside this model.",
    "Slicing follows modeled value links only. It does not infer control dependencies or runtime reachability.",
)
COMPARISON_LIMITATIONS = (
    "Only unique declarations at the same project-relative path are paired. Moved, duplicate, or anonymous declarations may need manual comparison.",
    "Source and opcode fingerprints show differences in saved evidence. They do not establish behavioral equivalence.",
)

REGISTER = re.compile(r"[!$~][0-9]+")
OPERAND = re.compile(r"(?:[!$~][0-9]+|'[^']*'|<(?:true|false|array)>|null|[+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)")
JUMP = re.compile(r"->[0-9]+")
BINARY = frozenset({"ADD", "SUB", "MUL", "CONCAT", "IS_EQUAL", "IS_NOT_EQUAL", "IS_IDENTICAL",
                    "IS_NOT_IDENTICAL", "IS_SMALLER", "IS_SMALLER_OR_EQUAL"})
UNARY = frozenset({"BOOL", "BOOL_NOT", "QM_ASSIGN"})
INC_DEC = frozenset({"PRE_INC", "PRE_DEC", "POST_INC", "POST_DEC"})
CONDITIONAL = frozenset({"JMPZ", "JMPNZ", "JMPZ_EX", "JMPNZ_EX", "JMP_SET"})
REQUEST_GLOBALS = {"'_GET'": "$_GET", "'_POST'": "$_POST", "'_COOKIE'": "$_COOKIE", "'_REQUEST'": "$_REQUEST"}


class Event(TypedDict):
    index: int
    line: int | None
    span: Span | None
    opcode: str
    definitions: list[str]
    uses: list[str]


class EvidenceEdge(TypedDict):
    definition: int
    use: int
    variable: str
    reason: str


class FlowDiagnostic(TypedDict):
    index: int | None
    code: str
    message: str


class ReviewScope(TypedDict):
    id: int
    key: str
    path: str
    kind: str
    name: str
    span: Span | None
    name_span: Span | None
    source_sha256: str | None
    file_sha256: str
    opcode_sha256: str | None
    events: list[Event]
    edges: list[EvidenceEdge]
    diagnostics: list[FlowDiagnostic]


class ReviewModel(TypedDict):
    schema: Literal[1]
    sources: list[SourceRecord]
    scopes: list[ReviewScope]
    calls: list[Call]
    diagnostics: list[Diagnostic]
    limitations: list[str]


@dataclass(frozen=True)
class OperandRoles:
    definitions: tuple[str, ...] = ()
    uses: tuple[str, ...] = ()


State = dict[str, frozenset[int]]
UNKNOWN = frozenset({UNKNOWN_DEFINITION})


def _operands(value: str, count: int) -> tuple[str, ...] | None:
    if count == 0:
        return () if not value else None
    parts = []
    for position in range(count):
        item = OPERAND.match(value)
        if item is None:
            return None
        parts.append(item[0])
        tail = value[item.end():].strip()
        if position + 1 == count:
            return tuple(parts) if not tail else None
        if not tail.startswith(","):
            return None
        value = tail[1:].lstrip()
    raise AssertionError("Invalid supported operand count")


def local_operand_roles(row: Instruction) -> OperandRoles | None:
    opcode, result, operands = row["opcode"], row["result"], row["operands"]
    if result and REGISTER.fullmatch(result) is None:
        return None
    targets = (result,) if result else ()
    if opcode in {"RECV", "RECV_INIT"}:
        return OperandRoles(targets) if result.startswith("!") and _operands(operands, int(opcode == "RECV_INIT")) is not None else None
    if opcode == "ASSIGN":
        parts = _operands(operands, 2)
        if parts is None or not parts[0].startswith("!"):
            return None
        return OperandRoles(tuple(dict.fromkeys((parts[0], *targets))), tuple(filter(REGISTER.fullmatch, parts[1:])))
    if opcode == "FETCH_R":
        # Only the direct, read-only fetch of recognized request globals is
        # treated as a local value definition. Dynamic/indirect fetches stop.
        if result and row["fetch"] == "global" and operands in REQUEST_GLOBALS:
            return OperandRoles(targets)
        return None
    if opcode == "FETCH_DIM_R":
        parts = _operands(operands, 2)
        if not result or parts is None or REGISTER.fullmatch(parts[0]) is None or REGISTER.fullmatch(parts[1]):
            return None
        return OperandRoles(targets, (parts[0],))
    if opcode in INC_DEC:
        parts = _operands(operands, 1)
        if parts is None or not parts[0].startswith("!"):
            return None
        return OperandRoles(tuple(dict.fromkeys((*parts, *targets))), parts)
    if opcode in CONDITIONAL:
        condition, separator, jump = operands.rpartition(",")
        parts = _operands(condition, 1)
        # Branch-only result registers such as JMPZ_EX's short-circuit value
        # are not defined on both outgoing edges.
        if result or not separator or not JUMP.fullmatch(jump.strip()) or parts is None:
            return None
        return OperandRoles(uses=tuple(filter(REGISTER.fullmatch, parts)))
    if opcode in {"JMP", "NOP"}:
        if not result and (opcode == "NOP" and not operands or opcode == "JMP" and JUMP.fullmatch(operands)):
            return OperandRoles()
        return None
    if opcode in BINARY | UNARY | {"RETURN", "ECHO"}:
        parts = _operands(operands, 2 if opcode in BINARY else 1)
        if parts is None or (result and opcode in {"RETURN", "ECHO"}):
            return None
        return OperandRoles(targets, tuple(dict.fromkeys(filter(REGISTER.fullmatch, parts))))
    return None


def _merge(states: list[State | None]) -> State | None:
    if any(state is None for state in states):
        return None
    known = [state for state in states if state is not None]
    merged = {}
    for register in set().union(*known):
        definitions = frozenset().union(*(state.get(register, UNKNOWN) for state in known))
        if len(definitions) > MAX_DEFINITIONS_PER_USE:
            return None
        merged[register] = definitions
    return merged


def _block_state(block: Block, incoming: State | None, roles: dict[int, OperandRoles | None]) -> State | None:
    if incoming is None:
        return None
    state = incoming.copy()
    for index in range(block["start"], block["end"] + 1):
        operation = roles[index]
        if operation is None:
            return None
        for register in operation.definitions:
            state[register] = frozenset({index})
    return state


def _reaching_states(flow: ScopeFlow, roles: dict[int, OperandRoles | None]) -> dict[int, State | None] | None:
    entry = flow["entry"]
    if entry is None:
        return {}
    blocks = {block["start"]: block for block in flow["blocks"]}
    predecessors = defaultdict(list)
    for block in blocks.values():
        for target in {edge["target"] for edge in block["successors"]}:
            predecessors[target].append(block["start"])
    outgoing: dict[int, State | None] = {}
    incoming: dict[int, State | None] = {}
    queue = deque([entry])
    scheduled = {entry}
    work = 0
    while queue:
        start = queue.popleft()
        scheduled.remove(start)
        block = blocks[start]
        states = [outgoing[prior] for prior in predecessors[start] if prior in outgoing]
        if start == entry:
            states.append({})
        work += block["end"] - start + 1 + sum(len(state) for state in states if state is not None)
        if work > MAX_WORK:
            return None
        state = _merge(states)
        incoming[start] = state
        result = _block_state(block, state, roles)
        if start in outgoing and outgoing[start] == result:
            continue
        outgoing[start] = result
        for edge in block["successors"]:
            target = edge["target"]
            if target not in scheduled:
                queue.append(target)
                scheduled.add(target)
    return incoming


def _diagnostic(index: int | None, code: str, message: str) -> FlowDiagnostic:
    return {"index": index, "code": code, "message": message}


def _collect_edges(
    flow: ScopeFlow, roles: dict[int, OperandRoles | None], incoming: dict[int, State | None], names: dict[str, str],
) -> tuple[list[EvidenceEdge], list[FlowDiagnostic]]:
    edges = []
    diagnostics = []
    for block in flow["blocks"]:
        initial = incoming.get(block["start"])
        if initial is None:
            if block["start"] in incoming:
                diagnostics.append(_diagnostic(block["start"], "unknown_predecessor_values",
                                    "A modeled predecessor has unsupported value effects or exceeded the local definition limit."))
            continue
        state = initial.copy()
        for index in range(block["start"], block["end"] + 1):
            operation = roles[index]
            if operation is None:
                break
            for register in operation.uses:
                name = names.get(register, register)
                definitions = state.get(register, UNKNOWN)
                if UNKNOWN_DEFINITION in definitions:
                    diagnostics.append(_diagnostic(index, "unidentified_definition",
                                        f"At least one modeled path has no identified local definition for {name}."))
                for definition in sorted(definitions - UNKNOWN):
                    edges.append({"definition": definition, "use": index, "variable": name,
                                  "reason": f"This definition of {name} may reach the read on a modeled normal-flow path."})
                    if len(edges) > MAX_SCOPE_EDGES:
                        return [], [_diagnostic(None, "edge_limit", "Local definition links exceeded the scope evidence limit.")]
            for register in operation.definitions:
                state[register] = frozenset({index})
    return edges, diagnostics


def scope_evidence(
    scope: Scope, flow: ScopeFlow | None, call_roles: dict[int, OperandRoles] | None = None,
) -> tuple[list[Event], list[EvidenceEdge], list[FlowDiagnostic]]:
    rows = scope["instructions"]
    names = scope.get("compiled_variables", {})
    roles = {row["index"]: local_operand_roles(row) for row in rows}
    roles.update(call_roles or {})
    events = []
    registers = set()
    for row in rows:
        operation = roles[row["index"]] or OperandRoles()
        registers.update(operation.definitions)
        registers.update(operation.uses)
        events.append({"index": row["index"], "line": row["line"], "span": row["span"], "opcode": row["opcode"],
                       "definitions": [names.get(register, register) for register in operation.definitions],
                       "uses": [names.get(register, register) for register in operation.uses]})
    if not rows or flow is None or flow["entry"] is None:
        return events, [], [_diagnostic(None, "no_normal_entry", "No verified local instruction entry is available.")]
    if scope.get("reference_bindings") or scope.get("source_sha256") is None:
        return events, [], [_diagnostic(None, "reference_context",
                           "Reference bindings or unavailable declaration evidence prevent local value propagation.")]
    if len(rows) > MAX_SCOPE_INSTRUCTIONS or len(registers) > MAX_REGISTERS:
        return events, [], [_diagnostic(None, "scope_limit", "The scope exceeds the local instruction or register evidence limit.")]

    diagnostics = [_diagnostic(item["index"], item["code"], item["message"]) for item in flow["diagnostics"]]
    diagnostics.extend(_diagnostic(row["index"], "unsupported_value_effect",
                       f"Value propagation stops at {row['opcode']} because its local effects are unverified.")
                       for row in rows if roles[row["index"]] is None)
    state = _reaching_states(flow, roles)
    if state is None:
        return events, [], [_diagnostic(None, "work_limit", "Local reaching-definitions analysis exceeded its work limit.")]
    edges, extra = _collect_edges(flow, roles, state, names)
    diagnostics.extend(extra)
    if len(diagnostics) > MAX_DIAGNOSTICS:
        diagnostics = diagnostics[:MAX_DIAGNOSTICS] + [_diagnostic(None, "diagnostic_limit", "Additional scope diagnostics were omitted.")]
    return events, edges, diagnostics


def _opcode_digest(scope: Scope) -> str | None:
    rows = scope["instructions"]
    if not rows:
        return None
    columns = ("opcode", "fetch", "ext", "result", "operands")
    values = [[row[column] for column in columns] for row in rows]
    return sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()


def build_review_model(instructions: InstructionModel, control_flow: ControlFlowModel) -> ReviewModel:
    if instructions["schema"] != 1 or control_flow["schema"] != 1:
        raise ValueError("Review evidence requires version-one instruction and control-flow models.")
    by_key = {(flow["id"], flow["key"]): flow for flow in control_flow["scopes"]}
    files = {item["path"]: item["sha256"] for item in instructions["sources"]}
    scopes = []
    for scope in instructions["scopes"]:
        events, edges, diagnostics = scope_evidence(scope, by_key.get((scope["id"], scope["key"])))
        scopes.append({"id": scope["id"], "key": scope["key"], "path": scope["path"], "name": scope["name"], "kind": scope["kind"],
                       "span": scope["span"], "name_span": scope["name_span"], "source_sha256": scope.get("source_sha256"),
                       "file_sha256": files[scope["path"]], "opcode_sha256": _opcode_digest(scope),
                       "events": events, "edges": edges, "diagnostics": diagnostics})
    return {"schema": 1, "sources": instructions["sources"], "scopes": scopes, "calls": instructions["calls"],
            "diagnostics": instructions["diagnostics"], "limitations": list(LIMITATIONS)}


def slice_scope(review: ReviewModel, scope_id: int, instruction_index: int, direction: str) -> dict:
    if direction not in {"forward", "backward"}:
        raise ValueError("Select forward or backward slicing.")
    scope = next((item for item in review["scopes"] if item["id"] == scope_id), None)
    if scope is None or not any(event["index"] == instruction_index for event in scope["events"]):
        raise ValueError("The selected instruction is not in this scope.")
    origin, destination = ("definition", "use") if direction == "forward" else ("use", "definition")
    adjacency = defaultdict(list)
    for edge in scope["edges"]:
        adjacency[edge[origin]].append(edge)
    found = {instruction_index}
    queue = deque([instruction_index])
    edges = []
    truncated = False
    while queue and not truncated:
        for edge in adjacency[queue.popleft()]:
            index = edge[destination]
            if len(edges) == MAX_SLICE_EDGES or (index not in found and len(found) == MAX_SLICE_INSTRUCTIONS):
                truncated = True
                break
            edges.append(edge)
            if index not in found:
                found.add(index)
                queue.append(index)
    diagnostics = list(scope["diagnostics"])
    if truncated:
        diagnostics.append(_diagnostic(instruction_index, "slice_limit", "The selected slice exceeded the display evidence limit."))
    return {"scope_id": scope_id, "instruction_index": instruction_index, "direction": direction,
            "indices": sorted(found), "edges": edges, "diagnostics": diagnostics, "limitations": review["limitations"]}


def _scope_buckets(review: ReviewModel) -> dict[tuple[str, str, str], list[ReviewScope]]:
    buckets = defaultdict(list)
    for scope in review["scopes"]:
        buckets[scope["path"], scope["kind"], php_fold(scope["name"])].append(scope)
    return buckets


def _summary(scope: ReviewScope) -> dict:
    return {"id": scope["id"], "name": scope["name"], "kind": scope["kind"], "path": scope["path"]}


def _changed(old: str | None, new: str | None) -> bool | None:
    return old != new if old is not None and new is not None else None


def compare_reviews(before: ReviewModel, after: ReviewModel) -> dict:
    left, right = _scope_buckets(before), _scope_buckets(after)
    paired, added, removed, ambiguous = [], [], [], []
    for key in sorted(left.keys() | right.keys()):
        old, new = left.get(key, []), right.get(key, [])
        first = (old or new)[0]
        if len(old) > 1 or len(new) > 1 or first["kind"] == "closure":
            ambiguous.append({"path": first["path"], "kind": first["kind"], "name": first["name"],
                              "before_ids": [item["id"] for item in old], "after_ids": [item["id"] for item in new],
                              "reason": "Duplicate or anonymous scopes do not have a unique comparison identity."})
        elif old and new:
            a, b = old[0], new[0]
            paired.append({"before": _summary(a), "after": _summary(b),
                           "source_changed": _changed(a["source_sha256"], b["source_sha256"]),
                           "file_changed": a["file_sha256"] != b["file_sha256"],
                           "opcode_changed": _changed(a["opcode_sha256"], b["opcode_sha256"])})
        elif old:
            removed.append(_summary(old[0]))
        else:
            added.append(_summary(new[0]))
    return {"paired": paired, "added": added, "removed": removed, "ambiguous": ambiguous,
            "limitations": list(COMPARISON_LIMITATIONS)}
