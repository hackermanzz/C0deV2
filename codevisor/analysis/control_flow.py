"""Conservative normal-flow edges for the pinned PHP 8.2 VLD format."""

from itertools import pairwise
import re
from typing import Literal, NotRequired, TypedDict

from codevisor.analysis.instruction_model import Instruction, InstructionModel, Scope


EdgeKind = Literal["jump", "true", "false", "fallthrough"]
Terminal = Literal["return", "unknown"] | None


class Successor(TypedDict):
    target: int
    kind: EdgeKind
    backward: bool
    reason: str


class Diagnostic(TypedDict):
    index: int | None
    code: str
    message: str


class Transition(TypedDict):
    successors: list[Successor]
    terminal: Terminal
    reason: NotRequired[str]


class Block(Transition):
    start: int
    end: int


class ScopeFlow(TypedDict):
    key: str
    id: int
    entry: int | None
    blocks: list[Block]
    diagnostics: list[Diagnostic]


class ControlFlowModel(TypedDict):
    schema: Literal[1]
    scopes: list[ScopeFlow]


# Every entry can continue to the next opcode on normal execution. This list
# excludes compound instructions that may consume the following OP_DATA row.
SEQUENTIAL = frozenset({
    "ADD", "ASSIGN", "ASSIGN_OP", "BIND_LEXICAL", "BIND_STATIC", "BOOL", "BOOL_NOT",
    "CASE", "CONCAT", "DECLARE_LAMBDA_FUNCTION", "DO_FCALL", "DO_FCALL_BY_NAME",
    "DO_ICALL", "DO_UCALL", "ECHO", "FE_FREE", "FETCH_R", "FETCH_DIM_R", "FREE", "INIT_DYNAMIC_CALL", "INIT_FCALL",
    "INIT_FCALL_BY_NAME", "INIT_METHOD_CALL", "INIT_NS_FCALL_BY_NAME", "INIT_STATIC_METHOD_CALL",
    "IS_EQUAL", "IS_IDENTICAL", "IS_NOT_EQUAL", "IS_NOT_IDENTICAL", "IS_SMALLER",
    "IS_SMALLER_OR_EQUAL", "MUL", "NOP", "POST_DEC", "POST_INC", "PRE_DEC", "PRE_INC",
    "QM_ASSIGN", "RECV", "RECV_INIT", "RECV_VARIADIC", "SEND_REF", "SEND_VAL", "SEND_VAL_EX",
    "SEND_VAR", "SEND_VAR_EX", "SUB",
})
TRUTHY_JUMPS = frozenset({"JMPNZ", "JMPNZ_EX", "JMP_SET"})
FALSY_JUMPS = frozenset({"JMPZ", "JMPZ_EX"})
ITERATOR_START = frozenset({"FE_RESET_R", "FE_RESET_RW"})
ITERATOR_FETCH = frozenset({"FE_FETCH_R", "FE_FETCH_RW"})
SWITCH_TABLES = frozenset({"SWITCH_LONG", "SWITCH_STRING"})
EXCEPTION_TRANSFERS = frozenset({"CATCH", "DISCARD_EXCEPTION", "FAST_CALL", "FAST_RET", "HANDLE_EXCEPTION", "THROW"})
UNMODELED_OPERANDS = {
    "COALESCE": "The VLD listing does not establish the null-coalescing destination.",
    "JMP_NULL": "The nullsafe branch is unavailable in the verified operand format.",
    "MATCH": "The VLD match table omits its default destination.",
    "MATCH_ERROR": "Unhandled match exceptions are outside the normal-flow model.",
}
JUMP = re.compile(r"->([0-9]{1,9})")
OPERAND_JUMP = re.compile(r".+,\s*->([0-9]{1,9})")
SWITCH = re.compile(r".+,\s*\[([^\]]*)\],\s*->([0-9]{1,9})")
CASE = re.compile(r"\s*(-?[0-9]+|'[^']*'):\s*->([0-9]{1,9})\s*,")


def _edge(index: int, target: int, kind: EdgeKind, reason: str) -> Successor:
    return {"target": target, "kind": kind, "backward": target <= index, "reason": reason}


def _unknown(index: int, code: str, reason: str, diagnostics: list[Diagnostic]) -> Transition:
    diagnostics.append({"index": index, "code": code, "message": reason})
    return {"successors": [], "terminal": "unknown", "reason": reason}


def _switch_successors(instruction: Instruction) -> list[Successor]:
    index, opcode = instruction["index"], instruction["opcode"]
    table = SWITCH.fullmatch(instruction["operands"])
    if table is None:
        return []
    cases = table[1].strip()
    edges = []
    position = 0
    while position < len(cases):
        entry = CASE.match(cases, position)
        if entry is None or entry[1].startswith("'") != (opcode == "SWITCH_STRING"):
            return []
        edges.append(_edge(index, int(entry[2]), "jump", f"VLD switch case {entry[1]}."))
        position = entry.end()
    if not edges:
        return []
    return edges + [
        _edge(index, int(table[2]), "jump", "VLD switch default for an unmatched value of the table's type."),
        _edge(index, index + 1, "fallthrough", "A value of a different type uses the following comparisons."),
    ]


def _successors(instruction: Instruction) -> list[Successor]:
    index, opcode = instruction["index"], instruction["opcode"]
    if opcode in SWITCH_TABLES:
        return _switch_successors(instruction)
    pattern = JUMP if opcode == "JMP" else OPERAND_JUMP
    match = pattern.fullmatch(instruction["operands"])
    if match is None:
        return []
    target = int(match[1])
    if opcode == "JMP":
        return [_edge(index, target, "jump", "The opcode unconditionally jumps to this VLD index.")]
    if opcode in ITERATOR_START:
        return [
            _edge(index, target, "jump", "Iterator setup may exit before the first fetch."),
            _edge(index, index + 1, "fallthrough", "Iterator setup continues to the first fetch."),
        ]
    if opcode in ITERATOR_FETCH:
        return [
            _edge(index, target, "jump", "The iterator has no next item."),
            _edge(index, index + 1, "fallthrough", "The iterator supplies the next item."),
        ]
    truthy = target if opcode in TRUTHY_JUMPS else index + 1
    falsy = index + 1 if opcode in TRUTHY_JUMPS else target
    return [
        _edge(index, truthy, "true", "The branch operand is truthy."),
        _edge(index, falsy, "false", "The branch operand is falsy."),
    ]


BRANCHES = {"JMP"} | TRUTHY_JUMPS | FALSY_JUMPS | ITERATOR_START | ITERATOR_FETCH | SWITCH_TABLES


def _transfer(instruction: Instruction, indices: set[int], diagnostics: list[Diagnostic]) -> Transition | None:
    index, opcode = instruction["index"], instruction["opcode"]
    if opcode in SEQUENTIAL:
        return None
    if opcode in {"RETURN", "RETURN_BY_REF"}:
        return {"successors": [], "terminal": "return"}
    if opcode in EXCEPTION_TRANSFERS:
        return _unknown(
            index, "unsupported_exception_flow",
            f"{opcode} requires exception or finally-flow evidence outside the normal-flow model.", diagnostics,
        )
    if opcode in UNMODELED_OPERANDS:
        return _unknown(index, "unsupported_transfer", UNMODELED_OPERANDS[opcode], diagnostics)
    if opcode not in BRANCHES:
        return _unknown(index, "unsupported_opcode", f"Normal successors are unverified for {opcode}.", diagnostics)

    successors = _successors(instruction)
    if not successors or any(edge["target"] not in indices for edge in successors):
        return _unknown(
            index, "invalid_branch_target", f"The VLD listing does not establish every {opcode} destination.", diagnostics,
        )
    return {"successors": successors, "terminal": None}


def _scope_flow(scope: Scope) -> ScopeFlow:
    flow: ScopeFlow = {"key": scope["key"], "id": scope["id"], "entry": None, "blocks": [], "diagnostics": []}
    rows = scope["instructions"]
    diagnostics = flow["diagnostics"]
    if not rows:
        diagnostics.append({"index": None, "code": "no_instructions", "message": "No VLD instructions are available."})
        return flow
    order = [row["index"] for row in rows]
    if order[0] < 0 or any(right <= left for left, right in pairwise(order)):
        diagnostics.append({"index": None, "code": "invalid_instruction_order",
                            "message": "VLD instruction indices must be nonnegative, unique and ordered."})
        return flow
    if order[0] == 0:
        flow["entry"] = 0
    else:
        diagnostics.append({"index": order[0], "code": "missing_entry", "message": "VLD entry instruction 0 is missing."})

    indices = set(order)
    leaders = {order[0]}
    transfers = {}
    for position, row in enumerate(rows):
        index = row["index"]
        following = order[position + 1] if position + 1 < len(order) else None
        transfer = _transfer(row, indices, diagnostics)
        if following is not None and following != index + 1:
            reason = f"VLD instruction {index + 1} is missing. No fallthrough across the gap is inferred."
            leaders.add(following)
            if transfer is None:
                transfer = _unknown(index, "instruction_gap", reason, diagnostics)
            else:
                diagnostics.append({"index": index, "code": "instruction_gap", "message": reason})
        if transfer is not None:
            transfers[index] = transfer
            leaders.update(edge["target"] for edge in transfer["successors"])
            if following is not None:
                leaders.add(following)

    start = order[0]
    for index, following in pairwise([*order, None]):
        if following is not None and following not in leaders:
            continue
        transition = transfers.get(index)
        if transition is None:
            if following is None:
                transition = _unknown(
                    index, "missing_fallthrough", "VLD ended before the next opcode or an explicit transfer.", diagnostics,
                )
            else:
                transition = {"terminal": None, "successors": [
                    _edge(index, following, "fallthrough", "Normal execution continues to the next VLD instruction."),
                ]}
        flow["blocks"].append({"start": start, "end": index, **transition})
        if following is not None:
            start = following
    return flow


def build_control_flow(model: InstructionModel) -> ControlFlowModel:
    """Build basic blocks and verified normal successors within each VLD scope."""
    if model["schema"] != 1:
        raise ValueError("Expected instruction model schema 1.")
    return {"schema": 1, "scopes": [_scope_flow(scope) for scope in model["scopes"]]}
