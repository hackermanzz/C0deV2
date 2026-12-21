"""Versioned PHP instruction evidence with separate source and opcode locations."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath
import re
from typing import Literal, NotRequired, TypedDict
from urllib.parse import quote_plus, unquote

from codevisor.analysis.php_symbols import CallSite, Declaration, Span, inspect_source, php_fold


class InstructionModelError(ValueError):
    """The input cannot be represented by the pinned instruction format."""


class InstructionFlags(TypedDict):
    entry: bool
    incoming: bool
    outgoing: bool
    unreachable: bool


class Instruction(TypedDict):
    index: int
    opcode: str
    fetch: str
    ext: str
    result: str
    operands: str
    flags: InstructionFlags
    line: int | None
    span: Span | None
    span_origin: Literal["vld-line"] | None


class Scope(TypedDict):
    key: str
    id: int
    kind: str
    name: str
    path: str
    span: Span | None
    name_span: Span | None
    instructions: list[Instruction]
    compiled_variables: NotRequired[dict[str, str]]
    source_sha256: NotRequired[str]
    reference_bindings: NotRequired[bool]


class Call(TypedDict):
    caller_key: str
    spelling: str
    span: Span
    status: Literal["resolved", "ambiguous", "unresolved"]
    targets: list[str]
    reason: str
    positional_arity: NotRequired[int | None]


class SourceRecord(TypedDict):
    path: str
    sha256: str


class Diagnostic(TypedDict):
    path: str
    code: str
    message: str


class InstructionModel(TypedDict):
    schema: Literal[1]
    sources: list[SourceRecord]
    scopes: list[Scope]
    calls: list[Call]
    diagnostics: list[Diagnostic]


@dataclass
class VldScope:
    kind: str
    name: str
    instructions: list[Instruction]
    compiled_variables: dict[str, str]


@dataclass
class SourceAnalysis:
    source: SourceRecord
    scopes: list[Scope]
    declarations: list[tuple[str, Declaration]]
    calls: list[tuple[str, CallSite]]
    import_contexts: set[int]
    diagnostics: list[Diagnostic]


TABLE_HEADER = "line      #* E I O op                           fetch          ext  return  operands"
TABLE_SEPARATOR = "-" * 85
COUNT = re.compile(r"number of ops: {2}([0-9]{1,9})")
ROW_PREFIX = re.compile(r"[ 0-9]{5} [ 0-9]{5}[* ] [E ] [> ] [> ] ")
OPCODE = re.compile(r"[A-Z][A-Z0-9_]*")
SymbolLookup = dict[tuple[str, str], list[tuple[str, Declaration]]]


def _project_literal_prefix(filename: str, path: str) -> re.Pattern[str] | None:
    absolute = filename.removeprefix("filename:").strip()
    normalized = absolute.replace("\\", "/")
    if not (normalized.startswith("/") or re.match(r"[A-Za-z]:/", normalized)):
        return None
    if not normalized.endswith(f"/{path}"):
        return None
    relative_at = len(absolute) - len(path)
    root = absolute[:relative_at - 1]
    if not root:
        return None
    escaped_root = quote_plus(root).replace("~", "%7E")
    separator = quote_plus(absolute[relative_at - 1])
    return re.compile(rf"'{re.escape(escaped_root)}(?:(?P<separator>{re.escape(separator)})|(?='))")


def _relative_operands(operands: str, prefix: re.Pattern[str] | None) -> str:
    if prefix is None:
        return operands
    return prefix.sub(lambda match: "'" if match["separator"] else "'.", operands)


def _source_line_offsets(source: bytes) -> list[tuple[int, int]]:
    intervals = []
    start = 0
    for newline in re.finditer(rb"\r?\n", source):
        intervals.append((start, newline.start()))
        start = newline.end()
    if start < len(source):
        intervals.append((start, len(source)))
    return intervals


def _parse_instructions(
    rows: list[str], source_lines: list[tuple[int, int]], path: str,
    literal_prefix: re.Pattern[str] | None,
) -> list[Instruction]:
    instructions = []
    effective_line = None
    for index, row in enumerate(rows):
        index_area = row[6:11].strip()
        if ROW_PREFIX.fullmatch(row[:19]) is None or not index_area.isdecimal() or int(index_area) != index:
            raise InstructionModelError(f"Unsupported VLD listing for {path}: invalid opcode row order.")
        opcode = row[19:47].strip()
        if OPCODE.fullmatch(opcode) is None:
            raise InstructionModelError(f"Unsupported VLD listing for {path}: invalid opcode mnemonic.")
        raw_line = row[:5].strip()
        if raw_line:
            if not raw_line.isdecimal():
                raise InstructionModelError(f"Unsupported VLD listing for {path}: invalid source line.")
            effective_line = int(raw_line) or None
        span = None
        if effective_line is not None and effective_line <= len(source_lines):
            start, end = source_lines[effective_line - 1]
            span = {
                "start_byte": start, "end_byte": end,
                "start_line": effective_line, "end_line": effective_line,
            }
        instructions.append({
            "index": index, "opcode": opcode,
            "fetch": row[47:62].strip(), "ext": row[62:67].strip(),
            "result": row[67:75].strip(), "operands": _relative_operands(row[75:].strip(), literal_prefix),
            "flags": {
                "entry": row[13] == "E", "incoming": row[15] == ">",
                "outgoing": row[17] == ">", "unreachable": row[11] == "*",
            },
            "line": effective_line, "span": span,
            "span_origin": "vld-line" if span is not None else None,
        })
    return instructions


def _vld_scopes(source: bytes, listing: str, path: str) -> list[VldScope]:
    source_lines = _source_line_offsets(source)
    lines = listing.splitlines()
    scopes = []
    class_name = ""
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if line.startswith("Class ") and line.endswith(":"):
            class_name = unquote(line[6:-1])
        elif line.startswith("End of class "):
            class_name = ""
        elif line.startswith("filename:"):
            headers = lines[index:index + 5]
            if (
                len(headers) != 5 or not headers[0].startswith("function name:  ")
                or headers[3] != TABLE_HEADER or headers[4] != TABLE_SEPARATOR
                or not headers[2].startswith("compiled vars:")
            ):
                raise InstructionModelError(f"Unsupported VLD listing for {path}: invalid opcode table header.")
            count = COUNT.fullmatch(headers[1])
            if count is None:
                raise InstructionModelError(f"Unsupported VLD listing for {path}: invalid opcode count.")
            start = index + len(headers)
            end = start + int(count[1])
            if end > len(lines) or (end < len(lines) and lines[end].strip()):
                raise InstructionModelError(f"Unsupported VLD listing for {path}: opcode count does not match the table.")
            name = headers[0][len("function name:  "):].strip()
            if not name:
                raise InstructionModelError(f"Unsupported VLD listing for {path}: missing scope name.")
            if name == "(null)":
                kind, name = "file", "<file>"
            elif name.startswith("{closure"):
                kind, name = "closure", "{closure}"
            elif class_name:
                kind, name = "method", f"{class_name}::{name}"
            else:
                kind = "function"
            literal_prefix = _project_literal_prefix(line, path)
            variables = dict(re.findall(r"(![0-9]+) = (\$[^, ]+)", headers[2]))
            scopes.append(VldScope(kind, name, _parse_instructions(
                lines[start:end], source_lines, path, literal_prefix,
            ), variables))
            index = end
        elif line.startswith("function name:") or line == TABLE_HEADER or ROW_PREFIX.fullmatch(line[:19]):
            raise InstructionModelError(f"Unsupported VLD listing for {path}: opcode table has no enclosing header.")
    if sum(scope.kind == "file" for scope in scopes) != 1:
        raise InstructionModelError(f"Unsupported VLD listing for {path}: expected one file scope.")
    return scopes


def _scope_match(
    scope: VldScope, declarations: list[Declaration], available: list[int],
) -> int | None:
    if scope.kind != "closure" and len(available) == 1:
        return available[0]
    lines = {item["line"] for item in scope.instructions if item["span"] is not None}
    matching = [
        index for index in available
        if any(declarations[index].span["start_line"] <= line <= declarations[index].span["end_line"]
               for line in lines if line is not None)
    ]
    return matching[0] if len(matching) == 1 else None


def _analyze_source(path: str, source: bytes, listing: str) -> SourceAnalysis:
    try:
        source.decode("utf-8")
    except UnicodeDecodeError:
        raise InstructionModelError(f"Unsupported PHP source for {path}: expected UTF-8 bytes.") from None
    vld_scopes = _vld_scopes(source, listing, path)
    symbols = inspect_source(source)
    diagnostics: list[Diagnostic] = []
    if not symbols.valid_ast:
        diagnostics.append({
            "path": path, "code": "source_ast_unavailable",
            "message": "The PHP source parser could not map declarations or call expressions in this file.",
        })
    by_label = defaultdict(list)
    for index, declaration in enumerate(symbols.declarations):
        by_label[declaration.kind, php_fold(declaration.name)].append(index)

    scopes: list[Scope] = []
    keys = {}
    for ordinal, vld_scope in enumerate(vld_scopes):
        label = vld_scope.kind, php_fold(vld_scope.name)
        available = [index for index in by_label[label] if index not in keys]
        index = _scope_match(vld_scope, symbols.declarations, available)
        if index is None:
            scopes.append({
                "key": f"{path}#vld:{ordinal}", "id": 0, "kind": vld_scope.kind,
                "name": vld_scope.name, "path": path, "span": None, "name_span": None,
                "instructions": vld_scope.instructions, "compiled_variables": vld_scope.compiled_variables,
            })
            diagnostics.append({
                "path": path, "code": "unmapped_vld_scope",
                "message": f"VLD scope {ordinal + 1} has no unique source declaration match.",
            })
        else:
            declaration = symbols.declarations[index]
            key = f"{path}#source:{declaration.span['start_byte']}:{index}"
            keys[index] = key
            scopes.append({
                "key": key, "id": 0, "kind": declaration.kind, "name": declaration.name,
                "path": path, "span": declaration.span, "name_span": declaration.name_span,
                "instructions": vld_scope.instructions,
                "compiled_variables": vld_scope.compiled_variables,
                "source_sha256": sha256(source[declaration.span["start_byte"]:declaration.span["end_byte"]]).hexdigest(),
                "reference_bindings": declaration.reference_bindings,
            })

    for index, declaration in enumerate(symbols.declarations):
        if index in keys:
            continue
        key = f"{path}#source:{declaration.span['start_byte']}:{index}"
        keys[index] = key
        scopes.append({
            "key": key, "id": 0, "kind": declaration.kind, "name": declaration.name,
            "path": path, "span": declaration.span, "name_span": declaration.name_span,
            "instructions": [],
            "source_sha256": sha256(source[declaration.span["start_byte"]:declaration.span["end_byte"]]).hexdigest(),
            "reference_bindings": declaration.reference_bindings,
        })
        diagnostics.append({
            "path": path, "code": "unmapped_source_scope",
            "message": f"Source declaration on line {declaration.span['start_line']} has no unique VLD scope match.",
        })
    return SourceAnalysis(
        {"path": path, "sha256": sha256(source).hexdigest()}, scopes,
        [(keys[index], declaration) for index, declaration in enumerate(symbols.declarations)],
        [(keys[call.caller], call) for call in symbols.calls], symbols.import_contexts, diagnostics,
    )


def _call_resolution(
    call: CallSite, lookup: SymbolLookup, import_contexts: set[int],
) -> tuple[Literal["resolved", "ambiguous", "unresolved"], list[str], str]:
    if call.limitation:
        return "unresolved", [], call.limitation
    if call.import_context in import_contexts:
        return "unresolved", [], "This namespace contains imports whose alias mappings are outside the model."
    for name in call.candidates:
        matches = lookup.get((call.mode, php_fold(name)), [])
        if len(matches) > 1:
            return "ambiguous", [key for key, _ in matches], "Multiple uploaded declarations share this PHP lookup name."
        if not matches:
            continue
        key, declaration = matches[0]
        if declaration.conditional:
            return "unresolved", [], "The matching declaration depends on an enclosing scope or condition."
        if call.mode == "method" and not declaration.static:
            return "unresolved", [], "The method declaration does not support a direct static call."
        if call.mode == "method" and not declaration.public:
            return "unresolved", [], "Non-public static method resolution requires a visibility analysis."
        return "resolved", [key], "One uploaded declaration matches the source spelling and PHP namespace lookup."
    return "unresolved", [], "No uploaded declaration matches this direct call."


def build_model(inputs: Iterable[tuple[str, bytes, str]]) -> InstructionModel:
    """Build revision-local evidence from each source and its compile-only VLD listing."""
    analyses = {}
    for path, source, listing in inputs:
        posix = PurePosixPath(path)
        if (
            posix.is_absolute() or posix.as_posix() != path or not posix.parts
            or ".." in posix.parts or "\\" in path or ":" in path
            or any(ord(character) < 32 for character in path) or path in analyses
        ):
            raise InstructionModelError("Expected unique, project-relative POSIX source paths.")
        analyses[path] = _analyze_source(path, source, listing)

    ordered = [analyses[path] for path in sorted(analyses)]
    lookup = defaultdict(list)
    scopes = []
    for analysis in ordered:
        scopes.extend(analysis.scopes)
        for key, declaration in analysis.declarations:
            if declaration.kind in {"method", "function"}:
                lookup[declaration.kind, php_fold(declaration.name)].append((key, declaration))
    for ordinal, scope in enumerate(scopes, start=1):
        scope["id"] = ordinal

    calls = []
    for analysis in ordered:
        for caller_key, call in analysis.calls:
            status, targets, reason = _call_resolution(call, lookup, analysis.import_contexts)
            calls.append({
                "caller_key": caller_key, "spelling": call.spelling, "span": call.span,
                "status": status, "targets": targets, "reason": reason,
                "positional_arity": call.positional_arity,
            })
    return {
        "schema": 1, "sources": [analysis.source for analysis in ordered],
        "scopes": scopes, "calls": calls,
        "diagnostics": [diagnostic for analysis in ordered for diagnostic in analysis.diagnostics],
    }
