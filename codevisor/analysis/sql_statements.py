"""Collect the SQL statements that an application sends to its database, with file and line.

Only the SQL argument of a database call is read, so words in HTML text, comments and messages have no effect.
The constant evaluation of ``hook_values`` follows variables, constants and concatenation. A part that is not
constant is a hole. A hole in the place of a value becomes ``1``. A hole in any other place can be a table, a
column or more SQL: the statement is then "not checked", with a reason, and nothing is guessed.
"""

from __future__ import annotations

import re

from codevisor.analysis.entry_points import _Project
from codevisor.analysis.hook_values import Evaluator, Frame, Unknown, _as_string, _strip, _union
from codevisor.analysis.project_type import _arguments, _nodes, in_library
from codevisor.analysis.stored_values import HOLE
from codevisor.sandbox.confirm_protocol import MAX_STATEMENTS, STATEMENT_LIMIT
from codevisor.sandbox.schema_check import EXPLAINABLE, TOKEN, tokens_of

# Position of the SQL text in each database call.
SQL_FUNCTIONS = {"mysqli_query": 1, "mysqli_prepare": 1, "mysqli_real_query": 1, "mysqli_multi_query": 1,
                 "mysqli_execute_query": 1, "mysqli_stmt_prepare": 1}
OLD_FUNCTIONS = {"mysql_query": 0, "mysql_unbuffered_query": 0, "mysql_db_query": 1}  # page tests only
SQL_METHODS = {"query": 0, "prepare": 0, "exec": 0, "real_query": 0, "multi_query": 0, "execute_query": 0}
MULTIPLE = frozenset({"mysqli_multi_query", "multi_query", "exec"})
CALLS = frozenset({"function_call_expression", "member_call_expression", "nullsafe_member_call_expression",
                   "scoped_call_expression"})
STATEMENT_WORDS = EXPLAINABLE | {"create", "alter", "drop", "truncate", "set", "show", "call", "describe", "optimize",
                                 "lock", "unlock", "start", "begin", "commit", "rollback", "use", "load", "rename"}
WRAPPER_ROUNDS = 3
# Nested conditions can make the evaluation grow without bound. A call that needs more steps is not checked.
CALL_STEPS = 5000
TOTAL_STEPS = 500_000
CREATED = re.compile(r"\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
                     r"(?:(?:`[^`]+`|[\w$]+)\s*\.\s*)?(`[^`]+`|[\w$]+)", re.I)

UNKNOWN_TEXT = "The SQL text could not be read from the code."
NAME = "A variable supplies a table or column name."
FRAGMENT = "A variable supplies a part of the statement."
SEVERAL = "The text has several statements."
KIND = "The check reads only SELECT, INSERT, UPDATE, DELETE and REPLACE statements."
LONG = "The statement is too long."

OPERATORS = frozenset({"=", "<", ">", "<=", ">=", "<>", "!=", "<=>", "+", "-", "/", "%"})
VALUE_WORDS = frozenset({"like", "between", "limit", "offset", "regexp", "rlike", "interval"})
NAME_WORDS = frozenset({"from", "join", "into", "update", "table", "by", "select", "as", "on", "set"})
AFTER_VALUE = frozenset("""and or xor order group having limit offset where union as asc desc then else end between
    from for like is not in escape on procedure returning second minute hour day week month quarter year""".split())


def collect_statements(sources: dict) -> dict:
    """``{"statements": [{"path", "line", "sql", "reason"}], "creates": [table], "omitted": number}``.

    ``sources`` maps archive paths to bytes. ``sql`` is None when the statement is not checked; ``reason`` says why.
    ``creates`` are the tables that the application's own code creates.
    """
    return _Collector(_Project([
        (path, data) for path, data in sorted(sources.items())
        if path.lower().endswith(".php") and data is not None and not in_library(path)])).run()


def statement_reader(project, raw=False):
    """For the page tests: ``read(path, start_byte)`` gives (line, texts) of the database call that starts there.

    ``texts`` are the SQL texts that the call can have, each as its constant parts. A hole, or a placeholder of a
    prepared statement, is between two parts. ``read`` returns None when no database call starts there, also for
    a call inside a wrapper function: the callers of the wrapper have the SQL text.

    With ``raw``, ``read`` returns the list of the whole texts instead: holes and placeholders stay in them.
    In ``Db::get()->query($sql)`` two calls start at the same byte. ``end_byte`` says which one is meant.
    """
    collector = _Collector(project)
    collector.functions.update(OLD_FUNCTIONS)  # the schema check does not read these
    for _ in range(WRAPPER_ROUNDS):
        if not collector._wrappers():
            break
    calls = {(f.path, node.start_byte, end): (f, node)
             for f, node in collector.calls for end in (None, node.end_byte)}

    def read(path, start_byte, end_byte=None):
        f, node = calls.get((path, start_byte, end_byte), (None, None))
        if node is None or (path, start_byte) in collector.wrapped:
            return None
        argument = collector._sql_argument(f, node)[1]
        if argument is None:
            return None
        collector.text.steps = 0  # each read has the full limit
        collector.text.start_call()
        try:
            texts = collector._texts(f, node, argument)
        except _TooManySteps:
            texts = []
        return texts if raw else (node.start_point.row + 1, [_parts(text) for text in texts])

    return read


def _parts(text):
    """The constant parts of a text, split at its holes and at its ``?`` and ``:name`` placeholders."""
    out = [(match.lastgroup, match.group()) for match in TOKEN.finditer(text)]
    previous = ""
    for index, (kind, value) in enumerate(out):
        following = out[index + 1] if index + 1 < len(out) else ("", "")
        if kind == "op" and value == "?":
            out[index] = (kind, HOLE)
        elif kind == "op" and value == ":" and following[0] == "word" and previous != ":":
            out[index], out[index + 1] = (kind, HOLE), ("space", "")
        previous = value
    return "".join(value for _, value in out).split(HOLE)


class _TooManySteps(Exception):
    pass


class _Text(Evaluator):
    """The hook evaluator for text: a part without a constant value is a hole, not a failure."""

    def __init__(self, project):
        super().__init__(project)
        self._strict = 0
        self.steps, self.limit = 0, 0

    def start_call(self):
        self._strict = 0
        self.limit = min(self.steps + CALL_STEPS, TOTAL_STEPS)

    def _truth(self, f, node, frame, scope):
        self._strict += 1  # a hole says nothing about a condition
        try:
            return super()._truth(f, node, frame, scope)
        finally:
            self._strict -= 1

    def eval(self, f, node, frame, scope, depth):
        self.steps += 1
        if self.steps > self.limit:
            raise _TooManySteps
        try:
            return self._text(f, node, frame, scope, depth)
        except Unknown:
            if self._strict:
                raise
            return (HOLE,)

    def _text(self, f, node, frame, scope, depth):
        if node is None:
            raise Unknown
        node = _strip(node)
        if node.type == "binary_expression" and f.text(node.child_by_field_name("operator")) == ".":
            # A long concatenation is a deep tree on its left side.
            parts = []
            while node.type == "binary_expression" and f.text(node.child_by_field_name("operator")) == ".":
                parts.insert(0, node.child_by_field_name("right"))
                node = _strip(node.child_by_field_name("left"))
            parts.insert(0, node)
            return self._join([self.eval(f, part, frame, scope, depth + 1) for part in parts])
        if node.type == "encapsed_string":
            return self._pieces(f, node.named_children, frame, scope, depth)
        if node.type == "heredoc":
            body = node.child_by_field_name("value")
            return self._pieces(f, body.named_children if body is not None else [], frame, scope, depth)
        if node.type == "nowdoc":
            body = node.child_by_field_name("value")
            return (f.text(body) if body is not None else "",)
        if node.type == "function_call_expression" \
                and f.text(node.child_by_field_name("function")).lstrip("\\").lower() == "sprintf":
            return self._sprintf(f, _arguments(node), frame, scope, depth)
        return super().eval(f, node, frame, scope, depth)

    def _join(self, groups):
        texts = ("",)
        for group in groups:
            texts = _union([(text + _as_string(value),) for text in texts for value in group])
        return texts

    def _pieces(self, f, children, frame, scope, depth):
        groups = []
        for child in children:
            if child.type in {"string_content", "nowdoc_string"}:
                groups.append((f.text(child),))
            elif child.type == "escape_sequence":
                text = f.text(child)
                groups.append(({"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\\\": "\\", '\\"': '"',
                                "\\$": "$"}.get(text, text),))
            else:
                groups.append(self.eval(f, child, frame, scope, depth + 1))
        return self._join(groups)

    def _sprintf(self, f, arguments, frame, scope, depth):
        if not arguments:
            raise Unknown
        values = [self.eval(f, argument, frame, scope, depth + 1) for argument in arguments[1:]]
        results = []
        for template in self.eval(f, arguments[0], frame, scope, depth + 1):
            position = 0

            def fill(match):
                nonlocal position
                if match[0] == "%%":
                    return "%"
                if match[1]:
                    index = int(match[1][:-1]) - 1
                else:
                    index, position = position, position + 1
                found = values[index] if 0 <= index < len(values) else ()
                return _as_string(found[0]) if len(found) == 1 and match[2] == "s" else HOLE

            results.append((re.sub(r"%(\d{1,3}\$)?[-+ 0-9.']*([a-zA-Z%])", fill, _as_string(template)),))
        return _union(results)

    def _variable(self, f, node, frame, scope, depth):
        """Also follow ``.=``, which the hook evaluation does not read."""
        name = f.text(node).lstrip("$")
        plain, augmented = self._assignments_of(f, scope, name)
        if name in frame.loop or not any(write.end_byte <= node.start_byte for write in augmented):
            return super()._variable(f, node, frame, scope, depth)
        writes = sorted((write for write in [*plain, *augmented] if write.end_byte <= node.start_byte),
                        key=lambda write: write.start_byte)

        def certain(write):
            block = write.parent.parent if write.parent is not None \
                and write.parent.type == "expression_statement" else None
            return block is not None and block.start_byte <= node.start_byte and node.end_byte <= block.end_byte

        starts = [at for at, write in enumerate(writes) if write.type == "assignment_expression" and certain(write)]
        value, present = frame.get(name)
        values = (value,) if present and isinstance(value, (str, int)) else (HOLE,)
        for write in writes[starts[-1] if starts else 0:]:
            if self.guard(f, write, scope, frame) is False:
                continue
            right = self.eval(f, write.child_by_field_name("right"), frame, scope, depth + 1)
            if write.type == "augmented_assignment_expression":
                operator = f.text(write.child_by_field_name("operator"))
                right = self._join([values, right]) if operator == ".=" else (HOLE,)
            elif write.type != "assignment_expression":
                right = (HOLE,)
            values = right if certain(write) else _union([values, right])
        return values


class _Collector:
    def __init__(self, project):
        self.project = project
        self.text = _Text(project)
        self.functions, self.methods = dict(SQL_FUNCTIONS), dict(SQL_METHODS)
        self.wrapped = set()  # (path, start byte) of a call inside a wrapper; its callers have the SQL text
        self.calls = [(f, node) for _, f in sorted(project.files.items()) for node in _nodes(f.root)
                      if node.type in CALLS]
        self.found, self.creates = {}, set()

    def run(self):
        for _ in range(WRAPPER_ROUNDS):
            if not self._wrappers():
                break
        for f, node in self.calls:
            name, argument = self._sql_argument(f, node)
            if argument is None or (f.path, node.start_byte) in self.wrapped:
                continue
            line = node.start_point.row + 1
            self.text.start_call()
            try:
                texts = self._texts(f, node, argument)
            except _TooManySteps:
                texts = [HOLE]
            for text in texts:
                self._statement(f.path, line, name, text, certain=name in SQL_FUNCTIONS)
        items = [{"path": path, "line": line, "sql": sql, "reason": reason}
                 for path, line, sql, reason in self.found]
        return {"statements": items[:MAX_STATEMENTS], "creates": sorted(self.creates)[:MAX_STATEMENTS],
                "omitted": max(0, len(items) - MAX_STATEMENTS)}

    def _sql_argument(self, f, node):
        """(name of the call, node of its SQL text) or (name, None)."""
        function = node.type == "function_call_expression"
        target = node.child_by_field_name("function" if function else "name")
        if target is None or target.type not in {"name", "qualified_name"}:
            return "", None
        name = f.text(target).rpartition("\\")[2].lower()
        position = (self.functions if function else self.methods).get(name)
        arguments = _arguments(node)
        return name, arguments[position] if position is not None and position < len(arguments) else None

    def _wrappers(self):
        """Find functions that pass a parameter as the SQL text. Their callers have the text and the better line."""
        changed = False
        for f, node in self.calls:
            _, argument = self._sql_argument(f, node)
            argument = _strip(argument) if argument is not None else None
            if argument is None or argument.type != "variable_name" or (f.path, node.start_byte) in self.wrapped:
                continue
            _, scope = self.text.unit_of(f, node)
            if scope is None or scope.type not in {"function_definition", "method_declaration"}:
                continue
            name = f.text(argument).lstrip("$")
            names = [parameter for parameter, _ in self.text._parameters(scope)]
            if name not in names or any(self.text._assignments_of(f, scope, name)):
                continue
            own = f.text(scope.child_by_field_name("name")).lower()
            table = self.functions if scope.type == "function_definition" else self.methods
            table.setdefault(own, names.index(name))
            self.wrapped.add((f.path, node.start_byte))
            changed = True
        return changed

    def _texts(self, f, node, argument):
        unit, scope = self.text.unit_of(f, node)
        try:
            frames = self.text.frames(f, node, unit, scope, 0)
        except Unknown:
            frames = [Frame()]
        texts = []
        for frame in frames:
            if self.text.guard(f, node, scope, frame) is False:
                continue
            for value in self.text.eval(f, argument, frame, scope, 0):
                text = value if isinstance(value, str) else HOLE
                if text not in texts:
                    texts.append(text)
        return texts

    def _statement(self, path, line, name, text, certain):
        first = re.match(r"[\s(]*([A-Za-z]+)", text)
        if not first or first[1].lower() not in STATEMENT_WORDS:
            # Other objects also have a method query(). Report an unknown text only for a database function, or
            # when nothing of the text is known.
            if certain or text.strip() == HOLE:
                self._add(path, line, None, UNKNOWN_TEXT)
            return
        parts = _split(text)
        if len(parts) > 1 and name not in MULTIPLE:
            self._add(path, line, None, SEVERAL)
            return
        for part in parts:
            created = CREATED.match(part)
            if created and HOLE not in created[1]:
                self.creates.add(created[1].strip("`")[:200])
            self._add(path, line, *prepare(part))

    def _add(self, path, line, sql, reason):
        self.found.setdefault((path, line, sql, reason))


def _split(text):
    """The statements of a text. A semicolon in a string or a comment does not end one."""
    parts, start, at = [], 0, 0
    for match in TOKEN.finditer(text):
        if match.lastgroup == "op" and match.group() == ";":
            parts.append(text[start:match.start()])
            start = match.end()
    parts.append(text[start:])
    return [part.strip() for part in parts if tokens_of(part)] or [text]


def prepare(text):
    """(SQL text for the check, None), or (None, reason) when the statement is not checked."""
    if len(text) > STATEMENT_LIMIT:
        return None, LONG
    items = [(match.lastgroup, match.group()) for match in TOKEN.finditer(text)]
    tokens = [(at, kind, value) for at, (kind, value) in enumerate(items) if kind not in ("space", "comment")]
    first = next((value.lower() for _, _, value in tokens if value != "("), "")
    if first not in EXPLAINABLE:
        return None, KIND
    if any(kind == "comment" and HOLE in value for kind, value in items):
        return None, FRAGMENT
    out = [value for _, value in items]
    groups = []  # for each open parenthesis: does it hold values
    clause, between, upper = "", 0, -1  # upper: position of the AND in `BETWEEN x AND y`
    for index, (at, kind, value) in enumerate(tokens):
        before = tokens[index - 1] if index else (0, "op", "")
        after = tokens[index + 1] if index + 1 < len(tokens) else (0, "op", "")
        word = value.lower() if kind == "word" else ""
        if kind == "string":
            out[at] = value.replace(HOLE, "1")
        elif value == "(":
            groups.append(_holds_values(tokens, index, clause, groups))
        elif value == ")":
            if groups:
                groups.pop()
        elif value == "?" or value == ":" and after[1] == "word" and before[2] != ":":
            out[at] = "1"  # a placeholder of a prepared statement is always a value
            if value == ":":
                out[after[0]] = ""
                tokens[index + 1] = (after[0], "op", "1")
        elif HOLE in value:
            if value != HOLE:  # a part of a name, or a name in backticks
                return None, NAME
            if before[2] == "." or after[2] == "." or before[2].lower() in NAME_WORDS:
                return None, NAME
            if not _value_place(before, tokens[index - 2] if index > 1 else None, clause, groups, upper == index - 1) \
                    or after[1] in ("string", "name") or after[2] == "(" \
                    or after[1] == "word" and after[2].lower() not in AFTER_VALUE:
                return None, FRAGMENT
            out[at] = "1"
        if word == "between":
            between += 1
        elif word == "and" and between:
            between, upper = between - 1, index
        elif word in ("values", "value", "limit", "set", "where", "from", "select", "order", "group", "having"):
            clause = word
    return "".join(out).strip(), None


def _holds_values(tokens, index, clause, groups):
    """True when the parenthesis at ``index`` holds values, and not columns or a condition."""
    if not index:
        return False
    before, earlier = tokens[index - 1], tokens[index - 2] if index > 1 else (0, "op", "")
    word = before[2].lower()
    if before[1] == "op":
        return before[2] in OPERATORS or before[2] == "," and (clause in ("values", "value") or bool(groups and groups[-1]))
    if before[1] != "word" or word in ("and", "or", "not", "where", "on", "from", "select", "join", "exists", "by",
                                       "having", "set", "using", "key", "index", "when", "case", "then", "else"):
        return False
    # `INSERT INTO t (` and `t AS x (` have column names. Another word before a parenthesis is a function.
    return word in ("values", "value", "in") or earlier[2].lower() not in ("into", "insert", "replace", ".", "as")


def _value_place(before, earlier, clause, groups, upper):
    """True when a value, and nothing else, can follow the token ``before``. ``upper``: it is the AND of a BETWEEN."""
    text = before[2].lower()
    if before[2] in OPERATORS or text in VALUE_WORDS or upper:
        return True
    if before[2] == "(":
        return bool(groups) and groups[-1]
    if before[2] == ",":
        return bool(groups) and groups[-1] or not groups and clause == "limit"
    return before[2] == "*" and earlier is not None and earlier[1] in ("word", "name") \
        and earlier[2].lower() not in ("select", "distinct")
