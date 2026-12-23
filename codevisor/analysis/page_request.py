"""Build the HTTP request of a page test from a finding and the parsed code of a standalone application.

No model. The request holds the fields that lead to the sink: the field with the marker, the fields that the
conditions before the code need, and the fields that the sink's own expression uses. The other fields of the page
are not sent, because they can start other actions. A condition that depends on data is recorded. A condition
that no request can meet stops the build.
"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import quote

from codevisor.analysis.entry_points import _Project, discover_entry_points
from codevisor.analysis.hook_values import FUNCTION_NODES, _named, _strip
from codevisor.analysis.project_type import _arguments, _nodes
from codevisor.analysis.sql_statements import statement_reader
from codevisor.sandbox.confirm_protocol import (FIELD_NAME, LIMITS, MANUAL_LIMITS, MAX_CONDITIONS, MAX_PAGE_PARAMS,
                                                MAX_STATEMENT_TEXTS, PAGE_FIXED, PAGE_MARKERS, PAGE_ORACLES,
                                                PAGE_TEMPLATE, STATEMENT_LIMIT, finding_digest, testable_entries,
                                                validate_spec)

# The superglobals that a request can set, and the part of the request. "request" is decided by the method.
SOURCES = {"_GET": "query", "_POST": "body", "_REQUEST": "request"}
UNSET = frozenset({"_SESSION", "_COOKIE", "_FILES"})  # the test has no login, cookie or upload
INPUTS = {"INPUT_GET": "query", "INPUT_POST": "body"}
WRAPPERS = frozenset({"trim", "strtolower", "strtoupper", "intval", "int", "strlen", "htmlspecialchars",
                      "addslashes", "mysqli_real_escape_string", "mysql_real_escape_string"})
TYPE_CHECKS = frozenset({"is_numeric", "ctype_digit", "filter_var"})
NEGATED = {"==": "!=", "!=": "==", "===": "!==", "!==": "===", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
MIRRORED = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
BLOCKS = frozenset({"compound_statement", "program", "colon_block", "case_statement", "default_statement"})
JUMPS = frozenset({"return_statement", "break_statement", "continue_statement"})
WRITES = frozenset({"assignment_expression", "augmented_assignment_expression",
                    "reference_assignment_expression"})
NEUTRAL, NO_ROW = "1", "999999937"  # NO_ROW: a statement that changes rows matches none with it
NEW_VALUE = "{{NEW_VALUE}}"  # an INSERT stores a row, and a page can refuse the same value in the next request
NEW_EXAMPLES = ("21", "38")
DUMMY = ("body", "cvm_form")  # a page that only needs a POST with a field


class PageRequests:
    def __init__(self, members):
        self.sources = sorted((path, data) for path, data in members.items()
                              if path.lower().endswith(".php") and isinstance(data, bytes))
        self._project = self._pages = self._reader = None

    @property
    def project(self):
        if self._project is None:
            self._project = _Project(self.sources)
        return self._project

    @property
    def pages(self):
        """{entry id: archive path} of the pages of the application."""
        if self._pages is None:
            self._pages = {entry["id"]: entry["registration"]["path"]
                           for entry in discover_entry_points(self.sources)["entries"] if entry["kind"] == "script"}
        return self._pages

    def read_statement(self, path, start_byte):
        if self._reader is None:
            self._reader = statement_reader(self.project)
        return self._reader(path, start_byte)

    def build(self, finding, url_for):
        """({"id", "path"}, spec, None) or (None, None, (reason, detail))."""
        try:
            return self._build(finding, url_for)
        except _No as problem:
            return None, None, (problem.reason, problem.detail[:LIMITS["detail"]])
        except Exception as error:  # odd code must not stop the other findings
            return None, None, ("no_request", "The request could not be built (%s)." % type(error).__name__)

    def _build(self, finding, url_for):
        if finding.get("class") not in PAGE_ORACLES:
            raise _No("no_oracle", "No page test can check this class of finding.")
        first = None
        for entry in testable_entries(finding, True):
            path = self.pages.get(entry["id"])
            url = url_for(path) if path is not None else None
            if url is None:
                continue
            page = {"id": entry["id"], "path": path}
            try:
                spec = _Page(self, finding, entry["id"], path, url).spec()
                problem = validate_spec(spec, finding_digest(finding, page))
                if problem:
                    raise _No("no_request", "The request is not usable. " + problem)
                return page, spec, None
            except _No as failure:
                first = first or failure
        raise first or _No("no_template", "No page that the sandbox serves reaches this code.")


class _No(Exception):
    def __init__(self, reason, detail):
        super().__init__(reason, detail)
        self.reason, self.detail = reason, detail


def _clean(text):
    return all(unicodedata.category(char) not in {"Cc", "Cf", "Cs", "Co", "Cn"} for char in text)


def _one_line(text, limit):
    text = "".join(char if _clean(char) else " " for char in " ".join(text.split()))
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _text(node):
    return node.text.decode("utf-8", "replace")


def _operator(node):
    operator = node.child_by_field_name("operator")
    return _text(operator).lower() if operator is not None else ""


def _function(node):
    """Lower-case name of a function call, or ""."""
    if node.type != "function_call_expression":
        return ""
    return _text(node.child_by_field_name("function")).lstrip("\\").lower()


def _subscripts(node):
    """(name of the base variable or None, index nodes from the first one; None for ``[]``)."""
    dims = []
    while node is not None and node.type == "subscript_expression":
        children = node.children
        dims.insert(0, children[2] if len(children) > 3 and children[2].is_named else None)
        node = children[0]
    if node is None or node.type != "variable_name":
        return None, dims
    return _text(node).lstrip("$"), dims


def _scope(node):
    """The function around a node, or the root of its file."""
    while node.parent is not None and node.type not in FUNCTION_NODES:
        node = node.parent
    return node


def _inside(node):
    """The nodes of a scope, without the functions in it."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(child for child in reversed(current.named_children) if child.type not in FUNCTION_NODES)


def _exits(statement):
    """``exit`` or ``die``. The parser reads ``die`` and ``die(...)`` as a name and as a function call."""
    if statement.type == "expression_statement" and statement.named_children:
        statement = statement.named_children[0]
    if statement.type == "name":
        return _text(statement).lower() in ("die", "exit")
    return statement.type == "exit_statement" or _function(statement) in ("die", "exit")


# -- PHP values ---------------------------------------------------------------

def _truthy(value):
    return value not in (None, False, 0, 0.0, "", "0", ())


def _number(value):
    """The number of a numeric PHP value, or None."""
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str) and re.fullmatch(r"\s*[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?\s*", value):
        return float(value)
    return None


def _string(value):
    if value is None or value is False:
        return ""
    return "1" if value is True else str(value)


def _compare(left, operator, right):
    if operator in ("===", "!=="):
        same = type(left) is type(right) and left == right
        return same if operator == "===" else not same
    if isinstance(left, bool) or isinstance(right, bool) \
            or (left is None or right is None) and not isinstance(left, str) and not isinstance(right, str):
        a, b = _truthy(left), _truthy(right)
    elif left is None or right is None:
        a, b = _string(left), _string(right)
    elif _number(left) is not None and _number(right) is not None:
        a, b = _number(left), _number(right)
    else:
        a, b = _string(left), _string(right)
    if operator in ("==", "!="):
        return (a == b) == (operator == "==")
    return {"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[operator]


def _apply(wraps, value):
    """The value after the wrapper functions, the inner one first. None is a field that is not sent."""
    for name in wraps:
        if name in ("intval", "int"):
            match = re.match(r"\s*[+-]?\d{1,18}", _string(value))
            value = int(match[0]) if match else 0
        elif name == "strlen":
            value = len(_string(value).encode("utf-8"))
        else:
            value = _string(value)
            if name == "trim":
                value = value.strip(" \t\n\r\0\x0b")
            elif name == "strtolower":
                value = value.lower()
            elif name == "strtoupper":
                value = value.upper()
    return value


class _State:
    """What the request must have: the method, the fields, and the conditions that depend on data."""

    def __init__(self, marker):
        self.marker = marker  # [location, name]
        self.methods = {"POST"} if marker[0] == "body" else {"GET", "POST"}
        self.fields = {}  # (location, name) -> [sent: True, False or None, tests, candidate values]
        self.whole = {}  # location -> True when the superglobal must have a field, False when it must be empty
        self.unknown = []  # [(path, line, text)]
        self.session = False  # the last condition read the session
        self.refused = False  # the last condition does not accept the marker

    def copy(self):
        other = _State(list(self.marker))
        other.methods, other.whole = set(self.methods), dict(self.whole)
        other.fields = {key: [sent, list(tests), list(values)]
                        for key, (sent, tests, values) in self.fields.items()}
        other.unknown, other.session, other.refused = list(self.unknown), self.session, self.refused
        return other

    def take(self, other):
        self.__dict__.update(other.__dict__)

    def marked(self, where, name):
        """"field" when the reference is the marker's field, "array" when it holds that field, else None."""
        location = self.marker[0]
        if where != location and "request" not in (where, location):
            return None
        if name == self.marker[1]:
            return "field"
        return "array" if self.marker[1].startswith(name + "[") else None

    def need_post(self, location):
        if location == "body":
            self.methods &= {"POST"}
        return bool(self.methods)

    def add(self, where, name, test, values=(), sent=None):
        """Add one test of a field that is not the marker's field. False when no request passes all of them."""
        field = self.fields.setdefault((where, name), [None, [], []])
        if sent is not None:
            if field[0] not in (None, sent):
                return False
            field[0] = sent
        field[1].append(test)
        field[2].extend(values)
        found = self.value_of(where, name)
        if found is _IMPOSSIBLE:
            return False
        return self.need_post(where) if found is not None else True

    def value_of(self, where, name, first=NEUTRAL, needed=False):
        """None when the field need not be sent, else a value that passes all tests."""
        sent, tests, values = self.fields.get((where, name), (None, [], []))
        if not needed and sent is not True and all(test(None) for test in tests):
            return None
        if sent is not False:
            for value in (first, NEUTRAL, *values, "", "0", "a"):
                if len(value) <= LIMITS["param_value"] and (not value or _clean(value)) and "{{" not in value \
                        and all(test(value) for test in tests):
                    return value
        return _IMPOSSIBLE


_IMPOSSIBLE = object()


class _Page:
    """The request for one finding on one page."""

    def __init__(self, requests, finding, entry_id, path, url):
        self.requests, self.finding, self.entry_id, self.path = requests, finding, entry_id, path
        self.url = quote(url.lstrip("/"), safe="/%")
        self.files = requests.project.files
        self._written = {}

    # -- code ----------------------------------------------------------------
    def node(self, path, span):
        f = self.files[path]
        return f, f.root.descendant_for_byte_range(span["start_byte"], span["end_byte"])

    def writes(self, scope, name):
        """The nodes of a scope that give the variable a value, in the order of the code."""
        key = (scope.id, name)
        if key not in self._written:
            found = []
            for node in _inside(scope):
                if node.type in WRITES:
                    left = node.child_by_field_name("left")
                    while left is not None and left.type == "subscript_expression":
                        left = left.children[0]
                    if left is not None and _text(left).lstrip("&") == "$" + name:
                        found.append(node)
                elif node.type == "foreach_statement":
                    binding = _named(node)[1:2]
                    if any(_text(item) == "$" + name for part in binding for item in _nodes(part)
                           if item.type == "variable_name"):
                        found.append(node)
            self._written[key] = sorted(found, key=lambda item: item.start_byte)
        return self._written[key]

    def value_node(self, node):
        """For a variable, the right side of its last assignment when that one always runs. Else the node."""
        while node is not None:
            node = _strip(node)
            if node.type == "error_suppression_expression":
                node = node.named_children[0]
                continue
            if node.type != "variable_name" or _text(node).lstrip("$") in (*SOURCES, *UNSET, "_SERVER"):
                return node
            before = [item for item in self.writes(_scope(node), _text(node).lstrip("$"))
                      if item.end_byte <= node.start_byte]
            if not before or before[-1].type != "assignment_expression":
                return node
            statement = before[-1].parent
            block = statement.parent if statement.type == "expression_statement" else None
            if block is None or not (block.start_byte <= node.start_byte and node.end_byte <= block.end_byte):
                return node
            node = before[-1].child_by_field_name("right")
        return node

    def key(self, f, node):
        """A literal index of a field, or None."""
        node = self.value_node(node) if node is not None else None
        if node is None:
            return None
        if node.type == "integer":
            return _text(node)
        return self.requests.project.string_value(f, node)

    def field(self, f, node, append=False):
        """(location, name) of a read of one field of the request, or None. ``append``: ``[]`` is the index 1."""
        if _function(node) == "filter_input":
            arguments = _arguments(node)
            where = INPUTS.get(_text(arguments[0])) if len(arguments) > 1 else None
            name = self.key(f, arguments[1]) if where else None
            return (where, name) if name else None
        base, dims = _subscripts(node)
        if base not in SOURCES or not dims:
            return None
        keys = [("1" if append else "") if dim is None else self.key(f, dim) for dim in dims]
        if not keys[0] or any(key is None for key in keys):
            return None
        return SOURCES[base], keys[0] + "".join("[%s]" % key for key in keys[1:])

    def session_key_set(self, f, node, dims):
        """True when the file gives the session key a value before this place."""
        key = self.key(f, dims[0]) if dims else None
        for item in _nodes(f.root):
            if item.type in WRITES and item.start_byte < node.start_byte:
                base, written = _subscripts(item.child_by_field_name("left"))
                if base == "_SESSION" and (key is None or not written or self.key(f, written[0]) in (None, key)):
                    return True
        return False

    def operand(self, f, node, state):
        """("lit", value), ("field", location, name, wrappers), ("whole", location, wrappers),
        ("method", wrappers) or None when the value depends on data."""
        node = self.value_node(node)
        kind = node.type
        if kind in ("string", "encapsed_string"):
            value = self.requests.project.string_value(f, node)
            return None if value is None else ("lit", value)
        if kind in ("integer", "float"):
            text = _text(node).replace("_", "")
            return "lit", float(text) if kind == "float" else int(text, 0)
        if kind == "boolean":
            return "lit", _text(node).lower() == "true"
        if kind == "null":
            return "lit", None
        if kind == "unary_op_expression" and _text(node).startswith("-"):
            inner = self.operand(f, node.named_children[-1], state)
            return ("lit", -inner[1]) if inner and inner[0] == "lit" and _number(inner[1]) is not None else None
        if kind == "array_creation_expression":
            items = [self.operand(f, _named(item)[-1], state) for item in _named(node)]
            if all(item and item[0] == "lit" for item in items):
                return "lit", tuple(item[1] for item in items)
            return None
        wrapper = "int" if kind == "cast_expression" and _text(node.child_by_field_name("type")).lower() == "int" \
            else _function(node)
        if wrapper in WRAPPERS:
            arguments = [node.child_by_field_name("value")] if kind == "cast_expression" else _arguments(node)
            position = 1 if wrapper.endswith("real_escape_string") else 0
            inner = self.operand(f, arguments[position], state) if position < len(arguments) else None
            if inner is None or inner[0] == "lit" and isinstance(inner[1], tuple):
                return None
            if inner[0] == "lit":
                return "lit", _apply((wrapper,), inner[1])
            return (*inner[:-1], (*inner[-1], wrapper))
        base, dims = _subscripts(node)
        if base in UNSET:
            if base == "_SESSION":
                if self.session_key_set(f, node, dims):
                    return None
                state.session = True
            return "lit", None
        if base == "_SERVER":
            return ("method", ()) if dims and self.key(f, dims[0]) == "REQUEST_METHOD" else None
        if base in SOURCES and not dims:
            return "whole", SOURCES[base], ()
        field = self.field(f, node)
        return ("field", *field, ()) if field else None

    # -- conditions ------------------------------------------------------------
    def unknown(self, f, node, want, state, text=None):
        """Record a condition that depends on data."""
        text = text or _text(_strip(node))
        item = (f.path, node.start_point.row + 1, _one_line(text if want else "not (%s)" % text, 300))
        if item not in state.unknown:
            state.unknown.append(item)
        return True

    def solve(self, f, node, want, state):
        """Add to ``state`` what makes the condition ``want``. False when no request can do that."""
        value = self.value_node(node)
        if value.type == "unary_op_expression" and _text(value).startswith("!"):
            return self.solve(f, value.named_children[-1], not want, state)
        if value.type == "binary_expression":
            operator = {"and": "&&", "or": "||", "<>": "!="}.get(_operator(value), _operator(value))
            sides = [value.child_by_field_name("left"), value.child_by_field_name("right")]
            if operator in ("&&", "||"):
                parts = [lambda s, side=side: self.solve(f, side, want, s) for side in sides]
                return self.join(f, node, want, state, parts, every=(operator == "&&") == want)
            if operator in NEGATED:
                return self.compare(f, node, sides[0], operator if want else NEGATED[operator], sides[1], state)
            return self.unknown(f, node, want, state)
        name = _function(value)
        arguments = _arguments(value) if name else []
        if name == "isset" and arguments:
            parts = [lambda s, item=item: self.present(f, node, item, want, s) for item in arguments]
            return self.join(f, node, want, state, parts, every=want)
        if name == "empty" and len(arguments) == 1:
            return self.truth(f, node, arguments[0], not want, state)
        if name == "array_key_exists" and len(arguments) == 2:
            key, whole = self.key(f, arguments[0]), self.operand(f, arguments[1], state)
            if key and whole and whole[0] == "whole":
                return self.presence(whole[1], key, want, state)
        elif name == "in_array" and len(arguments) >= 2:
            item, values = self.operand(f, arguments[0], state), self.operand(f, arguments[1], state)
            if item and item[0] == "field" and values and values[0] == "lit" and isinstance(values[1], tuple):
                return self.require(item, lambda found: any(_compare(found, "==", v) for v in values[1]) == want,
                                    [_string(v) for v in values[1]], not want, state)
        elif name in TYPE_CHECKS and arguments:
            item = self.operand(f, arguments[0], state)
            if item and item[0] == "field":
                if state.marked(item[1], item[2]) == "field":
                    return self.refuse(state) if want else True
                if name != "filter_var":
                    return self.require(item, lambda found: (_number(found) is not None) == want, [], None, state)
        else:
            return self.truth(f, node, value, want, state)
        return self.unknown(f, node, want, state)

    def join(self, f, node, want, state, parts, every):
        """``every``: all parts must hold. Else one is enough, and the first that needs no data is taken."""
        if every:
            return all(part(state) for part in parts)
        possible = False
        for part in parts:
            other = state.copy()
            if part(other):
                if len(other.unknown) == len(state.unknown):
                    state.take(other)
                    return True
                possible = True
            state.session, state.refused = state.session or other.session, state.refused or other.refused
        return possible and self.unknown(f, node, want, state)

    def presence(self, where, name, want, state):
        """``isset`` of a field."""
        marked = state.marked(where, name)
        if marked:
            return self.use_marker(where, state) if want else self.refuse(state)
        return state.add(where, name, lambda value: (value is not None) == want, sent=want)

    def present(self, f, node, item, want, state):
        """One argument of ``isset``."""
        value = _strip(item)
        operand = self.operand(f, value, state)
        if operand and operand[0] == "field":
            return self.presence(operand[1], operand[2], want, state)
        if operand and operand[0] == "lit":
            return (operand[1] is not None) == want
        if operand and operand[0] in ("whole", "method"):
            return want  # they are always set
        return self.unknown(f, node, want, state)

    def refuse(self, state):
        state.refused = True
        return False

    def use_marker(self, where, state):
        """A condition needs the marker's field: a $_REQUEST marker read through $_POST or $_GET gets that part."""
        if state.marker[0] == "request" and where != "request":
            state.marker[0] = where
        return state.need_post(state.marker[0])

    def require(self, operand, test, values, marker_answer, state):
        """A test of one field. ``marker_answer``: its result for the marker, None when it is not known."""
        _, where, name, wraps = operand
        marked = state.marked(where, name)
        if marked:
            return self.use_marker(where, state) if marker_answer else self.refuse(state)
        return state.add(where, name, lambda value: test(None if value is None and not wraps
                                                        else _apply(wraps, value)), values)

    def truth(self, f, node, item, want, state):
        operand = self.operand(f, item, state)
        if operand is None:
            return self.unknown(f, node, want, state)
        if operand[0] == "lit":
            return _truthy(operand[1]) == want
        if operand[0] == "method":
            return want
        if operand[0] == "whole":
            return self.all_fields(operand[1], want, state)
        marked = state.marked(operand[1], operand[2])
        if marked and {"intval", "int"} & set(operand[3]):
            return self.unknown(f, node, want, state)
        return self.require(operand, lambda value: _truthy(value) == want, [], want, state)

    def all_fields(self, where, want, state):
        """A superglobal as a truth value: it has a field, or it is empty."""
        if where == "request" or state.whole.setdefault(where, want) != want:
            return where == "request"
        return not want or state.need_post(where)

    def compare(self, f, node, left_node, operator, right_node, state):
        """A comparison that must be true."""
        left, right = self.operand(f, left_node, state), self.operand(f, right_node, state)
        if left and left[0] == "lit" and (not right or right[0] != "lit"):
            left, right, operator = right, left, MIRRORED.get(operator, operator)
        text = None if node.type != "switch_statement" else "%s %s %s" % (
            _text(left_node), operator, _text(right_node))
        unknown = lambda: self.unknown(f, node, True, state, text)
        counted = self.count(f, left_node, state)
        if counted and right and right[0] == "lit":
            for filled in (True, False):
                # count() of an empty array is 0; of a filled one it is at least 1.
                if all(_compare(number, operator, right[1]) == filled for number in (1, 2, 1000)) \
                        and _compare(0, operator, right[1]) != filled:
                    return self.all_fields(counted, filled, state)
            return unknown()
        if not left or not right or right[0] != "lit":
            return unknown()
        value = right[1]
        if left[0] == "lit":
            return _compare(left[1], operator, value)
        if isinstance(value, tuple):
            return unknown()
        if left[0] == "method":
            state.methods &= {method for method in ("GET", "POST")
                              if _compare(_apply(left[1], method), operator, value)}
            return bool(state.methods)
        if left[0] != "field":
            return unknown()
        wraps = left[3]
        if state.marked(left[1], left[2]):
            if state.marked(left[1], left[2]) == "array" or {"intval", "int"} & set(wraps):
                return unknown()
            if "strlen" in wraps:
                if value != 0:
                    return unknown()
                answer = operator in ("!=", "!==", ">", ">=")
            elif operator in ("==", "==="):
                answer = value is True and operator == "=="
            elif operator in ("!=", "!=="):
                answer = True
            else:
                return unknown()
            return self.use_marker(left[1], state) if answer else self.refuse(state)
        number = _number(value)
        values = [_string(value)]
        if "strlen" in wraps and number is not None and 0 <= number <= 500:
            values += ["x" * size for size in (int(number), int(number) + 1, max(int(number) - 1, 0))]
        elif number is not None:
            values += [str(int(number) + 1), str(int(number) - 1)]
        return self.require(left, lambda found: _compare(found, operator, value), values, None, state)

    def count(self, f, node, state):
        """The location of ``count($_POST)`` or ``count($_GET)``, else None."""
        node = self.value_node(node)
        if _function(node) not in ("count", "sizeof"):
            return None
        arguments = _arguments(node)
        operand = self.operand(f, arguments[0], state) if len(arguments) == 1 else None
        return operand[1] if operand and operand[0] == "whole" and operand[1] != "request" else None

    def conditions(self, f, node):
        """[(condition node, wanted truth, switch values)] that lead to the node, the outer one first."""
        found = []
        current = node
        while current.parent is not None and current.type not in FUNCTION_NODES:
            parent, here = current.parent, []
            body = parent.child_by_field_name("body")
            condition = parent.child_by_field_name("condition")
            if parent.type in ("if_statement", "else_if_clause", "while_statement") and current == body:
                here.append((condition, True, None))
            elif parent.type == "if_statement" and current.type in ("else_clause", "else_if_clause"):
                here.append((condition, False, None))
                here += [(clause.child_by_field_name("condition"), False, None) for clause in parent.named_children
                         if clause.type == "else_if_clause" and clause.start_byte < current.start_byte]
            elif parent.type == "conditional_expression":
                if current == body:
                    here.append((condition, True, None))
                elif current == parent.child_by_field_name("alternative"):
                    here.append((condition, False, None))
            elif parent.type == "binary_expression" and current == parent.child_by_field_name("right"):
                operator = _operator(parent)
                if operator in ("&&", "and", "||", "or"):
                    here.append((parent.child_by_field_name("left"), operator in ("&&", "and"), None))
            elif parent.type == "switch_block":
                here += self.case(parent, current)
            if parent.type in BLOCKS:
                for sibling in parent.named_children:
                    if sibling.start_byte >= current.start_byte:
                        break
                    here += self.guards(sibling)
            found = here + found
            current = parent
        return found

    @staticmethod
    def stops(body):
        """True when the last statement of a branch ends the page."""
        statements = _named(body) if body.type in ("compound_statement", "colon_block") else [body]
        if not statements:
            return False
        last = statements[-1]
        if last.type == "expression_statement" and last.named_children[0].type == "throw_expression":
            return True
        return _exits(last) or last.type in ("return_statement", "throw_statement")

    def guards(self, statement):
        """The conditions that are false after an earlier ``if`` that stops the page."""
        if statement.type != "if_statement":
            return []
        branches = [statement, *(c for c in statement.named_children if c.type == "else_if_clause")]
        found = []
        for branch in branches:
            if not self.stops(branch.child_by_field_name("body")):
                break
            found.append((branch.child_by_field_name("condition"), False, None))
        return found

    @staticmethod
    def case(block, current):
        """The condition of a statement in a ``switch``: the values of its case and of the cases that fall in."""
        cases = [c for c in block.named_children if c.type in ("case_statement", "default_statement")]
        if current not in cases:
            return []
        index = cases.index(current)
        first = index
        while first:
            before = cases[first - 1]
            statements = [c for c in _named(before) if c != before.child_by_field_name("value")]
            if statements and statements[-1].type == "compound_statement":
                statements = _named(statements[-1])
            last = statements[-1] if statements else None
            if last is not None and (last.type in JUMPS or _exits(last)):
                break
            first -= 1
        group = cases[first:index + 1]
        subject = block.parent.child_by_field_name("condition")
        if all(c.type == "case_statement" for c in group):
            return [(subject, True, [c.child_by_field_name("value") for c in group])]
        others = [c.child_by_field_name("value") for c in cases if c.type == "case_statement" and c not in group]
        return [(subject, False, others)]

    def apply(self, f, condition, want, values, state):
        if values is None:
            return self.solve(f, condition, want, state)
        switch = condition.parent
        operator = "==" if want else "!="
        parts = [lambda s, value=value: self.compare(f, switch, condition, operator, value, s) for value in values]
        return self.join(f, switch, True, state, parts, every=not want)

    # -- request -------------------------------------------------------------
    def source(self):
        """(location, name) of the field that the finding's source reads."""
        source = self.finding["source"]
        unusable = _No("no_request", "A request cannot set the source %s."
                       % _one_line(str(source.get("label")), 100))
        if source.get("kind") not in ("request_global", "filter_input"):
            raise unusable
        f, node = self.node(source["path"], source["span"])
        field = self.field(f, node, append=True)
        if field is None:
            base, dims = _subscripts(node)
            if base in SOURCES and dims:
                raise _No("no_request", "The code computes the name of the field %s."
                          % _one_line(_text(node), 100))
            raise unusable
        where, name = field
        if self.is_iterated(node):
            name += "[1]"
        if not FIELD_NAME.fullmatch(name) or len(name) > 128 or not _clean(name) or "{{" in name:
            raise _No("no_request", "The name of the field cannot be sent.")
        return [where, name]

    def is_iterated(self, node):
        """True when a ``foreach`` reads the elements of the node, directly or through a variable."""
        def loops(item):
            parent = item.parent
            return parent is not None and parent.type == "foreach_statement" and _named(parent)[0] == item

        if loops(node):
            return True
        parent = node.parent
        if parent is None or parent.type != "assignment_expression" \
                or parent.child_by_field_name("right") != node:
            return False
        name = parent.child_by_field_name("left")
        return any(item.type == "variable_name" and item.text == name.text and item.start_byte > parent.end_byte
                   and loops(item) for item in _inside(_scope(node)))

    def used_fields(self, f, node):
        """The fields that an expression reads, also through the variables of its scope."""
        fields, seen, pending = {}, set(), [node]
        while pending:
            current = pending.pop()
            for item in _inside(current):
                if item.type == "variable_name":
                    name = _text(item).lstrip("$")
                    scope = _scope(item)
                    if name in (*SOURCES, *UNSET, "_SERVER", "GLOBALS") or (scope.id, name) in seen:
                        continue
                    seen.add((scope.id, name))
                    for write in self.writes(scope, name):
                        if write.start_byte < node.start_byte:
                            pending.append(_named(write)[0] if write.type == "foreach_statement"
                                           else write.child_by_field_name("right"))
                field = self.field(f, item, append=True)
                if field and (item.parent is None or item.parent.type != "subscript_expression"
                              or item.parent.children[0] != item):
                    where, name = field
                    fields[(where, name + "[1]" if self.is_iterated(item) else name)] = None
        return list(fields)

    def statement(self):
        """(the oracle's statement, the file and the node of the database call)."""
        places = [self.finding["sink"], *reversed(self.finding.get("steps") or [])]
        for place in places:
            f, node = self.node(place["path"], place["span"])
            while node is not None:
                if node.type.endswith("call_expression"):
                    read = self.requests.read_statement(f.path, node.start_byte)
                    if read is not None:
                        line, texts = read
                        usable = [parts for parts in texts
                                  if parts[0].strip() and sum(map(len, parts)) <= STATEMENT_LIMIT]
                        if not usable:
                            raise _No("no_request", "The SQL text could not be read from the code at %s line %d."
                                      % (_one_line(f.path, 200), line))
                        return {"path": f.path, "line": line, "texts": usable[:MAX_STATEMENT_TEXTS]}, f, node
                node = node.parent
        raise _No("no_request", "The database call of this finding was not found.")

    def spec(self):
        marker = self.source()
        state = _State(marker)
        places = [self.finding["source"], *self.finding.get("steps", []), self.finding["sink"]]
        done = set()
        for place in places:
            f, node = self.node(place["path"], place["span"])
            for condition, want, values in self.conditions(f, node):
                key = (f.path, condition.start_byte, condition.end_byte, want)
                if key in done:
                    continue
                done.add(key)
                state.session = state.refused = False
                if not self.apply(f, condition, want, values, state):
                    self.unmet(f, condition, want, values, state)

        fields = {}
        statement = None
        used = self.used_fields(*self.node(self.finding["sink"]["path"], self.finding["sink"]["span"]))
        if self.finding["class"] == "sqli":
            statement, call_file, call = self.statement()
            used += self.used_fields(call_file, call)
        verb = re.match(r"[\s(]*(\w*)", statement["texts"][0][0])[1].lower() if statement else ""
        neutral = {"insert": NEW_VALUE, "update": NO_ROW, "delete": NO_ROW, "replace": NO_ROW}.get(verb, NEUTRAL)
        used = [(where, name) for where, name in dict.fromkeys(used) if not state.marked(where, name)
                and FIELD_NAME.fullmatch(name) and len(name) <= 128 and _clean(name) and "{{" not in name]
        return self.finish(state, used, neutral, statement)

    def unmet(self, f, condition, want, values, state):
        text = _text(_strip(condition))
        if values is not None:
            text = "switch %s" % text
        elif not want:
            text = "not (%s)" % text
        where = "%s line %d" % (_one_line(f.path, 160), condition.start_point.row + 1)
        if state.refused and not state.session:
            detail = "The page accepts only some values for the field %s. The condition is %s at %s." % (
                _one_line(state.marker[1], 40), _one_line(text, 150), where)
        else:
            detail = "The condition %s at %s cannot be met." % (_one_line(text, 180), where)
            if state.session:
                detail += " It needs a session (login)."
        raise _No("condition_unmet", detail)

    def finish(self, state, used, neutral, statement):
        kind = self.finding["class"]
        for where, name in used:
            if where == "body" and "POST" in state.methods and state.fields.get((where, name), [None])[0] is not False:
                state.need_post(where)
        method = "GET" if "GET" in state.methods else "POST"
        location = lambda where: where if where != "request" else ("body" if method == "POST" else "query")

        # $_REQUEST['a'] and $_POST['a'] are one field of the request.
        merged = {}
        for (where, name), (sent, tests, values) in state.fields.items():
            field = merged.setdefault((location(where), name), [None, [], []])
            if sent is not None:
                if field[0] not in (None, sent):
                    raise _No("condition_unmet", "The page needs the field %s and needs it to be absent."
                              % name[:100])
                field[0] = sent
            field[1].extend(tests)
            field[2].extend(values)
        state.fields = merged
        used = {(location(where), name) for where, name in used}

        placeholder = "{{%s}}" % PAGE_MARKERS[kind]
        marker = (location(state.marker[0]), state.marker[1])
        params = {marker: placeholder}
        for where, name in [*state.fields, *sorted(used - set(state.fields))]:
            if (where, name) == marker or where == "body" and method == "GET":
                continue
            value = _IMPOSSIBLE
            if (where, name) in used and state.fields.get((where, name), [None])[0] is not False:
                tests = state.fields.get((where, name), (None, (), ()))[1]
                if neutral == NEW_VALUE and all(test(example) for test in tests for example in NEW_EXAMPLES):
                    value = NEW_VALUE
                else:
                    value = state.value_of(where, name, NEUTRAL if neutral == NEW_VALUE else neutral, needed=True)
            if value is _IMPOSSIBLE:
                value = state.value_of(where, name)
            if value is _IMPOSSIBLE:
                raise _No("condition_unmet", "No value of the field %s meets all conditions." % name[:100])
            if value is not None:
                params[(where, name)] = value
        if state.whole.get("body") and not any(where == "body" for where, _ in params):
            params[DUMMY] = NEUTRAL
        if state.whole.get("query") and not any(where == "query" for where, _ in params):
            params[("query", DUMMY[1])] = NEUTRAL
        for where, filled in state.whole.items():
            if not filled and any(part == where for part, _ in params):
                raise _No("condition_unmet", "The page needs $_%s to be empty, but the test needs a field in it."
                          % ("POST" if where == "body" else "GET"))
        # A field `a` and a field `a[b]` cannot both be sent.
        params = {(where, name): value for (where, name), value in params.items()
                  if not any(other == where and longer.startswith(name + "[") for other, longer in params)}
        if len(params) > MAX_PAGE_PARAMS:
            raise _No("no_request", "The request needs more than %d fields." % MAX_PAGE_PARAMS)
        return {**PAGE_FIXED, "template": PAGE_TEMPLATE, "entry_id": self.entry_id, "method": method,
                "params": [{"name": name, "value": value, "location": where}
                           for (where, name), value in params.items()],
                "oracle": {"kind": PAGE_ORACLES[kind][0], "compare_role": None, "observe": None, "baseline": None,
                           "statement": statement},
                "rationale": _one_line("The request puts the marker in the field %s of the page %s."
                                       % (state.marker[1], self.path), LIMITS["rationale"]),
                "manual": self.manual(method, params),
                "conditions": [{"path": path, "line": line, "text": text}
                               for path, line, text in state.unknown[:MAX_CONDITIONS]]}

    def manual(self, method, params):
        """The steps to repeat the test by hand."""
        limit = MANUAL_LIMITS["text"]
        query = "&".join("%s=%s" % (quote(name, safe="[]"), quote(value, safe="{}"))
                         for (where, name), value in params.items() if where == "query")
        address = "{{SITE_URL}}" + self.url + ("?" + query if query else "")
        steps = [_one_line("Open %s" % address if method == "GET" else "Send a POST request to %s" % address, limit)]
        line = ""
        for (where, name), value in params.items():
            if where != "body":
                continue
            item = "%s=%s" % (name, value or "(empty)")
            if line and len(line) + len(item) > limit - 60:
                steps.append(line)
                line = ""
            line = _one_line((line + ", " if line else "Put these fields in the body: ") + item, limit)
        steps += [line] if line else []
        steps = steps[:MANUAL_LIMITS["steps"] - 1]
        if self.finding["class"] == "sqli":
            steps.append("Open Query log and search for {{MARKER}}.")
            vulnerable = ("In the statement, the comment with {{MARKER}} is outside the quotes, and the database "
                          "accepts the statement.")
            safe = "{{MARKER}} is not in the statement, or it stays inside the quotes."
        else:
            steps.append("Open the HTML source of the response and search for {{MARKER}}.")
            vulnerable = "The source has {{MARKER_TAG}} as an HTML element."
            safe = "{{MARKER}} is not in the source, or the characters < and > are encoded."
        return {"setup": [], "steps": steps, "vulnerable_if": vulnerable, "safe_if": safe}
