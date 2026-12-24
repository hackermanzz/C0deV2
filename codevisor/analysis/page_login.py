"""The login plan of a page test: how the sandbox gets a session that has the keys that a page needs.

No model. The login step is the request that leads to ``$_SESSION[key] = ...`` in a page that reads a password.
The registration step is the request that leads to an INSERT into the table that the login reads. Both use the
condition solver of ``page_request``. A login works only through the application's own pages, so there is no plan
when the application has no registration for the account, or when a CAPTCHA protects a step.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import quote

from codevisor.analysis.hook_values import FUNCTION_NODES, _named
from codevisor.analysis.page_conditions import INCLUDES, _function, _operator, _text, included
from codevisor.analysis.page_request import (WRAPPERS, _clean, _IMPOSSIBLE, _inside, _No, _one_line, _Page, _scope,
                                             _State, _subscripts)
from codevisor.analysis.project_type import _arguments, _nodes
from codevisor.sandbox.confirm_protocol import LIMITS, PASSWORD_FIELD, login_steps_problem

ASK = "Enter the login steps in the project panel."
# The kind of a field: the value in the step, and a value of the same form to check the conditions with.
VALUES = {"password": ("{{LOGIN_PASSWORD}}", "0123456789abcdef01234567"),
          "email": ("{{LOGIN_EMAIL}}", "cvm_abc@example.com"),
          "phone": ("{{LOGIN_PHONE}}", "9876543210"),
          "name": ("{{LOGIN_NAME}}", "cvm_abc")}
# Functions that do not make a value that only the server knows.
PLAIN = WRAPPERS | {"md5", "sha1", "hash", "crc32", "stripslashes", "strip_tags", "ucfirst", "ucwords",
                    "htmlentities", "password_hash", "filter_var", "filter_input", "preg_replace", "str_replace"}
EQUALS = frozenset({"hash_equals", "strcmp", "strcasecmp"})  # strcmp() gives 0, a false value, for equal texts
TABLE = re.compile(r"\b(?:from|into)\s+(?:`?\w+`?\.)?`?(\w+)", re.IGNORECASE)
HOLE = re.compile("\x00(\\d+)\x00")


class _Html(HTMLParser):
    """The inputs of the static HTML: {name: type}, and the first option of each <select>."""

    def __init__(self):
        super().__init__()
        self.inputs, self.options = {}, {}
        self._select = self._option = None

    def handle_starttag(self, tag, attributes):
        found = dict(attributes)
        if tag == "input" and found.get("name"):
            self.inputs.setdefault(found["name"], (found.get("type") or "text").lower())
        elif tag == "select":
            self._select = found.get("name")
        elif tag == "option" and self._select and self._select not in self.options:
            if "value" not in found:
                self._option = self._select
            elif found["value"]:
                self.options[self._select] = found["value"]

    def handle_data(self, data):
        if self._option and data.strip():
            self.options.setdefault(self._option, data.strip())
            self._option = None

    def handle_endtag(self, tag):
        if tag == "select":
            self._select = self._option = None


def _kind(name, input_type):
    if input_type == "password" or PASSWORD_FIELD.search(name):
        return "password"
    if input_type == "email" or "mail" in name.lower():
        return "email"
    if input_type == "tel" or re.search("phone|contact|mobile", name, re.IGNORECASE):
        return "phone"
    return "name" if re.search("user|name|login", name, re.IGNORECASE) else None


def _split(text):
    """The parts of a list at its commas. A comma in parentheses does not end a part."""
    parts, depth, start = [], 0, 0
    for at, char in enumerate(text):
        depth += {"(": 1, ")": -1}.get(char, 0)
        if char == "," and not depth:
            parts.append(text[start:at])
            start = at + 1
    return [*parts, text[start:]]


class _Step(_Page):
    """The request of one step: it leads to a place of one page."""

    def __init__(self, requests, path, url, tokens):
        super().__init__(requests, None, None, path, url)
        self.hidden, self.tokens, self.data = tokens, set(), {}

    def reaching(self, scope, name, node):
        """Without the writes before one that always runs: two forms of a page often use the same variable names,
        and the step must not send the fields of the other form."""
        found = super().reaching(scope, name, node)
        certain = [at for at, write in enumerate(found)
                   if write.type == "assignment_expression" and _encloses(write, node)]
        return found[certain[-1]:] if certain else found

    def server_check(self, node, state):
        """(the field, the truth of the node when both texts are equal) when the node compares a request field with
        a value of the session or of an unknown function."""
        if node.type == "binary_expression":
            operator = _operator(node)
            if operator not in ("==", "!=", "===", "!==", "<>"):
                return None
            sides = [node.child_by_field_name("left"), node.child_by_field_name("right")]
            passes = operator in ("==", "===")
        elif _function(node) in EQUALS and len(_arguments(node)) >= 2:
            sides = _arguments(node)[:2]
            passes = _function(node) == "hash_equals"
        else:
            return None
        f = self.files[self._check_path]
        sides = [self.value_node(side) for side in sides]
        sides = [self.value_node(side.child_by_field_name("left"))
                 if side.type == "binary_expression" and _operator(side) == "??" else side for side in sides]
        for side, other in (sides, sides[::-1]):
            operand = self.operand(f, side, state.copy())
            if operand and operand[0] == "field" and self.from_server(other):
                return operand[1:3], passes
        return None

    def from_server(self, node):
        items = list(_inside(node))
        if any(item.type == "variable_name" and _text(item) == "$_SESSION" for item in items):
            return True
        # A call that reads no field of the request and is not a known text function.
        return any(_function(item) not in {"", *PLAIN} for item in items) \
            and not any(item.type == "variable_name" and _text(item) in ("$_POST", "$_GET", "$_REQUEST")
                        for item in items)

    def solve(self, f, node, want, state):
        self._check_path = f.path
        check = self.server_check(self.value_node(node), state)
        if check is None:
            return super().solve(f, node, want, state)
        (where, name), passes = check
        if name not in self.hidden:
            raise _No("login_unknown", "A step compares the field %s at %s line %d with a value of the server, as a "
                      "CAPTCHA does." % (name[:60], _one_line(f.path, 160), node.start_point.row + 1))
        self.tokens.add(name)  # a token: the sandbox sends the hidden fields of the form itself
        return want == passes

    def apply(self, f, condition, want, values, state):
        before = len(state.unknown)
        met = super().apply(f, condition, want, values, state)
        if len(state.unknown) > before:  # the data decides: the fields of this condition need usable values
            self.data.update(dict.fromkeys(self.used_fields(f, condition)))
        return met

    def step(self, state, html):
        """The step, or None when a field has no value that meets the conditions."""
        used = list(self.data)
        post = any(where == "body" for where, _ in used) or any(
            where == "body" and field[0] is not False for (where, _), field in state.fields.items())
        if post:
            state.need_post("body")
        if not state.methods:
            return None
        method = "POST" if "POST" in state.methods and (post or "GET" not in state.methods) else "GET"
        body, query, done = [], [], set()
        for where, name in dict.fromkeys([*state.fields, *used]):
            if name in done or name in self.tokens:
                continue
            tested = (where, name) in state.fields
            if tested and state.fields[(where, name)][0] is False:
                continue
            if (where, name) in self.data:
                if not tested and html.inputs.get(name) == "hidden":
                    continue
                value = self.value(state, where, name, html)
            else:
                value = state.value_of(where, name)
            if value is _IMPOSSIBLE:
                return None
            if value is None:
                continue
            done.add(name)
            target = query if where == "query" or method == "GET" else body
            target.append({"name": name, "value": value})
        path = self.url
        if method == "POST" and query:
            path += "?" + "&".join("%s=%s" % (quote(item["name"], safe=""), quote(item["value"], safe=""))
                                   for item in query)
        return {"method": method, "path": path, "params": body if method == "POST" else query}

    def value(self, state, where, name, html):
        kind = _kind(name, html.inputs.get(name))
        tests = state.fields.get((where, name), (None, (), ()))[1]
        if kind and all(test(VALUES[kind][1]) for test in tests):
            return VALUES[kind][0]
        return state.value_of(where, name, html.options.get(name, "1"), needed=True)

    # -- columns -------------------------------------------------------------
    def pieces(self, node):
        """The constant texts and the other expressions of a SQL text."""
        node = self.value_node(node)
        if node.type == "binary_expression" and _operator(node) == ".":
            return self.pieces(node.child_by_field_name("left")) + self.pieces(node.child_by_field_name("right"))
        if node.type == "encapsed_string":
            return [_text(child) if child.type == "string_content" else " " if child.type == "escape_sequence"
                    else child for child in node.named_children]
        if node.type == "string":
            return [_text(node)[1:-1]]
        return [node]

    def bindings(self, call):
        """{placeholder number or name: expression} of a prepared statement."""
        parent = call.parent
        if parent is None or parent.type != "assignment_expression":
            return {}
        statement, found = _text(parent.child_by_field_name("left")), {}
        for node in _inside(_scope(call)):
            if node.type != "member_call_expression" or _text(node.child_by_field_name("object")) != statement:
                continue
            name, arguments = _text(node.child_by_field_name("name")).lower(), _arguments(node)
            if name == "bind_param":
                found.update(enumerate(arguments[1:]))
            elif name in ("bindparam", "bindvalue") and len(arguments) > 1:
                key = _text(arguments[0]).strip("'\"").lstrip(":")
                found[int(key) - 1 if key.isdigit() else key] = arguments[1]
            elif name == "execute" and arguments and arguments[0].type == "array_creation_expression":
                for at, item in enumerate(_named(arguments[0])):
                    parts = _named(item)
                    found[_text(parts[0]).strip("'\"").lstrip(":") if len(parts) > 1 else at] = parts[-1]
        return found

    def columns(self, f, call):
        """({column: field of the request that fills it}, the fields that the statement uses)."""
        bound = self.bindings(call)
        fields = dict.fromkeys(self.used_fields(f, call))
        for node in bound.values():
            fields.update(dict.fromkeys(self.used_fields(f, node)))
        holes, count = [], 0

        def hole(node):
            found = self.used_fields(f, node) if node is not None else []
            holes.append(found[0] if found else None)
            return "\x00%d\x00" % (len(holes) - 1)

        def placeholder(match):
            nonlocal count
            key = match[1] if match[1] else count
            count += 0 if match[1] else 1
            return hole(bound.get(key))

        for argument in _arguments(call):
            text = "".join(piece if isinstance(piece, str) else hole(piece) for piece in self.pieces(argument))
            if re.match(r"\s*(select|insert)\b", text, re.IGNORECASE):
                break
        else:
            return {}, fields
        text = re.sub(r"\?|(?<![:\w]):([A-Za-z_]\w*)", placeholder, text)
        inserted = re.search(r"\(([^()]*)\)\s*values\s*\((.*)\)", text, re.IGNORECASE | re.DOTALL)
        if inserted and re.match(r"\s*insert", text, re.IGNORECASE):
            pairs = [(column, HOLE.search(value)) for column, value in
                     zip(_split(inserted[1]), _split(inserted[2]))]
            pairs = [(column.strip(" \t\r\n`").lower(), found[1]) for column, found in pairs if found]
        else:
            pairs = [(column.lower(), number) for column, number in re.findall(
                "(\\w+)`?\\s*(?:=|\\blike\\b)\\s*(?:\\w+\\s*\\(\\s*)?['\"]?\x00(\\d+)\x00", text, re.IGNORECASE)]
        return {column: holes[int(number)] for column, number in pairs if holes[int(number)]}, fields


class Logins:
    """The login plans of one application. A plan for a set of keys is made once."""

    def __init__(self, requests, owner_steps=None):
        self.requests, self.owner_steps = requests, owner_steps
        self._plans, self._closures, self._calls = {}, {}, {}

    def plans(self, keys, url_for):
        """(plans, None) or (None, sentence why there is no plan). The owner's steps come first."""
        key = tuple(keys)
        if key not in self._plans:
            self._plans[key] = self._from_code(key, url_for)
        steps, problem = self._plans[key]
        plans = [{"source": source, "steps": found}
                 for source, found in (("owner", self.owner_steps), ("code", steps)) if found]
        return (plans, None) if plans else (None, _one_line(problem, LIMITS["detail"] - len(ASK) - 1) + " " + ASK)

    # -- code ----------------------------------------------------------------
    def closure(self, path):
        """{path: [(file, include node) that lead to it]} of a page and the files that it includes."""
        if path not in self._closures:
            project, found, pending = self.requests.project, {path: []}, [path]
            while pending:
                f = project.files[pending.pop(0)]
                for node in _nodes(f.root):
                    if node.type in INCLUDES:
                        target = included(project, f, node, path)
                        if target is not None and target not in found:
                            found[target] = [*found[f.path], (f, node)]
                            pending.append(target)
            self._closures[path] = found
        return self._closures[path]

    def html(self, path):
        parser = _Html()
        for name in self.closure(path):
            parser.feed(b" ".join(node.text for node in _nodes(self.requests.project.files[name].root)
                                  if node.type == "text").decode("utf-8", "replace"))
        return parser

    def calls(self, f):
        """[(call node, verb, {tables})] of the SELECT and INSERT statements of a file."""
        if f.path not in self._calls:
            found = []
            for node in _nodes(f.root):
                if not node.type.endswith("call_expression"):
                    continue
                read = self.requests.read_statement(f.path, node.start_byte)
                for parts in read[1] if read else ():
                    text = "?".join(parts)
                    verb = re.match(r"[\s(]*(\w*)", text)[1].lower()
                    if verb in ("select", "insert"):
                        found.append((node, verb, {name.lower() for name in TABLE.findall(text)}))
                        break
            self._calls[f.path] = found
        return self._calls[f.path]

    def pages(self, url_for):
        """(path, address) of each file that the sandbox serves. A login page can be a file that reads no request
        itself and includes the code that does."""
        for path, f in sorted(self.requests.project.files.items()):
            url = url_for(path)
            if url is not None and f.valid:
                yield path, url

    def reach(self, page, state, done, path, node):
        """Add to ``state`` what leads to a node of the page or of an included file."""
        for f, include in self.closure(page.path)[path]:
            page.lead(f, include, state, done)
        page.lead(self.requests.project.files[path], node, state, done)

    def is_part(self, path, url_for):
        """True when another page includes this one: the page that includes it is the better address."""
        return any(path in self.closure(other) for other, _ in self.pages(url_for) if other != path)

    # -- login ---------------------------------------------------------------
    def assignments(self, path, keys):
        """{key: [(file path, node)]} of the places of a page that give a needed session key a value."""
        found = {}
        for name in self.closure(path):
            f = self.requests.project.files[name]
            for node in _nodes(f.root):
                if node.type != "assignment_expression" or _scope(node).type in FUNCTION_NODES:
                    continue
                base, dims = _subscripts(node.child_by_field_name("left"))
                if base == "_SESSION" and len(dims) == 1 and dims[0] is not None:
                    key = self.requests.project.string_value(f, dims[0])
                    if key in keys:
                        found.setdefault(key, []).append((name, node))
        return found

    def login(self, path, url, keys):
        """The login step of a page as (conditions on data, step, tables, {column: field}), or None."""
        assigned = self.assignments(path, keys)
        if len(assigned) != len(keys):
            return None
        html = self.html(path)
        page = _Step(self.requests, path, url, {name for name, kind in html.inputs.items() if kind == "hidden"})
        state, done, places = _State(None), set(), []
        for key in keys:
            failure = None
            for name, node in assigned[key]:
                other, seen = state.copy(), set(done)
                try:
                    self.reach(page, other, seen, name, node)
                except _No as problem:
                    if problem.reason != "condition_unmet":
                        raise
                    failure = problem
                    continue
                state, done = other, seen
                places.append((name, node))
                break
            else:
                raise failure
        tables, columns = set(), {}
        for name, node in places:
            f = self.requests.project.files[name]
            selects = [item for item in self.calls(f) if item[1] == "select" and item[0].start_byte < node.start_byte]
            near = [item for item in selects if _encloses(item[0], node)]
            for call, _, found in (near or selects)[-1:]:
                tables |= found
                filled, fields = page.columns(f, call)
                columns.update(filled)
                page.data.update(fields)
            page.data.update(dict.fromkeys(page.used_fields(f, node.child_by_field_name("right"))))
        step = page.step(state, html)
        if not tables or step is None or not _has_password(step):
            return None
        return len(state.unknown), step, tables, _values(step, columns)

    # -- registration --------------------------------------------------------
    def registrations(self, tables, login_path, url_for):
        """[(order, step, {column: value})] of the pages that insert into one of the tables, and the first problem."""
        found, problem = [], None
        for path, url in self.pages(url_for):
            for name in self.closure(path):
                f = self.requests.project.files[name]
                for call, verb, into in self.calls(f):
                    if verb != "insert" or not into & tables or _scope(call).type in FUNCTION_NODES:
                        continue
                    html = self.html(path)
                    page = _Step(self.requests, path, url,
                                 {key for key, kind in html.inputs.items() if kind == "hidden"})
                    state = _State(None)
                    try:
                        self.reach(page, state, set(), name, call)
                        columns, fields = page.columns(f, call)
                        page.data.update(fields)
                        step = page.step(state, html)
                    except _No as failure:
                        if failure.reason == "login_unknown":
                            problem = problem or failure.detail
                        continue
                    if step is not None and _has_password(step):
                        order = (len(state.unknown), path != login_path, self.is_part(path, url_for), path,
                                 call.start_byte)
                        found.append((order, step, _values(step, columns)))
        return found, problem

    def _from_code(self, keys, url_for):
        """(steps, None) or (None, why there are none)."""
        candidates, captcha, session = [], None, None
        for path, url in self.pages(url_for):
            try:
                found = self.login(path, url, keys)
            except _No as failure:
                if failure.reason == "login_unknown":
                    captcha = captcha or failure.detail
                elif failure.session:
                    session = session or "The login page %s needs a session of its own." % path
                continue
            if found:
                candidates.append(((found[0], self.is_part(path, url_for), path), path, found))
        problem = None
        for _, path, (_, login, tables, login_columns) in sorted(candidates, key=lambda item: item[0]):
            registrations, stopped = self.registrations(tables, path, url_for)
            if not registrations:
                problem = problem or stopped or (
                    "The application has no registration for the account of the login page %s (table %s)."
                    % (path, ", ".join(sorted(tables))))
                continue
            _, registration, columns = min(registrations, key=lambda item: item[0])
            # The login compares a column with the value that the registration stored in it.
            for column, (name, _) in login_columns.items():
                if column in columns:
                    for item in login["params"]:
                        if item["name"] == name and columns[column][1].startswith("{{"):
                            item["value"] = columns[column][1]
            steps = [registration, login]
            unusable = login_steps_problem(steps)
            if unusable is None:
                return steps, None
            problem = problem or unusable
        return None, problem or captcha or session or (
            "No login page with a password field sets the session key %s." % ", ".join(keys))


def _has_password(step):
    return any(item["value"] == VALUES["password"][0] for item in step["params"])


def _values(step, columns):
    """{column: (field name, the value that the step sends)}."""
    sent = {item["name"]: item["value"] for item in step["params"]}
    return {column: (name, sent[name]) for column, (_, name) in columns.items() if name in sent}


def _encloses(call, node):
    """True when the statement of the call is in a block around the node."""
    block = call
    while block.parent is not None and block.type not in ("compound_statement", "colon_block", "program"):
        block = block.parent
    return block.start_byte <= node.start_byte and node.end_byte <= block.end_byte
