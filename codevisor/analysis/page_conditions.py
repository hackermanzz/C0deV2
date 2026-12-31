"""The conditions that decide whether a piece of PHP code runs, read from the parsed code.

A guard is an earlier ``if`` that stops the page. It can be in the same block, in the top level of an included
file, or in the top level of a called project function. ``session_keys`` tells which conditions need a session.
``guest_keys`` tells which keys a visitor gets without a login. ``php8_open_checks`` finds the login checks that
work on PHP 7 and stop nobody on PHP 8. ``url_open_checks`` finds the login checks that the URL can skip, and
``redirect_open_checks`` those that redirect and do not stop.
"""

from __future__ import annotations

import posixpath
import re

from codevisor.analysis.hook_values import FUNCTION_NODES, _named
from codevisor.analysis.php_symbols import php_fold
from codevisor.sandbox.confirm_protocol import PASSWORD_FIELD

BLOCKS = frozenset({"compound_statement", "program", "colon_block", "case_statement", "default_statement"})
JUMPS = frozenset({"return_statement", "break_statement", "continue_statement"})
INCLUDES = frozenset({"include_expression", "include_once_expression", "require_expression",
                      "require_once_expression"})
DECLARATIONS = frozenset({"function_definition", "class_declaration", "trait_declaration",
                          "interface_declaration", "enum_declaration"})
WRITES = frozenset({"assignment_expression", "augmented_assignment_expression",
                    "reference_assignment_expression"})
MAX_GUARD_DEPTH = 3  # includes and calls that are followed to find a guard
MAX_VALUE_DEPTH = 40
LOCATION = re.compile(rb"(?i)['\"]\s*location\s*:")
URL_TEXT = re.compile(rb"\$_SERVER\s*\[\s*['\"](?:PHP_SELF|REQUEST_URI|PATH_INFO|QUERY_STRING)['\"]\s*\]")
ROOT = "\0root/"  # start of an include path that is known from the project folder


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


def _exits(statement):
    """``exit`` or ``die``. The parser reads ``die`` and ``die(...)`` as a name and as a function call."""
    if statement.type == "expression_statement" and statement.named_children:
        statement = statement.named_children[0]
    if statement.type == "name":
        return _text(statement).lower() in ("die", "exit")
    return statement.type == "exit_statement" or _function(statement) in ("die", "exit")


def conditions(project, f, node):
    """[(file, condition node, wanted truth, switch values)] that lead to the node, the outer one first."""
    page = f.path
    found = []
    current = node
    while current.parent is not None and current.type not in FUNCTION_NODES:
        parent = current.parent
        here = [(f, *item) for item in _edge(parent, current)]
        if parent.type in BLOCKS:
            for sibling in parent.named_children:
                if sibling.start_byte >= current.start_byte:
                    break
                here += _after(project, f, sibling, page)
        found = here + found
        current = parent
    return found


def _edge(parent, current):
    """[(condition node, wanted truth, switch values)] that the step from ``parent`` to ``current`` needs."""
    body = parent.child_by_field_name("body")
    condition = parent.child_by_field_name("condition")
    if parent.type in ("if_statement", "else_if_clause", "while_statement") and current == body:
        return [(condition, True, None)]
    if parent.type == "if_statement" and current.type in ("else_clause", "else_if_clause"):
        return [(condition, False, None)] + [
            (clause.child_by_field_name("condition"), False, None) for clause in parent.named_children
            if clause.type == "else_if_clause" and clause.start_byte < current.start_byte]
    if parent.type == "conditional_expression":
        if current == body:
            return [(condition, True, None)]
        if current == parent.child_by_field_name("alternative"):
            return [(condition, False, None)]
    elif parent.type == "binary_expression" and current == parent.child_by_field_name("right"):
        operator = _operator(parent)
        if operator in ("&&", "and", "||", "or"):
            return [(parent.child_by_field_name("left"), operator in ("&&", "and"), None)]
    elif parent.type == "switch_block":
        return case(parent, current)
    return []


def _after(project, f, statement, page, depth=0, seen=frozenset(), returns=True):
    """The conditions that are known after an earlier statement, as ``conditions`` gives them.

    ``returns``: ``return`` stops the page. It is False in an included file or a called function.
    """
    if statement.type == "if_statement":
        return [(f, *item) for item in guards(statement, returns)]
    if statement.type != "expression_statement" or depth >= MAX_GUARD_DEPTH:
        return []
    expression = _strip(statement.named_children[0])
    if expression.type in INCLUDES:
        path = included(project, f, expression, page)
        if path is None:
            return []
        key, target, body = path, project.files[path], project.files[path].root
    else:
        unit = _called(project, f, expression)
        if unit is None:
            return []
        declaration = project.values.unit_node(unit)
        key, target = unit, project.files[unit[0]]
        body = declaration.child_by_field_name("body") if declaration is not None else None
    if body is None or key in seen:
        return []
    return [item for child in body.named_children
            for item in _after(project, target, child, page, depth + 1, seen | {key}, False)]


def _strip(node):
    """The expression without parentheses and ``@``."""
    while node.type in ("parenthesized_expression", "error_suppression_expression") and node.named_children:
        node = node.named_children[0]
    return node


def included(project, f, node, page):
    """The one project file that an include reads, or None.

    A relative path is looked for next to the including file, then next to the page.
    """
    text = _path_text(project, f, _strip(node.named_children[0]))
    if not text:
        return None
    if text.startswith(ROOT):
        bases = ("",)
    elif text.startswith("/"):
        return None
    else:
        bases = (posixpath.dirname(f.path), posixpath.dirname(page))
    for base in bases:
        path = posixpath.normpath(posixpath.join(base, text.removeprefix(ROOT).lstrip("/")))
        if path in project.files:
            return path if project.files[path].valid else None
    return None


def _path_text(project, f, node, depth=0):
    """The text of an include path, or None. ``ROOT`` stands for the folder of the uploaded project."""
    if depth > MAX_VALUE_DEPTH:
        return None
    if node.type == "binary_expression" and _operator(node) == ".":
        parts = [_path_text(project, f, _strip(node.child_by_field_name(side)), depth + 1) for side in ("left", "right")]
        return None if None in parts else "".join(parts)
    text = _text(node)
    if node.type == "name":
        if text == "__FILE__":
            return ROOT + f.path
        if text == "__DIR__":
            return ROOT + posixpath.dirname(f.path)
        if text in ("DIRECTORY_SEPARATOR", "DS"):
            return "/"
    if _function(node) == "dirname":
        arguments = [_strip(_named(item)[-1]) for item in _named(node.child_by_field_name("arguments"))]
        path = _path_text(project, f, arguments[0], depth + 1) if arguments else None
        levels = _text(arguments[1]) if len(arguments) > 1 else "1"
        if path is None or not path.startswith(ROOT) or not levels.isdigit():
            return None
        path = path.removeprefix(ROOT)
        for _ in range(int(levels)):
            path = posixpath.dirname(path)
        return ROOT + path
    return project.string_value(f, node)


def _called(project, f, node):
    """The unit of the one project function that a call runs, or None."""
    units = set(_definitions(project, f, node))
    return units.pop() if len(units) == 1 else None


def _definitions(project, f, node):
    """The units of the project functions with the name that a call uses."""
    name = _function(node)
    if not name:
        return []
    namespace = f.namespace_at(node.start_byte)
    spelled = _text(node.child_by_field_name("function"))
    candidates = [name] if spelled.startswith("\\") or not namespace else ["%s\\%s" % (namespace, name), name]
    for candidate in candidates:
        units = project.functions.get(php_fold(candidate))
        if units:
            return units
    return []


def _included_files(project, path):
    """The file and all files that it includes. Read once per file."""
    if path not in project.included_files:
        found, pending = {path}, [path]
        while pending:
            f = project.files[pending.pop()]
            for node in _walk(f.root) if f.valid else ():
                target = included(project, f, node, path) if node.type in INCLUDES else None
                if target is not None and target not in found:
                    found.add(target)
                    pending.append(target)
        project.included_files[path] = found
    return project.included_files[path]


def stops(body, returns=True):
    """True when the last statement of a branch ends the page. ``returns``: ``return`` ends it too."""
    statements = _named(body) if body.type in ("compound_statement", "colon_block") else [body]
    if not statements:
        return False
    last = statements[-1]
    if last.type == "expression_statement" and last.named_children[0].type == "throw_expression":
        return True
    return _exits(last) or last.type == "throw_statement" or returns and last.type == "return_statement"


def guards(statement, returns=True):
    """The conditions that are false after an earlier ``if`` that stops the page."""
    if statement.type != "if_statement":
        return []
    branches = [statement, *(c for c in statement.named_children if c.type == "else_if_clause")]
    found = []
    for branch in branches:
        if not stops(branch.child_by_field_name("body"), returns):
            break
        found.append((branch.child_by_field_name("condition"), False, None))
    return found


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


# -- session ------------------------------------------------------------------

_UNKNOWN = object()  # a value that depends on data
_SCRIPT_REDIRECT = re.compile(r"\blocation(\.href)?\s*=|\blocation\.(replace|assign)\(")


def session_keys(project, conditions, guest=frozenset(), php7=False):
    """The ``$_SESSION`` keys that must be set for the code to run. Empty when it can run without a session.

    Each condition is evaluated with ``$_SESSION`` empty and each other value unknown. A condition needs a
    session when its result is then certainly not the wanted truth. A key in ``guest`` has an unknown value.
    ``php7``: use the comparison rule of PHP 7 (see ``_compare``).
    """
    needed = set()
    for f, condition, want, values in conditions:
        if b"_SESSION" not in f.data and b"(" not in condition.text:  # a called function can read the session
            continue
        value, keys = _value(project, f, condition, guest=guest, php7=php7)
        if value is _UNKNOWN or not keys:
            continue
        if values is None:
            holds = _truthy(value)
        else:
            cases = [_value(project, f, item, guest=guest, php7=php7)[0] for item in values]
            if any(item is _UNKNOWN for item in cases):
                continue
            holds = any(_compare(value, "==", item, php7) for item in cases)
        if holds != want:
            needed |= keys
    return sorted(needed)


def _never(project, conditions):
    """True when a condition is false for each visitor, for example ``PHP_SAPI === 'cli'``."""
    for f, condition, want, values in conditions:
        value, keys = _value(project, f, condition) if values is None else (_UNKNOWN, set())
        if value is not _UNKNOWN and not keys and _truthy(value) != want:
            return True
    return False


def guest_keys(project, php7=False):
    """The ``$_SESSION`` keys that a visitor gets without a login.

    Page code (not a function) gives such a key a value that is not an empty constant, and that code needs no
    session key, or only guest keys. A file that reads a password field of the request is a login, not a source.
    """
    writes = []  # (key, the conditions of the assignment)
    for f in project.files.values():
        if not f.valid or b"_SESSION" not in f.data:
            continue
        found, login = [], False
        stack = [(f.root, True)]
        while stack:
            node, page_code = stack.pop()
            page_code = page_code and node.type not in FUNCTION_NODES
            stack.extend((child, page_code) for child in node.named_children)
            login = login or reads_password(project, f, node)
            if page_code and node.type in WRITES:
                key = _session_read(project, f, node.child_by_field_name("left"))[1]
                if key is not None and not (node.type == "assignment_expression"
                                            and _empty_constant(project, f, node.child_by_field_name("right"))):
                    found.append((key, node))
        if not login:
            writes += [(key, needed) for key, needed in ((key, conditions(project, f, node)) for key, node in found)
                       if not _never(project, needed)]
    guest = set()
    while True:  # a page can set a key behind a guest key
        new = {key for key, needed in writes if key not in guest
               and not session_keys(project, needed, guest, php7)}
        if not new:
            return frozenset(guest)
        guest |= new


def reads_password(project, f, node):
    """True when the node reads a password field of the request."""
    if node.type == "subscript_expression":
        base = node
        while base.type == "subscript_expression":
            base = base.children[0]
        children = node.children
        index = children[2] if len(children) > 3 and children[2].is_named else None
        if _text(base) not in ("$_POST", "$_GET", "$_REQUEST"):
            return False
    elif _function(node) == "filter_input":
        arguments = _named(node.child_by_field_name("arguments"))
        index = _named(arguments[1])[-1] if len(arguments) > 1 else None
    else:
        return False
    name = project.string_value(f, index)
    return name is not None and PASSWORD_FIELD.search(name) is not None


def _empty_constant(project, f, node):
    """``''``, ``null``, ``0``, ``false`` or an empty array."""
    node = _strip(node)
    if node.type == "array_creation_expression":
        return not _named(node)
    if node.type in ("string", "encapsed_string"):
        return project.string_value(f, node) == ""
    return node.type == "null" or _text(node).lower() in ("0", "false")


def session_regions(project, f, scope, page, guest=frozenset()):
    """([(first node, last node, keys)] of the code in ``scope`` that runs only with a session, and the
    files that the other code of the scope includes). A key in ``guest`` needs no login."""
    found, includes = [], []
    stack = [scope]
    while stack:
        node = stack.pop()
        block = node.type in BLOCKS
        before, run = set(), None
        for child in node.named_children:
            if child.type in DECLARATIONS:
                run = None
                continue
            keys = before | set(session_keys(project, [(f, *item) for item in _edge(node, child)], guest))
            if not keys:
                run = None
                stack.append(child)
                if child.type in INCLUDES:
                    path = included(project, f, child, page)
                    if path is not None:
                        includes.append(path)
            elif run is not None and run[2] == keys:
                run[1] = child
            else:
                run = [child, child, keys]
                found.append(run)
            if block:
                before |= set(session_keys(project, _after(project, f, child, page), guest))
    return found, includes


def php8_open_checks(project):
    """{page path: [(file, condition node, keys)]} of the login checks that stop nobody on PHP 8.

    Such a check compares 0 with an empty string, for example ``strlen($_SESSION['id']) == ""``. PHP 7 says that
    they are equal and PHP 8 says that they are not. The check can be in an included file or a called function.
    A check that only selects what a page shows is not listed, and neither is one with a working check behind it.
    """
    files = [f for f in project.files.values() if f.valid]
    if not any(b"_SESSION" in f.data for f in files):
        return {}
    guest = guest_keys(project, php7=True)  # a page behind such a check does not make its keys guest keys
    broken = {}
    for f in files:
        for node in _walk(f.root) if b"_SESSION" in f.data else ():
            if node.type not in ("if_statement", "else_if_clause"):
                continue
            condition = node.child_by_field_name("condition")
            for want in (True, False):
                needs = [(f, condition, want, None)]
                keys = session_keys(project, needs, guest, php7=True)
                if keys and not session_keys(project, needs, guest) and _turns_away(node, want):
                    broken[f.path, condition.start_byte, want] = keys
    pages = {}
    for f in files if broken else ():
        found = {}  # the outermost code behind a check decides
        for node in _walk(f.root, FUNCTION_NODES | DECLARATIONS):
            if node.type in BLOCKS and _named(node):
                node = _named(node)[-1]
            elif node.parent is None or node.parent.type not in ("if_statement", "else_if_clause", "else_clause") \
                    or node != node.parent.child_by_field_name("body"):
                continue
            known = conditions(project, f, node)
            checks = [(g, condition, broken[g.path, condition.start_byte, want]) for g, condition, want, _ in known
                      if (g.path, condition.start_byte, want) in broken]
            if checks:
                stopped = session_keys(project, known, guest)
                for check in checks:
                    found.setdefault((check[0].path, check[1].start_byte), None if stopped else check)
        if any(found.values()):
            pages[f.path] = [check for check in found.values() if check]
    return pages


def url_open_checks(project):
    """[(file, condition node, keys)] of the login checks that a visitor can skip with the URL.

    Such a check has an exception for some pages, for example
    ``!$_SESSION['id'] && strpos($_SERVER['PHP_SELF'], 'index.php') === false``. PHP_SELF contains the text that
    follows the file name in the URL, so ``page.php/index.php`` runs ``page.php`` and meets the exception.
    """
    guest = guest_keys(project)
    found = []
    for f in project.files.values():
        for node in _walk(f.root) if f.valid and b"_SESSION" in f.data and URL_TEXT.search(f.data) else ():
            if node.type not in ("if_statement", "else_if_clause") or not _turns_away(node, False):
                continue
            condition = node.child_by_field_name("condition")
            parts, stack = [], [condition]
            while stack:
                part = _strip(stack.pop())
                if part.type == "binary_expression" and _operator(part) in ("&&", "and"):
                    stack += [part.child_by_field_name("left"), part.child_by_field_name("right")]
                else:
                    parts.append((part, *_value(project, f, part, guest=guest)))
            keys = set().union(*(keys for _, value, keys in parts if value is not _UNKNOWN))
            if keys and all(value is _UNKNOWN or _truthy(value) for _, value, _ in parts) \
                    and any(value is _UNKNOWN and URL_TEXT.search(part.text) for part, value, _ in parts):
                found.append((f, condition, sorted(keys)))
    return found


def redirect_open_checks(project):
    """[(file, condition node, keys)] of the login checks that send a redirect and do not stop the code behind them.

    ``header('Location: ...')`` does not end a PHP page. Without ``exit``, a visitor gets the code after the check.
    """
    guest = guest_keys(project)
    found = []
    for f in project.files.values():
        for node in _walk(f.root) if f.valid and b"_SESSION" in f.data else ():
            if node.type != "if_statement" or any(c.type in ("else_clause", "else_if_clause") for c in node.named_children):
                continue
            body, condition = node.child_by_field_name("body"), node.child_by_field_name("condition")
            keys = session_keys(project, [(f, condition, False, None)], guest)
            if keys and any(_function(n) == "header" and LOCATION.search(n.text) for n in _walk(body)) \
                    and not any(_exits(n) or n.type in ("return_statement", "throw_expression") for n in _walk(body)) \
                    and (_runs_after(node) or _in_function(node)):
                found.append((f, condition, keys))
    return found


def _in_function(node):
    while node is not None and node.type not in FUNCTION_NODES:
        node = node.parent
    return node is not None


def _runs_after(node):
    """True when page code follows a statement."""
    sibling = node.next_named_sibling
    while sibling is not None and sibling.type in ("comment", "text_interpolation", "php_tag"):
        sibling = sibling.next_named_sibling
    return sibling is not None


def _walk(root, skip=frozenset()):
    """The nodes below ``root`` in source order, without the nodes of the types in ``skip``."""
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(child for child in reversed(node.named_children) if child.type not in skip)


def _turns_away(branch, want):
    """True when the code for a condition that is not ``want`` stops the page or sends the browser to another page."""
    if want:
        statement = branch if branch.type == "if_statement" else branch.parent
        others = [c for c in statement.named_children if c.type in ("else_clause", "else_if_clause")
                  and c.start_byte > branch.start_byte]
    else:
        others = [branch]
    bodies = [body for body in (c.child_by_field_name("body") for c in others) if body is not None]
    return any(stops(body) or _SCRIPT_REDIRECT.search(_text(body)) or any(_function(n) == "header" for n in _walk(body))
               for body in bodies)


def _last_writes(project, f, scope):
    """{variable name: its assignments and ``foreach`` loops in the scope, in source order}. Read once per scope."""
    key = f.path, scope.start_byte, scope.end_byte
    writes = project.scope_writes.get(key)
    if writes is None:
        writes = project.scope_writes[key] = {}
        stack = [scope]
        while stack:
            current = stack.pop()
            names = ()
            if current.type == "foreach_statement":
                names = {name for c in _named(current)[1:2] for name in re.findall(r"\$\w+", _text(c))}
            elif current.type in WRITES:
                left = current.child_by_field_name("left")
                while left is not None and left.type == "subscript_expression":
                    left = left.children[0]
                names = (_text(left).lstrip("&"),) if left is not None else ()
            for name in names:
                writes.setdefault(name, []).append(current)
            stack.extend(c for c in reversed(current.named_children) if c.type not in FUNCTION_NODES)
    return writes


def _value_node(project, f, node):
    """For a variable, the right side of its last assignment when that one always runs. Else the node."""
    while True:
        node = _strip(node)
        if node.type != "variable_name" or _text(node).startswith("$_"):
            return node
        scope = node
        while scope.parent is not None and scope.type not in FUNCTION_NODES:
            scope = scope.parent
        last = next((write for write in reversed(_last_writes(project, f, scope).get(_text(node), ()))
                     if write.end_byte <= node.start_byte), None)
        if last is None or last.type != "assignment_expression" or not _always_before(last, node):
            return node
        node = last.child_by_field_name("right")


def _always_before(write, node):
    """True when the statement of the assignment is in a block around ``node``, so that it runs first."""
    statement = write.parent
    block = statement.parent if statement.type == "expression_statement" else None
    return block is not None and block.start_byte <= node.start_byte and node.end_byte <= block.end_byte


def _session_read(project, f, node):
    """(True when the node reads a ``$_SESSION`` item, its first key or None when data decides it)."""
    index = None
    while node.type == "subscript_expression":
        children = node.children
        index = children[2] if len(children) > 3 and children[2].is_named else None
        node = children[0]
    if index is None or _text(node) != "$_SESSION":
        return False, None
    value = _value(project, f, index)[0]
    return True, str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else None


def _sets_session_key(project, f, node, key):
    """True when the file always gives the session key a value before ``node``."""
    stack = [f.root]
    while stack:
        current = stack.pop()
        if current.start_byte >= node.start_byte:
            continue
        stack.extend(current.named_children)
        if current.type not in WRITES or current.end_byte > node.start_byte or not _always_before(current, node):
            continue
        left = current.child_by_field_name("left")
        if _text(left) == "$_SESSION" or _session_read(project, f, left) == (True, key):
            return True
    return False


def _value(project, f, node, depth=0, guest=frozenset(), php7=False):
    """(PHP value or ``_UNKNOWN``, the session keys that decide it), with ``$_SESSION`` empty.

    A key in ``guest`` has an unknown value. ``php7``: use the comparison rule of PHP 7.
    """
    unknown = _UNKNOWN, set()
    if depth > MAX_VALUE_DEPTH:
        return unknown
    node = _value_node(project, f, node)
    value = lambda item, file=f: _value(project, file, item, depth + 1, guest, php7)
    kind = node.type
    if kind in ("string", "encapsed_string"):
        text = project.string_value(f, node)
        return unknown if text is None else (text, set())
    if kind in ("integer", "float"):
        number = _number(_text(node).replace("_", ""))
        return unknown if number is None else (number, set())
    if kind == "boolean":
        return _text(node).lower() == "true", set()
    if kind == "null":
        return None, set()
    if _text(node) in ("PHP_SAPI", "php_sapi_name()"):
        return "apache2handler", set()  # a visitor never runs a page on the command line
    if kind == "subscript_expression":
        read, key = _session_read(project, f, node)
        if not read or key is None or key in guest or _sets_session_key(project, f, node, key):
            return unknown
        return None, {key}
    if kind == "assignment_expression":
        return value(node.child_by_field_name("right"))
    if kind == "unary_op_expression" and _text(node).startswith("!"):
        inner, keys = value(node.named_children[-1])
        return unknown if inner is _UNKNOWN else (not _truthy(inner), keys)
    if kind == "cast_expression":
        inner, keys = value(node.child_by_field_name("value"))
        cast = {"int": "intval", "bool": "boolval", "string": "strval"}.get(
            _text(node.child_by_field_name("type")).lower())
        return unknown if inner is _UNKNOWN or cast is None else (_apply((cast,), inner), keys)
    if kind == "binary_expression":
        operator = {"and": "&&", "or": "||", "<>": "!="}.get(_operator(node), _operator(node))
        left, left_keys = value(node.child_by_field_name("left"))
        right, right_keys = value(node.child_by_field_name("right"))
        if operator == "??":
            if left is None:
                return right, left_keys | right_keys
            return left, left_keys
        if operator in ("&&", "||"):
            # One side with this truth decides the result.
            decides = operator == "||"
            sides = [keys for side, keys in ((left, left_keys), (right, right_keys))
                     if side is not _UNKNOWN and _truthy(side) == decides]
            if sides:
                return decides, set().union(*sides)
            if left is _UNKNOWN or right is _UNKNOWN:
                return unknown
            return not decides, left_keys | right_keys
        if left is _UNKNOWN or right is _UNKNOWN or operator not in ("==", "!=", "===", "!==", "<", ">", "<=", ">="):
            return unknown
        return _compare(left, operator, right, php7), left_keys | right_keys
    name = _function(node)
    if name in ("isset", "empty", "array_key_exists", "strlen", "trim", "intval", "strtolower", "strtoupper",
                "count", "sizeof", "boolval", "strval"):
        arguments = [_named(item)[-1] for item in _named(node.child_by_field_name("arguments"))]
        if name == "isset":
            # isset() is False when one argument is not set.
            unset = [keys for found, keys in map(value, arguments) if found is None and keys]
            return (False, set().union(*unset)) if unset else unknown
        if name == "array_key_exists":
            if len(arguments) != 2 or _text(arguments[1]) != "$_SESSION":
                return unknown
            key = value(arguments[0])[0]
            if not isinstance(key, str) or key in guest or _sets_session_key(project, f, node, key):
                return unknown
            return False, {key}
        if not arguments:
            return unknown
        inner, keys = value(arguments[0])
        if inner is _UNKNOWN:
            return unknown
        if name == "empty":
            return not _truthy(inner), keys
        if name in ("count", "sizeof"):
            # count(null) is a fatal error on PHP 8, so such a check does not open there: no PHP 7 value.
            return (0, keys) if inner is None and not php7 else unknown
        return _apply((name,), inner), keys
    # Two files can each define the function, for example one for phones. The file that is included defines it. When
    # that is not known, the definitions must agree.
    results, units = [], _definitions(project, f, node) if name else []
    if len(units) > 1:
        units = [unit for unit in units if unit[0] in _included_files(project, f.path)] or units
    for unit in units:
        key = unit, frozenset(guest), php7
        if key not in project.returned:
            project.returned[key] = unknown  # for a function that calls itself
            project.returned[key] = _returned(project, unit, value)
        results.append(project.returned[key])
    if not results or any(found != results[0][0] or type(found) is not type(results[0][0]) for found, _ in results):
        return unknown
    return results[0][0], set.intersection(*(keys for _, keys in results))


def _returned(project, unit, value):
    """What a project function returns when it only reads values, for example ``return isset($_SESSION['id']);``."""
    declaration = project.values.unit_node(unit)
    body = declaration.child_by_field_name("body") if declaration is not None else None
    f = project.files[unit[0]]
    statements, decided = _named(body) if body is not None else [], set()
    while statements:
        statement = statements.pop(0)
        if statement.type == "return_statement" and statement.named_children:
            found, keys = value(statement.named_children[0], f)
            return (found, keys | decided) if found is not _UNKNOWN else (_UNKNOWN, set())
        if statement.type == "if_statement":
            found, keys = value(statement.child_by_field_name("condition"), f)
            others = [item for item in statement.named_children if item.type in ("else_clause", "else_if_clause")]
            if found is _UNKNOWN or any(item.type == "else_if_clause" for item in others):
                break
            decided |= keys
            branch = statement if _truthy(found) else others[0] if others else None
            branch = branch.child_by_field_name("body") if branch is not None else None
            if branch is not None:
                statements = (_named(branch) if branch.type == "compound_statement" else [branch]) + statements
        elif statement.type != "global_declaration" and not (
                statement.type == "expression_statement" and _function(_strip(statement.named_children[0])) == "session_start"):
            break
    return _UNKNOWN, set()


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


def _compare(left, operator, right, php7=False):
    """The result on PHP 8. ``php7``: a number and an empty string compare as numbers, so ``0 == ""`` is true."""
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
    elif php7 and (left == "" and isinstance(right, (int, float)) or right == "" and isinstance(left, (int, float))):
        a, b = _number(left) or 0, _number(right) or 0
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
        elif name == "boolval":
            value = _truthy(value)
        else:
            value = _string(value)
            if name == "trim":
                value = value.strip(" \t\n\r\0\x0b")
            elif name == "strtolower":
                value = value.lower()
            elif name == "strtoupper":
                value = value.upper()
    return value
