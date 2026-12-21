"""Protected post content returned by unauthenticated WordPress handlers.

WordPress keeps password-protected posts in the same tables as public posts. The
template tags (``get_the_content``, ``get_the_excerpt``) hide their content until
``post_password_required()`` is satisfied, but direct reads do not: a ``$wpdb``
query selecting or matching ``post_content``, ``get_post_field('post_content')``
or a ``->post_content`` property. This pass follows each unauthenticated entry
(``wp_ajax_nopriv_*``, ``admin_post_nopriv_*``, public REST routes) through an
extended project call graph and reports a direct content read when no
password-protection check is found on that call tree.

A password filter that only runs under a condition (``if (!$args['has_password'])``)
is reported with the condition, and with its default when every value of the
condition traces to literal defaults in the project (an option table such as
``'post_password_protected' => 1``). Pure static analysis: nothing is executed.
"""

from __future__ import annotations

from collections import deque

from tree_sitter import Node

from codevisor.analysis.entry_points import (_chain, _fold, _registration_label, _reachability, _scope_of, _split_method,
                          _stable_id, _entry_label, _project_for, priority_score)
from codevisor.analysis.hook_values import FUNCTION_NODES, _loose_equal, _named, _strip, _truthy

RULE_CLASS = "protected_content_exposure"
CWE = "CWE-862"
PUBLIC_KINDS = frozenset({"wp_ajax_nopriv", "admin_post_nopriv", "rest_route"})
MAX_CONTENT_HOPS = 6
MAX_CONTENT_UNITS = 400
MAX_DEFAULT_DEPTH = 4
MAX_KEY_SITES = 24
WPDB_READS = frozenset({"get_results", "get_row", "get_col", "get_var"})
PASSWORD_CHECKS = frozenset({"post_password_required"})
QUERY_FUNCTIONS = frozenset({"get_posts", "query_posts", "get_pages"})
SINK_ORDER = {"query": 0, "field": 1, "property": 2}
CONDITION_NODES = frozenset({"if_statement", "else_clause", "else_if_clause", "conditional_expression",
                             "switch_statement", "match_expression"})

LIMITATIONS = [
    "Protected post content: direct reads are $wpdb get_results/get_row/get_col/get_var in a function whose "
    "strings mention post_content, get_post_field('post_content') and ->post_content; template tags that "
    "check passwords themselves are not reads.",
    "Protected post content: the call tree follows constructors, typed locals ($x = new C), parent and "
    "subclass methods up to 6 hops; whether the content reaches the response is not modelled.",
    "Protected post content: a post_password_required() call, a ->post_password check, an unconditional "
    "post_password SQL filter or a literal has_password => false query argument anywhere on that tree "
    "suppresses the finding; ordering between check and read is not modelled.",
    "Protected post content: a conditional password filter is evaluated from literal defaults only; options "
    "saved on a site can differ from the defaults in the code.",
]


class _Graph:
    """Project call graph extended with constructors, typed locals and class hierarchy."""

    def __init__(self, project):
        self.project = project
        self.values = project.values
        self._edges: dict = {}
        self._sites: dict = {}

    def unit_node(self, unit) -> Node | None:
        return self.values.unit_node(unit) if unit[1] else None

    def _method(self, cls: str, method: str, *, overrides: bool):
        """Units for ``cls::method``: the nearest definition in the lineage, plus subclass overrides."""
        found = []
        for entry in self.values._lineage(cls):
            units = self.project.methods.get(_fold(f"{self.values._entry_name(entry)}::{method}"))
            if units:
                found.append(units[0])
                break
        if overrides:
            for entry in self.values._subclasses(cls):
                units = self.project.methods.get(_fold(f"{self.values._entry_name(entry)}::{method}"))
                if units and units[0] not in found:
                    found.append(units[0])
        return found

    def _class_name(self, f, node: Node) -> str | None:
        text = f.text(node)
        folded = text.lower()
        cls = f.class_at(node)
        if folded in {"self", "static"}:
            return cls or None
        if folded == "parent":
            entry = self.values._class(cls) if cls else None
            return entry[2] if entry and entry[2] else None
        for candidate in self.project.class_candidates(text, f.namespace_at(node.start_byte)):
            if self.values._class(candidate) is not None:
                return self.values._qualified(candidate)
        return None

    def edges(self, unit) -> list[tuple]:
        """``[(target unit, span, spelling)]`` for ``unit``."""
        cached = self._edges.get(unit)
        if cached is not None:
            return cached
        f = self.project.files[unit[0]]
        found = {}
        sites = self._sites.setdefault(unit, {})
        for target, call in self.project.callees(unit):
            found.setdefault(target, (call.span, call.spelling))
            sites.setdefault(target, []).append(call.span)
        node = self.unit_node(unit)
        if node is not None:
            typed = {}
            for current in _body_nodes(node):
                if current.type == "object_creation_expression":
                    names = [c for c in current.named_children if c.type in {"name", "qualified_name"}]
                    cls = self._class_name(f, names[0]) if names else None
                    if cls is None:
                        continue
                    parent = current.parent
                    if parent is not None and parent.type == "assignment_expression":
                        left = parent.child_by_field_name("left")
                        if left is not None and left.type == "variable_name":
                            typed[f.text(left)] = cls
                    for target in self._method(cls, "__construct", overrides=False):
                        found.setdefault(target, (_span(current), f"new {f.text(names[0])}"))
                        sites.setdefault(target, []).append(_span(current))
                elif current.type in {"member_call_expression", "scoped_call_expression"}:
                    name = current.child_by_field_name("name")
                    receiver = current.child_by_field_name("object") or current.child_by_field_name("scope")
                    if name is None or receiver is None or name.type != "name":
                        continue
                    method = f.text(name)
                    text = f.text(receiver)
                    folded = text.lower()
                    if folded in {"$this", "self", "static"}:
                        cls, overrides = f.class_at(current), True
                    elif folded == "parent":
                        cls, overrides = self._class_name(f, receiver), False
                    elif receiver.type == "variable_name" and text in typed:
                        cls, overrides = typed[text], True
                    else:
                        continue
                    if not cls:
                        continue
                    spelling = f.data[receiver.start_byte:name.end_byte].decode("utf-8", "replace")
                    for target in self._method(cls, method, overrides=overrides):
                        found.setdefault(target, (_span(current), spelling))
                        sites.setdefault(target, []).append(_span(current))
        result = [(target, span, spelling) for target, (span, spelling) in found.items() if target != unit]
        result.sort(key=lambda item: (item[1]["start_byte"], item[0]))
        self._edges[unit] = result
        return result

    def call_sites(self, unit, target) -> list[dict]:
        """Every call span in ``unit`` that targets ``target``."""
        self.edges(unit)
        return list(self._sites.get(unit, {}).get(target, ()))

    def reach(self, unit) -> dict:
        """unit -> (hops, parent unit, (span, spelling) from the parent)."""
        seen = {unit: (0, None, None)}
        queue = deque([unit])
        while queue and len(seen) < MAX_CONTENT_UNITS:
            current = queue.popleft()
            hops = seen[current][0]
            if hops >= MAX_CONTENT_HOPS:
                continue
            for target, span, spelling in self.edges(current):
                if target not in seen and len(seen) < MAX_CONTENT_UNITS:
                    seen[target] = (hops + 1, current, (span, spelling))
                    queue.append(target)
        return seen


def _span(node: Node) -> dict:
    return {"start_byte": node.start_byte, "end_byte": node.end_byte,
            "start_line": node.start_point.row + 1, "end_line": node.end_point.row + 1}


def _body_nodes(root: Node):
    """Descendants of a function node, not entering nested functions or classes."""
    stack = list(reversed(root.named_children))
    while stack:
        node = stack.pop()
        yield node
        if node.type in FUNCTION_NODES or node.type in {"class_declaration", "anonymous_class"}:
            continue
        stack.extend(reversed(node.named_children))


def _string_text(f, node: Node) -> str | None:
    if node.type in {"string", "encapsed_string", "nowdoc", "heredoc"}:
        return f.text(node)
    return None


def _is_write(node: Node) -> bool:
    parent = node.parent
    if parent is None:
        return False
    if parent.type in {"assignment_expression", "augmented_assignment_expression",
                       "reference_assignment_expression"}:
        left = parent.child_by_field_name("left")
        return left is not None and left.start_byte == node.start_byte and left.end_byte == node.end_byte
    return parent.type in {"unset_statement", "property_element"}


def _guard_of(node: Node, stop: Node) -> tuple[Node, bool] | None:
    """The nearest condition controlling ``node`` inside ``stop``: ``(condition, applies_when_true)``."""
    child, current = node, node.parent
    while current is not None and current is not stop and current.type not in FUNCTION_NODES:
        if current.type == "if_statement":
            condition = current.child_by_field_name("condition")
            body = current.child_by_field_name("body")
            if body is not None and body.start_byte <= child.start_byte and child.end_byte <= body.end_byte:
                return condition, True
            if condition is not None and child.start_byte >= condition.end_byte:
                return condition, False
        if current.type in CONDITION_NODES - {"if_statement", "else_clause", "else_if_clause"}:
            return current, True
        child, current = current, current.parent
    return None


class _Unit:
    """Content reads and password protections found in one function."""

    def __init__(self, project, unit, node: Node):
        f = project.files[unit[0]]
        self.sinks: list[tuple[str, Node, str]] = []
        self.checks: list[tuple[Node, str]] = []
        self.filters: list[tuple[Node, tuple | None]] = []
        reads, mentions = [], False
        for current in _body_nodes(node):
            kind = current.type
            text = _string_text(f, current)
            if text is not None:
                lowered = text.lower()
                if "post_content" in lowered:
                    mentions = True
                if "post_password" in lowered and _filters_password(lowered):
                    self.filters.append((current, _guard_of(current, node)))
                continue
            if kind == "function_call_expression":
                function = current.child_by_field_name("function")
                name = _fold(f.text(function)).rsplit("\\", 1)[-1] if function is not None else ""
                if name in PASSWORD_CHECKS:
                    self.checks.append((current, f"{f.text(function)}()"))
                elif name == "get_post_field":
                    first = _first_argument(current)
                    if first is not None and project.string_value(f, first) == "post_content":
                        self.sinks.append(("field", current, "get_post_field('post_content', …)"))
                elif name in QUERY_FUNCTIONS:
                    self._query_argument(f, project, current, name)
            elif kind == "object_creation_expression":
                names = [c for c in current.named_children if c.type in {"name", "qualified_name"}]
                if names and _fold(f.text(names[0])).rsplit("\\", 1)[-1] == "wp_query":
                    self._query_argument(f, project, current, "new WP_Query")
            elif kind in {"member_call_expression", "nullsafe_member_call_expression"}:
                receiver = current.child_by_field_name("object")
                name = current.child_by_field_name("name")
                if receiver is not None and name is not None and f.text(name).lower() in WPDB_READS \
                        and _fold(f.text(receiver)).endswith("wpdb"):
                    reads.append(current)
            elif kind in {"member_access_expression", "nullsafe_member_access_expression"}:
                name = current.child_by_field_name("name")
                field = f.text(name).lower() if name is not None else ""
                if field == "post_content" and not _is_write(current):
                    self.sinks.append(("property", current, f.text(current)))
                elif field == "post_password" and not _is_write(current):
                    self.checks.append((current, f.text(current)))
        if mentions:
            for read in reads:
                receiver = read.child_by_field_name("object")
                name = read.child_by_field_name("name")
                label = f"{f.text(receiver)}->{f.text(name)}(…)"
                self.sinks.append(("query", read, label))

    def _query_argument(self, f, project, call: Node, label: str) -> None:
        """A literal ``'has_password' => false`` passed straight to a post query is a protection."""
        arguments = call.child_by_field_name("arguments")
        if arguments is None:
            for child in call.named_children:
                if child.type == "arguments":
                    arguments = child
        if arguments is None:
            return
        for argument in arguments.named_children:
            value = _strip(argument.named_children[0]) if argument.named_children else None
            if value is None or value.type != "array_creation_expression":
                continue
            for element in value.named_children:
                parts = _named(element)
                if element.type != "array_element_initializer" or len(parts) != 2:
                    continue
                if project.string_value(f, parts[0]) == "has_password" and f.text(parts[1]).lower() == "false":
                    self.checks.append((element, f"{label}(['has_password' => false])"))


def _filters_password(lowered: str) -> bool:
    """A SQL fragment restricting post_password, as opposed to selecting it."""
    compact = "".join(lowered.split())
    return any(token in compact for token in ("post_password=''", 'post_password=""', "post_password!=''",
                                              "post_password<>''", "post_password=%s", "post_passwordis",
                                              "post_password=\\'\\'"))


def _first_argument(call: Node) -> Node | None:
    arguments = call.child_by_field_name("arguments")
    if arguments is None:
        return None
    for argument in arguments.named_children:
        if argument.type == "argument" and argument.named_children:
            return argument.named_children[-1]
    return None


class _Defaults:
    """Literal defaults for array keys, used to decide a conditional password filter."""

    def __init__(self, project, graph=None):
        self.project = project
        self.graph = graph
        self._sites = None

    def sites(self) -> dict:
        """key -> {"assign": [(f, right node)], "pair": [(f, value node)]}."""
        if self._sites is not None:
            return self._sites
        table: dict = {}
        for f in self.project.files.values():
            if not f.valid:
                continue
            stack = [f.root]
            while stack:
                node = stack.pop()
                if node.type == "assignment_expression":
                    left = node.child_by_field_name("left")
                    right = node.child_by_field_name("right")
                    key = self._key(f, left) if left is not None and left.type == "subscript_expression" else None
                    if key is not None and right is not None:
                        table.setdefault(key, {"assign": [], "pair": []})["assign"].append((f, right))
                elif node.type == "array_element_initializer":
                    parts = _named(node)
                    if len(parts) == 2:
                        key = self.project.string_value(f, parts[0])
                        if key:
                            table.setdefault(key, {"assign": [], "pair": []})["pair"].append((f, parts[1]))
                stack.extend(node.named_children)
        self._sites = table
        return table

    def _key(self, f, node: Node) -> str | None:
        parts = _named(node)
        if len(parts) != 2:
            return None
        index = parts[1]
        if index.type in {"index_expression"} and index.named_children:
            index = index.named_children[0]
        return self.project.string_value(f, index)

    def value(self, f, node: Node, depth: int = 0) -> tuple:
        """``(value, evidence)`` where evidence is ``[(path, span, text)]``; raises LookupError when unknown."""
        if depth > MAX_DEFAULT_DEPTH:
            raise LookupError
        node = _strip(node)
        kind = node.type
        if kind in {"string", "encapsed_string"}:
            value = self.project.string_value(f, node)
            if value is None:
                raise LookupError
            return value, []
        if kind == "integer":
            try:
                return int(f.text(node).replace("_", ""), 0), []
            except ValueError:
                raise LookupError from None
        if kind == "boolean":
            return f.text(node).lower() == "true", []
        if kind == "null":
            return None, []
        if kind == "unary_op_expression" and f.text(node)[:1] == "!" and node.named_children:
            value, evidence = self.value(f, node.named_children[-1], depth + 1)
            return not _truthy(value), evidence
        if kind == "function_call_expression":
            function = node.child_by_field_name("function")
            first = _first_argument(node)
            if function is not None and first is not None and _fold(f.text(function)) == "empty":
                value, evidence = self.value(f, first, depth + 1)
                return not _truthy(value), evidence
            raise LookupError
        if kind == "binary_expression":
            operator = node.child_by_field_name("operator")
            symbol = f.text(operator) if operator is not None else ""
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if symbol not in {"==", "!=", "<>", "===", "!=="} or left is None or right is None:
                raise LookupError
            a, ea = self.value(f, left, depth + 1)
            b, eb = self.value(f, right, depth + 1)
            if symbol in {"===", "!=="}:
                same = type(a) is type(b) and a == b
            else:
                same = _loose_equal(a, b)
            return (same if symbol in {"==", "==="} else not same), ea + eb
        if kind == "subscript_expression":
            key = self._key(f, node)
            if key is None:
                raise LookupError
            return self.key(key, depth + 1)
        if kind in {"member_call_expression", "scoped_call_expression"}:
            key, cls = self._getter_key(f, node)
            if key is None:
                raise LookupError
            return self.key(key, depth + 1, cls)
        raise LookupError

    def _getter_key(self, f, node: Node) -> tuple:
        """``$this->get('k')`` -> ('k', class) when the method returns an array element indexed by its parameter."""
        if self.graph is None:
            return None, None
        name = node.child_by_field_name("name")
        receiver = node.child_by_field_name("object") or node.child_by_field_name("scope")
        arguments = node.child_by_field_name("arguments")
        if name is None or receiver is None or arguments is None or f.text(receiver).lower() not in {
                "$this", "self", "static"}:
            return None, None
        values = [a for a in arguments.named_children if a.type == "argument"]
        if len(values) != 1 or not values[0].named_children:
            return None, None
        key = self.project.string_value(f, values[0].named_children[-1])
        cls = f.class_at(node)
        if not key or not cls:
            return None, None
        for target in self.graph._method(cls, f.text(name), overrides=False):
            body = self.graph.unit_node(target)
            if body is not None and _returns_indexed_parameter(self.project.files[target[0]], body):
                return key, cls
        return None, None

    def key(self, key: str, depth: int, cls: str | None = None) -> tuple:
        sites = self.sites().get(key)
        if not sites:
            raise LookupError
        if cls:
            # A getter on $this reads its own class's table first; same-named keys elsewhere are unrelated.
            local = {kind: [(f, n) for f, n in items if f.class_at(n) == cls] for kind, items in sites.items()}
            if local["assign"] or local["pair"]:
                sites = local
        assigned = sites["assign"][:MAX_KEY_SITES]
        computed = [(f, node) for f, node in assigned if _strip(node).type not in
                    {"string", "integer", "boolean", "null", "encapsed_string"}]
        candidates = computed or [*assigned, *sites["pair"]][:MAX_KEY_SITES]
        results = []
        for f, node in candidates:
            value, evidence = self.value(f, node, depth)
            site = node.parent if node.parent is not None else node
            results.append((value, [(f.path, _span(site), _clip(f.text(site))), *evidence]))
        first = results[0][0]
        if any(not _loose_equal(value, first) or _truthy(value) != _truthy(first) for value, _ in results):
            raise LookupError
        evidence = []
        for _, items in results:
            for item in items:
                if item not in evidence:
                    evidence.append(item)
        return first, evidence


def _returns_indexed_parameter(f, function: Node) -> bool:
    parameters = function.child_by_field_name("parameters")
    first = next((p for p in (parameters.named_children if parameters is not None else ())
                  if p.type == "simple_parameter"), None)
    variable = first.child_by_field_name("name") if first is not None else None
    if variable is None:
        return False
    wanted = f.text(variable)
    for current in _body_nodes(function):
        if current.type != "return_statement" or not current.named_children:
            continue
        value = _strip(current.named_children[0])
        parts = _named(value) if value.type == "subscript_expression" else []
        if len(parts) == 2:
            index = parts[1]
            if index.type == "index_expression" and index.named_children:
                index = index.named_children[0]
            if f.text(index) == wanted:
                return True
    return False


def _node_at(root: Node, span: dict) -> Node | None:
    """The deepest node inside ``root`` that contains ``span``."""
    if not (root.start_byte <= span["start_byte"] and span["end_byte"] <= root.end_byte):
        return None
    current = root
    while True:
        child = next((c for c in current.children
                      if c.start_byte <= span["start_byte"] and span["end_byte"] <= c.end_byte), None)
        if child is None:
            return current
        current = child


def _path_default(project, graph, defaults, reach, unit, node):
    """``(state, steps)`` for conditions on the calls leading to the read: disabled / enabled / unknown / none."""
    def judge(owner, site):
        """``(state, steps)`` for one site: enabled (no guard or taken), disabled, or unknown."""
        body = graph.unit_node(owner)
        guard = _guard_of(site, body) if body is not None and site is not None else None
        if guard is None:
            return "enabled", []
        condition, when_true = guard
        f = project.files[owner[0]]
        try:
            value, evidence = defaults.value(f, condition)
        except LookupError:
            return "unknown", []
        taken = _truthy(value) == when_true
        text = _clip(f.text(_strip(condition)))
        found = [{"path": f.path, "span": _span(site),
                  "reason": f"Reached only when {text} {'holds' if when_true else 'fails'}; "
                            f"by default it is {'reached' if taken else 'not reached'}"}]
        found += [{"path": path, "span": span, "reason": f"Default from {item}"} for path, span, item in evidence]
        return ("enabled" if taken else "disabled"), found

    # A step is off by default only when every call to the next function is guarded off; any other caller
    # reached from the handler, or one unguarded call site, keeps the read reachable.
    states, steps = [], []
    for parent, _, child in _chain(reach, unit):
        callers = [other for other in reach if other != parent and graph.call_sites(other, child)]
        body = graph.unit_node(parent)
        results = [judge(parent, _node_at(body, span) if body is not None else None)
                   for span in graph.call_sites(parent, child)]
        if callers or not results:
            states.append("unknown" if callers else "enabled")
            continue
        kinds = {state for state, _ in results}
        if kinds == {"disabled"}:
            states.append("disabled")
            for _, found in results:
                steps.extend(item for item in found if item not in steps)
        else:
            states.append("enabled" if "enabled" in kinds else "unknown")
    state, found = judge(unit, node)
    states.append(state)
    if state == "disabled":
        steps.extend(found)
    if "disabled" in states:
        return "disabled", steps
    return ("enabled" if all(state == "enabled" for state in states) else "unknown"), steps


def _clip(text: str, limit: int = 100) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def content_findings(sources, entries: dict) -> list[dict]:
    project = _project_for(sources)
    graph = _Graph(project)
    defaults = _Defaults(project, graph)
    units: dict = {}
    findings: dict[str, dict] = {}

    def scan(unit):
        if unit not in units:
            node = graph.unit_node(unit)
            units[unit] = _Unit(project, unit, node) if node is not None else None
        return units[unit]

    for entry in entries.get("entries", []):
        if entry["kind"] not in PUBLIC_KINDS or entry["unauthenticated"] is not True:
            continue
        if entry["guards"]["capability"] or entry["guards"]["logged_in"]:
            continue
        handler = entry["handler"]
        if handler["path"] is None or handler["path"] not in project.files:
            continue
        f = project.files[handler["path"]]
        index = f.by_span.get((handler["span"]["start_byte"], handler["span"]["end_byte"]))
        if index is None:
            continue
        reach = graph.reach((handler["path"], index))
        sinks, filters, protected = [], [], False
        for unit, (hops, _, _) in reach.items():
            found = scan(unit)
            if found is None:
                continue
            if found.checks:
                protected = True
                break
            for node, guard in found.filters:
                if guard is None:
                    protected = True
                    break
                filters.append((unit, node, guard))
            if protected:
                break
            sinks.extend((SINK_ORDER[kind], hops, unit, kind, node, label) for kind, node, label in found.sinks)
        if protected or not sinks:
            continue
        sinks.sort(key=lambda item: (item[0], item[1], item[2][0], item[4].start_byte))
        _, hops, unit, kind, node, label = sinks[0]
        finding = _finding(project, graph, defaults, entry, reach, unit, hops, kind, node, label, filters)
        findings.setdefault(finding["id"], finding)
    return sorted(findings.values(), key=lambda x: (x["sink"]["path"], x["sink"]["span"]["start_byte"],
                                                    x["source"]["span"]["start_byte"]))


def _filter_default(project, defaults, filters):
    """``(state, steps)``: state is applied / skipped / unknown for the default settings."""
    states, steps = [], []
    for unit, node, (condition, when_true) in filters:
        f = project.files[unit[0]]
        condition_text = _clip(f.text(_strip(condition)))
        try:
            value, evidence = defaults.value(f, condition)
        except LookupError:
            states.append("unknown")
            steps.append({"path": f.path, "span": _span(node),
                          "reason": f"Password filter applied only when {condition_text} "
                                    f"{'holds' if when_true else 'fails'}; its default is not a literal"})
            continue
        applied = _truthy(value) == when_true
        states.append("applied" if applied else "skipped")
        steps.append({"path": f.path, "span": _span(node),
                      "reason": f"Password filter applied only when {condition_text} "
                                f"{'holds' if when_true else 'fails'}; by default it is "
                                f"{'applied' if applied else 'skipped'}"})
        for path, span, text in evidence:
            steps.append({"path": path, "span": span, "reason": f"Default from {text}"})
    if "applied" in states:
        return "applied", steps
    if states and all(state == "skipped" for state in states):
        return "skipped", steps
    return "unknown", steps


def _finding(project, graph, defaults, entry, reach, unit, hops, kind, node, label, filters) -> dict:
    sink_path = unit[0]
    entry_label = _entry_label(entry)
    registration = entry["registration"]
    limitations = ["Whether the content reaches the response is not modelled; read the handler output."]
    if filters:
        state, filter_steps = _filter_default(project, defaults, filters)
    else:
        state, filter_steps = "absent", []
    if state == "absent":
        severity = "medium"
        confidence = "low" if kind == "property" else "medium"
        title = f"Post content read from {entry_label} handler without a password-protected post check"
    elif state == "skipped":
        severity, confidence = "medium", "medium"
        title = (f"Password-protected posts included by default in post content read from "
                 f"{entry_label} handler")
        limitations.append("The default comes from literal option defaults in the code; a site that changed "
                           "the option behaves differently.")
    elif state == "applied":
        severity, confidence = "low", "low"
        title = (f"Password-protected posts excluded by default but a setting can include them in "
                 f"{entry_label} handler output")
        limitations.append("Disclosure needs an administrator to enable the setting; this may be intended.")
    else:
        severity, confidence = "medium", "low"
        title = (f"Password filter on post content read from {entry_label} handler depends on a "
                 f"runtime setting")
        limitations.append("The condition controlling the password filter has no literal default.")
    path_state, path_steps = _path_default(project, graph, defaults, reach, unit, node)
    if path_state == "disabled":
        severity, confidence = "low", "low"
        title = (f"Post content read without a password-protected post check only when a setting enables "
                 f"this path, in {entry_label} handler")
        limitations.append("The read runs only after an administrator changes a setting from its literal "
                           "default; a site that changed it is exposed.")
    if hops:
        limitations.append(f"The content read is {hops} call hop(s) from the handler in the extended call graph.")
    reg_label = _registration_label(project, entry)
    steps = [{"path": registration["path"], "span": dict(registration["span"]),
              "reason": f"Handler registered via {reg_label}"}]
    for parent, (span, spelling), child in _chain(reach, unit):
        steps.append({"path": parent[0], "span": dict(span), "reason": f"Calls {spelling}"})
    steps.extend(filter_steps)
    steps.extend(path_steps)
    sink_span = _span(node)
    steps.append({"path": sink_path, "span": sink_span,
                  "reason": {"query": "Database query reading post_content",
                             "field": "Reads post_content directly",
                             "property": "Reads ->post_content directly"}[kind]})
    rule = f"php.content.{entry['kind']}"
    finding = {
        "id": _stable_id("F", 16, rule, sink_path, sink_span["start_byte"], registration["path"],
                         registration["span"]["start_byte"]),
        "rule": rule, "class": RULE_CLASS, "cwe": CWE, "title": title,
        "severity": severity, "confidence": confidence,
        "source": {"path": registration["path"], "span": dict(registration["span"]),
                   "kind": "entry_registration", "label": reg_label},
        "sink": {"path": sink_path, "span": sink_span, "name": label, "argument": None, "label": label},
        "scope": _scope_of(entry, project), "steps": steps, "sanitizers": [], "interprocedural": bool(hops),
        "limitations": limitations, "entry_id": entry["id"],
        "password_filter": state, "read_path": path_state,
    }
    reachability = _reachability([entry], scope_hops={entry["id"]: 0})
    finding["reachability"] = reachability
    finding["priority"] = priority_score(finding, reachability)
    return finding
