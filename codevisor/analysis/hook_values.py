"""Bounded constant evaluation of WordPress registration arguments.

Entry-point discovery uses this when a hook name, shortcode tag or callback is not
a plain literal. Values are followed from literals through:

* local variables (the last straight-line assignment before the use, plus any
  branch assignments after it), string concatenation, interpolation and ternaries;
* function and method parameters, filled from every project call site, or from
  the declared default when no call site is found;
* ``foreach`` over literal arrays, including static and ``$this`` properties and
  class constants holding literal arrays;
* class constants, ``define()`` constants, properties with literal defaults or
  literal assignments in the class and its project subclasses;
* project functions and static methods whose ``return`` expressions evaluate,
  which also covers ``getInstance()`` singletons, ``new``, ``call_user_func``.

Evaluation is context-sensitive. Each caller binding and each loop iteration is
its own frame, so a hook name stays paired with the handler chosen in the same
iteration and with simple guards such as ``if ( $nopriv )`` around the call. A
guard that is literally false in a frame drops the registration in that frame.

Nothing is executed. Every step is bounded; an expression that is not understood
or exceeds a bound is unknown, and the caller keeps its existing diagnostic.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import product

from tree_sitter import Node

MAX_VALUES = 16
MAX_FRAMES = 32
MAX_CALLER_DEPTH = 3
MAX_CALLERS = 24
MAX_ARRAY_ITEMS = 64
MAX_DEPTH = 24

FUNCTION_NODES = frozenset({"function_definition", "method_declaration", "anonymous_function",
                            "arrow_function"})
CLASS_NODES = frozenset({"class_declaration", "trait_declaration", "interface_declaration",
                         "enum_declaration", "anonymous_class"})
CALL_NODES = frozenset({"function_call_expression", "member_call_expression",
                        "nullsafe_member_call_expression", "scoped_call_expression"})
COMPARISONS = frozenset({"==", "===", "!=", "!==", "<>"})


class Unknown(Exception):
    """The expression has no bounded literal value here."""


class _Missing:
    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = _Missing()


@dataclass(frozen=True)
class Obj:
    """An object whose class is known (from ``new``, ``$this`` or a singleton)."""
    cls: str


@dataclass(frozen=True)
class Arr:
    items: tuple

    def get(self, key):
        for k, v in self.items:
            if k == key or (not isinstance(k, bool) and not isinstance(key, bool) and str(k) == str(key)):
                return v, True
        return None, False


@dataclass(frozen=True)
class Frame:
    """Variable bindings for one calling context and loop iteration."""
    values: tuple = ()
    loop: frozenset = frozenset()
    late_static: str = ""

    def get(self, name):
        for key, value in self.values:
            if key == name:
                return value, True
        return None, False

    def bind(self, bindings: dict, *, loop: bool = False) -> "Frame":
        values = tuple((k, v) for k, v in self.values if k not in bindings) + tuple(bindings.items())
        names = self.loop | frozenset(bindings) if loop else self.loop - frozenset(bindings)
        return Frame(values, names, self.late_static)


def _union(groups) -> tuple:
    out = []
    for group in groups:
        for value in group:
            if value not in out:
                out.append(value)
                if len(out) > MAX_VALUES:
                    raise Unknown
    return tuple(out)


def _truthy(value) -> bool:
    if isinstance(value, Arr):
        return bool(value.items)
    if isinstance(value, Obj):
        return True
    return value not in (None, False, 0, 0.0, "", "0")


def _as_string(value) -> str:
    if value is None or value is False:
        return ""
    if value is True:
        return "1"
    if isinstance(value, (int, float, str)):
        return str(value)
    raise Unknown


def _loose_equal(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool) or a is None or b is None:
        return _truthy(a) == _truthy(b)
    if isinstance(a, (Arr, Obj)) or isinstance(b, (Arr, Obj)):
        return a == b
    return _as_string(a) == _as_string(b)


def _strip(node: Node) -> Node:
    while node is not None and node.type == "parenthesized_expression" and node.named_children:
        node = node.named_children[0]
    return node


def _same(a: Node | None, b: Node | None) -> bool:
    return (a is not None and b is not None and a.start_byte == b.start_byte
            and a.end_byte == b.end_byte and a.type == b.type)


def _named(node: Node) -> list[Node]:
    return [c for c in node.named_children if c.type != "comment"]


class Evaluator:
    def __init__(self, project):
        self.project = project
        self._callers = None
        self._classes = None
        self._short_classes = None
        self._children = None
        self._defines = None
        self._assignments: dict = {}
        self._unit_nodes: dict = {}
        self._active: set = set()

    # -- public ----------------------------------------------------------
    def registrations(self, f, call: Node, hook: Node, callback: Node | None):
        """Return ``(values, partial)`` for a registration call.

        ``values`` lists ``(hook, callback spelling, callback unit or None)`` and is
        empty when nothing could be evaluated. ``partial`` is true when some calling
        contexts could not be evaluated and so may register further hooks.
        """
        unit, scope = self.unit_of(f, call)
        try:
            frames = self.frames(f, call, unit, scope, 0)
        except Unknown:
            return [], True
        found: dict = {}
        partial = False
        for frame in frames:
            if self.guard(f, call, scope, frame) is False:
                continue
            try:
                hooks = [h for h in self.eval(f, hook, frame, scope, 0) if isinstance(h, str) and h]
            except Unknown:
                partial = True
                continue
            if not hooks:
                partial = True
                continue
            targets = self.callback(f, callback, frame, scope) if callback is not None else [("", None)]
            for name in hooks:
                for spelling, target in targets:
                    found.setdefault((name, target), spelling)
                    if len(found) > MAX_FRAMES:
                        return [], True
        return [(name, spelling, target) for (name, target), spelling in found.items()], partial

    # -- callbacks ---------------------------------------------------------
    def callback(self, f, node: Node, frame: Frame, scope) -> list[tuple[str, tuple | None]]:
        project = self.project
        node = _strip(node)
        namespace = f.namespace_at(node.start_byte)
        cls = f.class_at(node)
        spelling = f.text(node)
        simple = True
        if node.type == "array_creation_expression":
            items = [c for c in node.named_children if c.type == "array_element_initializer"]
            first = _named(items[0])[-1] if items and _named(items[0]) else None
            simple = first is None or first.type in {"string", "encapsed_string", "name", "qualified_name",
                                                     "class_constant_access_expression",
                                                     "object_creation_expression"} or (
                first.type == "variable_name" and f.text(first) == "$this")
        elif node.type == "variable_name":
            simple = False
        if simple:
            resolved = project.resolve_callback(f, node, namespace, cls)
            if resolved[1] is not None or node.type in {"anonymous_function", "arrow_function"}:
                return [resolved]
        try:
            targets = self._callable_units(f, node, frame, scope, 0)
        except Unknown:
            targets = []
        if targets:
            return [(spelling, unit) for unit in targets]
        return [project.resolve_callback(f, node, namespace, cls)]

    def _callable_units(self, f, node: Node, frame: Frame, scope, depth) -> list[tuple]:
        """Units a callable expression may name: ``[obj|class, 'm']`` or ``'f'``/``'C::m'``."""
        project = self.project
        namespace = f.namespace_at(node.start_byte)
        node = _strip(node)
        pairs = []
        if node.type == "array_creation_expression":
            items = [_named(c)[-1] for c in node.named_children
                     if c.type == "array_element_initializer" and _named(c)]
            if len(items) != 2:
                raise Unknown
            receivers = self.eval(f, items[0], frame, scope, depth + 1)
            methods = self.eval(f, items[1], frame, scope, depth + 1)
            pairs = [(r, m) for r in receivers for m in methods]
        else:
            for value in self.eval(f, node, frame, scope, depth + 1):
                if isinstance(value, Arr) and len(value.items) == 2:
                    pairs.append((value.items[0][1], value.items[1][1]))
                elif isinstance(value, str):
                    pairs.append((None, value))
        units = []
        for receiver, method in pairs:
            if not isinstance(method, str) or not method:
                continue
            if receiver is None:
                if "::" in method:
                    cls, name = method.rsplit("::", 1)
                    unit = project.lookup_method(project.class_candidates(cls, namespace, literal=True), name)
                else:
                    unit = project._resolve_string_callable(method, namespace)
            elif isinstance(receiver, Obj):
                unit = project.lookup_method([receiver.cls], method)
            elif isinstance(receiver, str):
                unit = project.lookup_method(project.class_candidates(receiver, namespace, literal=True), method)
            else:
                unit = None
            if unit is not None and unit not in units:
                units.append(unit)
        return units

    # -- frames --------------------------------------------------------------
    def frames(self, f, node: Node, unit, scope, depth) -> list[Frame]:
        frames = self.param_frames(unit, scope, depth)
        loops = []
        current = node.parent
        while current is not None and not _same(current, scope):
            if current.type == "foreach_statement":
                body = current.child_by_field_name("body")
                if body is not None and body.start_byte <= node.start_byte and node.end_byte <= body.end_byte:
                    loops.append(current)
            current = current.parent
        for loop in reversed(loops):
            parts = _named(loop)
            iterable = parts[0] if parts else None
            binding = parts[1] if len(parts) > 1 else None
            key_name = value_name = None
            if binding is not None and binding.type == "pair":
                pair = _named(binding)
                if len(pair) == 2:
                    key_name = self._var_name(f, pair[0])
                    value_name = self._var_name(f, pair[1])
            elif binding is not None:
                value_name = self._var_name(f, binding)
            names = [n for n in (key_name, value_name) if n]
            expanded = []
            for frame in frames:
                try:
                    arrays = self.eval(f, iterable, frame, scope, 0) if iterable is not None else ()
                except Unknown:
                    arrays = ()
                usable = [a for a in arrays if isinstance(a, Arr)]
                if not usable or len(usable) != len(arrays):
                    expanded.append(frame.bind({n: UNKNOWN for n in names}, loop=True))
                    continue
                for array in usable:
                    for key, value in array.items:
                        bindings = {}
                        if key_name:
                            bindings[key_name] = key
                        if value_name:
                            bindings[value_name] = value
                        expanded.append(frame.bind(bindings, loop=True))
            frames = list(dict.fromkeys(expanded))
            if len(frames) > MAX_FRAMES:
                raise Unknown
        return frames

    def param_frames(self, unit, scope, depth) -> list[Frame]:
        if scope is None:
            return [Frame()]
        params = self._parameters(scope)
        f = self.project.files[unit[0]]
        if not params:
            return [Frame()]
        defaults = []
        for _, default in params:
            if default is None:
                defaults.append((UNKNOWN,))
                continue
            try:
                defaults.append(self.eval(f, default, Frame(), None, 0))
            except Unknown:
                defaults.append((UNKNOWN,))
        names = [name for name, _ in params]
        default_frames = [Frame(tuple(zip(names, combo))) for combo in product(*defaults)][:MAX_FRAMES]
        if depth >= MAX_CALLER_DEPTH or unit in self._active:
            return default_frames
        callers = self.callers().get(unit, [])[:MAX_CALLERS]
        if not callers:
            return default_frames
        self._active.add(unit)
        try:
            frames = []
            for caller_unit, call_node in callers:
                cf = self.project.files[caller_unit[0]]
                caller_scope = self.unit_node(caller_unit)
                try:
                    caller_frames = self.frames(cf, call_node, caller_unit, caller_scope, depth + 1)
                except Unknown:
                    caller_frames = [Frame()]
                positional, named = self._call_arguments(cf, call_node)
                for caller_frame in caller_frames:
                    if self.guard(cf, call_node, caller_scope, caller_frame) is False:
                        continue
                    options = []
                    for index, (name, _) in enumerate(params):
                        arg = named.get(name) if name in named else (
                            positional[index] if index < len(positional) else None)
                        if arg is None:
                            options.append(defaults[index] if index >= len(positional) else (UNKNOWN,))
                            continue
                        try:
                            options.append(self.eval(cf, arg, caller_frame, caller_scope, 0))
                        except Unknown:
                            options.append((UNKNOWN,))
                    for combo in product(*options):
                        frames.append(Frame(tuple(zip(names, combo))))
                        if len(frames) > MAX_FRAMES * 4:
                            raise Unknown
            frames = list(dict.fromkeys(frames))
            if len(frames) > MAX_FRAMES:
                raise Unknown
            return frames or default_frames
        finally:
            self._active.discard(unit)

    def guard(self, f, node: Node, scope, frame: Frame):
        """False when an enclosing ``if``, or an earlier ``if (...) return;`` in an enclosing
        block, makes the node unreachable in this frame."""
        current = node
        while current.parent is not None and not _same(current, scope):
            parent = current.parent
            if parent.type in {"compound_statement", "program"}:
                for sibling in parent.named_children:
                    if sibling.start_byte >= current.start_byte:
                        break
                    if sibling.type == "if_statement" and self._exits(sibling) and \
                            self._truth(f, sibling.child_by_field_name("condition"), frame, scope) is True:
                        return False
            if parent.type in {"if_statement", "else_if_clause"}:
                condition = parent.child_by_field_name("condition")
                if _same(current, parent.child_by_field_name("body")):
                    if self._truth(f, condition, frame, scope) is False:
                        return False
                elif current.type in {"else_clause", "else_if_clause"} and parent.type == "if_statement":
                    if self._truth(f, condition, frame, scope) is True:
                        return False
            current = parent
        return True

    @staticmethod
    def _exits(statement: Node) -> bool:
        """An ``if`` with no else whose body only returns or exits."""
        if statement.child_by_field_name("alternative") is not None or any(
                c.type in {"else_clause", "else_if_clause"} for c in statement.named_children):
            return False
        body = statement.child_by_field_name("body")
        if body is None:
            return False
        statements = _named(body) if body.type == "compound_statement" else [body]
        if len(statements) != 1:
            return False
        only = statements[0]
        if only.type == "return_statement":
            return True
        return only.type == "expression_statement" and bool(only.named_children) and \
            only.named_children[0].type == "exit_statement"

    def _truth(self, f, node, frame, scope):
        if node is None:
            return None
        try:
            values = self.eval(f, node, frame, scope, 0)
        except Unknown:
            return None
        truths = {_truthy(v) for v in values}
        return truths.pop() if len(truths) == 1 else None

    # -- expressions -----------------------------------------------------------
    def eval(self, f, node: Node | None, frame: Frame, scope, depth) -> tuple:
        if node is None or depth > MAX_DEPTH:
            raise Unknown
        node = _strip(node)
        kind = node.type
        if kind == "string":
            return (self.project.string_value(f, node),)
        if kind == "encapsed_string":
            return self._interpolate(f, node, frame, scope, depth)
        if kind == "integer":
            try:
                return (int(f.text(node).replace("_", ""), 0),)
            except ValueError:
                raise Unknown from None
        if kind == "boolean":
            return (f.text(node).lower() == "true",)
        if kind == "null":
            return (None,)
        if kind == "variable_name":
            return self._variable(f, node, frame, scope, depth)
        if kind == "binary_expression":
            return self._binary(f, node, frame, scope, depth)
        if kind == "unary_op_expression":
            operator = f.text(node)[:1]
            if operator == "!" and node.named_children:
                return _union([(not _truthy(v),) for v in self.eval(f, node.named_children[-1], frame, scope, depth + 1)])
            raise Unknown
        if kind == "conditional_expression":
            condition = node.child_by_field_name("condition")
            body = node.child_by_field_name("body")
            alternative = node.child_by_field_name("alternative")
            truth = self._truth(f, condition, frame, scope)
            if body is None:  # short ternary ?:
                values = self.eval(f, condition, frame, scope, depth + 1)
                kept = [v for v in values if _truthy(v)]
                rest = self.eval(f, alternative, frame, scope, depth + 1) if len(kept) < len(values) else ()
                return _union([kept, rest])
            if truth is True:
                return self.eval(f, body, frame, scope, depth + 1)
            if truth is False:
                return self.eval(f, alternative, frame, scope, depth + 1)
            return _union([self.eval(f, body, frame, scope, depth + 1),
                           self.eval(f, alternative, frame, scope, depth + 1)])
        if kind == "array_creation_expression":
            return (self._array(f, node, frame, scope, depth),)
        if kind == "subscript_expression":
            return self._subscript(f, node, frame, scope, depth)
        if kind == "class_constant_access_expression":
            return self._class_constant(f, node, frame, depth)
        if kind == "scoped_property_access_expression":
            return self._static_property(f, node, frame, depth)
        if kind == "member_access_expression":
            target = node.child_by_field_name("object")
            name = node.child_by_field_name("name")
            if target is not None and name is not None and f.text(target) == "$this" and name.type == "name":
                cls = f.class_at(node)
                if cls:
                    return self._property(cls, f.text(name), False, depth)
            raise Unknown
        if kind == "object_creation_expression":
            return self._new(f, node, frame, scope, depth)
        if kind in {"name", "qualified_name"}:
            return self._constant(f, node, depth)
        if kind in CALL_NODES:
            return self._call(f, node, frame, scope, depth)
        raise Unknown

    def _interpolate(self, f, node, frame, scope, depth) -> tuple:
        literal = self.project.string_value(f, node)
        if literal is not None:
            return (literal,)
        pieces = []
        for child in node.named_children:
            if child.type == "string_content":
                pieces.append((f.text(child),))
            elif child.type == "escape_sequence":
                text = f.text(child)
                pieces.append(({"\\n": "\n", "\\t": "\t", "\\\\": "\\", '\\"': '"', "\\$": "$"}.get(text, text),))
            elif child.type in {"variable_name", "member_access_expression", "subscript_expression"}:
                pieces.append(tuple(_as_string(v) for v in self.eval(f, child, frame, scope, depth + 1)))
            else:
                raise Unknown
        return _union([("".join(combo),) for combo in product(*pieces)])

    def _binary(self, f, node, frame, scope, depth) -> tuple:
        operator_node = node.child_by_field_name("operator")
        operator = f.text(operator_node).lower() if operator_node is not None else ""
        left_node = node.child_by_field_name("left")
        right_node = node.child_by_field_name("right")
        if operator in {"&&", "and", "||", "or"}:
            left = self._truth(f, left_node, frame, scope)
            right = self._truth(f, right_node, frame, scope)
            if operator in {"&&", "and"}:
                if left is False or right is False:
                    return (False,)
                if left is True and right is True:
                    return (True,)
            else:
                if left is True or right is True:
                    return (True,)
                if left is False and right is False:
                    return (False,)
            return (True, False)
        left = self.eval(f, left_node, frame, scope, depth + 1)
        right = self.eval(f, right_node, frame, scope, depth + 1)
        if operator == ".":
            return _union([(_as_string(a) + _as_string(b),) for a in left for b in right])
        if operator in COMPARISONS:
            results = []
            for a in left:
                for b in right:
                    if operator in {"===", "!=="}:
                        same = type(a) is type(b) and a == b
                    else:
                        same = _loose_equal(a, b)
                    results.append((same if operator in {"==", "==="} else not same,))
            return _union(results)
        raise Unknown

    def _array(self, f, node, frame, scope, depth) -> Arr:
        items = []
        index = 0
        for element in node.named_children:
            if element.type != "array_element_initializer":
                continue
            children = _named(element)
            if not children or any(c.type == "variadic_unpacking" for c in children):
                raise Unknown
            if len(children) == 2:
                keys = self.eval(f, children[0], frame, scope, depth + 1)
                if len(keys) != 1 or not isinstance(keys[0], (str, int, bool)) and keys[0] is not None:
                    raise Unknown
                key = keys[0]
                if isinstance(key, int) and not isinstance(key, bool):
                    index = max(index, key + 1)
            else:
                key = index
                index += 1
            try:
                values = self.eval(f, children[-1], frame, scope, depth + 1)
                value = values[0] if len(values) == 1 else UNKNOWN
            except Unknown:
                value = UNKNOWN
            items.append((key, value))
            if len(items) > MAX_ARRAY_ITEMS:
                raise Unknown
        return Arr(tuple(items))

    def _subscript(self, f, node, frame, scope, depth) -> tuple:
        parts = _named(node)
        if len(parts) != 2:
            raise Unknown
        bases = self.eval(f, parts[0], frame, scope, depth + 1)
        keys = self.eval(f, parts[1], frame, scope, depth + 1)
        results = []
        for base in bases:
            if not isinstance(base, Arr):
                raise Unknown
            for key in keys:
                value, present = base.get(key)
                if value is UNKNOWN:
                    raise Unknown
                results.append((value if present else None,))
        return _union(results)

    # -- variables -------------------------------------------------------------
    @staticmethod
    def _var_name(f, node: Node) -> str | None:
        if node is not None and node.type == "variable_name":
            return f.text(node).lstrip("$")
        return None

    def _variable(self, f, node, frame, scope, depth) -> tuple:
        name = f.text(node).lstrip("$")
        if name == "this":
            cls = f.class_at(node)
            if cls:
                return (Obj(cls),)
            raise Unknown
        if name in frame.loop:
            value, _ = frame.get(name)
            if value is UNKNOWN:
                raise Unknown
            return (value,)
        assignments, augmented = self._assignments_of(f, scope, name)
        before = [a for a in assignments if a.end_byte <= node.start_byte]
        if any(a.end_byte <= node.start_byte for a in augmented):
            raise Unknown
        if before:
            dominating = None
            for position, assignment in enumerate(before):
                statement = assignment.parent
                block = statement.parent if statement is not None else None
                if (statement is not None and statement.type == "expression_statement" and block is not None
                        and block.start_byte <= node.start_byte and node.end_byte <= block.end_byte):
                    dominating = position
            chosen = before[dominating:] if dominating is not None else before
            chosen = [a for i, a in enumerate(chosen)
                      if (dominating is not None and i == 0) or self.guard(f, a, scope, frame) is not False]
            groups = [self.eval(f, a.child_by_field_name("right"), frame, scope, depth + 1) for a in chosen]
            if dominating is None:
                # Assigned only in branches: union of the branches that can run in this frame,
                # plus the incoming value when there is one.
                value, present = frame.get(name)
                if present and value is not UNKNOWN:
                    groups.append((value,))
                elif not groups:
                    raise Unknown
            return _union(groups)
        value, present = frame.get(name)
        if present and value is not UNKNOWN:
            return (value,)
        raise Unknown

    def _assignments_of(self, f, scope, name):
        key = (f.path, scope.start_byte if scope is not None else -1)
        table = self._assignments.get(key)
        if table is None:
            table = {}
            root = scope.child_by_field_name("body") if scope is not None else f.root
            stack = [root] if root is not None else []
            while stack:
                current = stack.pop()
                if current.type in FUNCTION_NODES or current.type in CLASS_NODES:
                    continue
                if current.type in {"assignment_expression", "augmented_assignment_expression",
                                    "reference_assignment_expression"}:
                    left = current.child_by_field_name("left")
                    if left is not None and left.type == "variable_name":
                        slot = 0 if current.type == "assignment_expression" else 1
                        table.setdefault(f.text(left).lstrip("$"), ([], []))[slot].append(current)
                stack.extend(current.children)
            for plain, augmented in table.values():
                plain.sort(key=lambda n: n.start_byte)
            self._assignments[key] = table
        return table.get(name, ([], []))

    # -- classes, constants, properties ---------------------------------------
    def classes(self) -> dict:
        if self._classes is None:
            table = {}
            for path, f in self.project.files.items():
                if not f.valid:
                    continue
                stack = [f.root]
                while stack:
                    current = stack.pop()
                    if current.type in {"class_declaration", "trait_declaration", "interface_declaration",
                                        "enum_declaration"}:
                        name = current.child_by_field_name("name")
                        if name is not None:
                            namespace = f.namespace_at(current.start_byte)
                            text = f.text(name)
                            qualified = f"{namespace}\\{text}" if namespace else text
                            parent = ""
                            for child in current.named_children:
                                if child.type == "base_clause":
                                    names = [c for c in child.named_children if c.type in {"name", "qualified_name"}]
                                    if names:
                                        raw = f.text(names[0])
                                        candidates = self.project.class_candidates(raw, namespace)
                                        parent = candidates[-1] if raw.startswith("\\") else candidates[0]
                            table.setdefault(qualified.lower(), []).append((f, current, parent))
                    if current.type not in FUNCTION_NODES:
                        stack.extend(current.named_children)
            self._classes = table
        return self._classes

    def _class(self, name: str):
        entries = self.classes().get(name.lstrip("\\").lower())
        if entries and len(entries) == 1:
            return entries[0]
        if not entries and "\\" in name:
            return None
        if not entries:
            if self._short_classes is None:
                self._short_classes = {}
                for key, value in self.classes().items():
                    self._short_classes.setdefault(key.rsplit("\\", 1)[-1], []).append(value)
            short = self._short_classes.get(name.lower(), [])
            if len(short) == 1 and len(short[0]) == 1:
                return short[0][0]
        return None

    def _resolve_class(self, f, node: Node, frame: Frame) -> str | None:
        text = f.text(node)
        folded = text.lower()
        cls = f.class_at(node)
        if folded == "self":
            return cls or None
        if folded == "static":
            return frame.late_static or cls or None
        if folded == "parent":
            entry = self._class(cls) if cls else None
            return entry[2] if entry and entry[2] else None
        namespace = f.namespace_at(node.start_byte)
        for candidate in self.project.class_candidates(text, namespace):
            if self._class(candidate) is not None:
                return self._qualified(candidate)
        return text.lstrip("\\")

    def _qualified(self, name: str) -> str:
        entry = self._class(name)
        return self._entry_name(entry) if entry is not None else name.lstrip("\\")

    @staticmethod
    def _entry_name(entry) -> str:
        f, node, _ = entry
        namespace = f.namespace_at(node.start_byte)
        text = f.text(node.child_by_field_name("name"))
        return f"{namespace}\\{text}" if namespace else text

    def _lineage(self, cls: str) -> list:
        chain, seen = [], set()
        current = cls
        while current and current.lower() not in seen and len(chain) < 8:
            seen.add(current.lower())
            entry = self._class(current)
            if entry is None:
                break
            chain.append(entry)
            current = entry[2]
        return chain

    def _subclasses(self, cls: str) -> list:
        if self._children is None:
            self._children = {}
            for entries in self.classes().values():
                for entry in entries:
                    if entry[2]:
                        self._children.setdefault(self._qualified(entry[2]).lower(), []).append(entry)
        target = self._qualified(cls).lower()
        found, pending, seen = [], [target], {target}
        while pending and len(found) < 16:
            for entry in self._children.get(pending.pop(), ()):
                if entry not in found:
                    found.append(entry)
                    name = self._entry_name(entry).lower()
                    if name not in seen:
                        seen.add(name)
                        pending.append(name)
        return found[:16]

    def _class_constant(self, f, node, frame, depth) -> tuple:
        parts = _named(node)
        if len(parts) != 2:
            raise Unknown
        scope_node, name_node = parts
        name = f.text(name_node)
        if scope_node.type in {"relative_scope", "name", "qualified_name"}:
            cls = self._resolve_class(f, scope_node, frame)
        else:
            classes = [v.cls if isinstance(v, Obj) else v
                       for v in self.eval(f, scope_node, frame, None, depth + 1)]
            if len(classes) != 1 or not isinstance(classes[0], str):
                raise Unknown
            cls = classes[0]
        if not cls:
            raise Unknown
        if name.lower() == "class":
            return (self._qualified(cls),)
        for cf, cnode, _ in self._lineage(cls):
            body = cnode.child_by_field_name("body")
            for member in (body.named_children if body is not None else []):
                if member.type != "const_declaration":
                    continue
                for element in member.named_children:
                    if element.type != "const_element":
                        continue
                    pieces = _named(element)
                    if pieces and pieces[0].type == "name" and cf.text(pieces[0]) == name and len(pieces) > 1:
                        return self._guarded(("const", cls, name), lambda: self.eval(
                            cf, pieces[-1], Frame(late_static=cls), None, depth + 1))
        raise Unknown

    def _static_property(self, f, node, frame, depth) -> tuple:
        scope_node = node.child_by_field_name("scope")
        name_node = node.child_by_field_name("name")
        if scope_node is None or name_node is None or name_node.type != "variable_name":
            raise Unknown
        cls = self._resolve_class(f, scope_node, frame)
        if not cls:
            raise Unknown
        return self._property(cls, f.text(name_node).lstrip("$"), True, depth)

    def _constructor_sets(self, entry, name: str):
        """The value that the constructor always gives to a property. Hooks can register earlier: not read here."""
        return None

    def _property(self, cls: str, name: str, static: bool, depth) -> tuple:
        def compute():
            groups = []
            declared = False
            related = self._lineage(cls) + [e for e in self._subclasses(cls) if e not in self._lineage(cls)]
            for cf, cnode, _ in related:
                body = cnode.child_by_field_name("body")
                if body is None:
                    continue
                owner = self._entry_name((cf, cnode, None))
                for member in body.named_children:
                    if member.type == "property_declaration":
                        for element in member.named_children:
                            if element.type != "property_element":
                                continue
                            pname = element.child_by_field_name("name")
                            if pname is None or cf.text(pname).lstrip("$") != name:
                                continue
                            declared = True
                            default = element.child_by_field_name("default_value")
                            if default is not None and not self._constructor_sets((cf, cnode, None), name):
                                groups.append(self.eval(cf, default, Frame(late_static=owner), None, depth + 1))
                stack = list(body.named_children)
                while stack:
                    current = stack.pop()
                    if current.type in CLASS_NODES:
                        continue
                    if current.type == "assignment_expression":
                        left = current.child_by_field_name("left")
                        if left is not None and self._is_property(cf, left, name, static):
                            method = current.parent
                            while method is not None and method.type not in FUNCTION_NODES:
                                method = method.parent
                            groups.append(self.eval(cf, current.child_by_field_name("right"),
                                                    Frame(late_static=owner), method, depth + 1))
                    elif current.type in {"augmented_assignment_expression", "reference_assignment_expression"}:
                        left = current.child_by_field_name("left")
                        if left is not None and self._is_property(cf, left, name, static):
                            raise Unknown
                    stack.extend(current.named_children)
            if not groups:
                if not declared:
                    raise Unknown
                return (None,)  # declared without a default and never assigned a literal
            # A declaration without a default is treated as a placeholder that the class
            # hierarchy fills, so its implicit null is not added to assigned values.
            return _union(groups)
        return self._guarded(("prop", cls.lower(), name, static), compute)

    @staticmethod
    def _is_property(f, node: Node, name: str, static: bool) -> bool:
        if static:
            if node.type != "scoped_property_access_expression":
                return False
            scope_node = node.child_by_field_name("scope")
            prop = node.child_by_field_name("name")
            return (scope_node is not None and prop is not None
                    and f.text(scope_node).lower() in {"self", "static"}
                    and f.text(prop).lstrip("$") == name)
        if node.type != "member_access_expression":
            return False
        target = node.child_by_field_name("object")
        prop = node.child_by_field_name("name")
        return target is not None and prop is not None and f.text(target) == "$this" and f.text(prop) == name

    def defines(self) -> dict:
        if self._defines is None:
            table: dict = {}
            for f in self.project.files.values():
                if not f.valid:
                    continue
                stack = [f.root]
                while stack:
                    current = stack.pop()
                    if current.type == "function_call_expression":
                        function = current.child_by_field_name("function")
                        if function is not None and f.text(function).lstrip("\\").lower() == "define":
                            args, _ = self._call_arguments(f, current)
                            if len(args) >= 2:
                                key = self.project.string_value(f, args[0])
                                if key is not None:
                                    table.setdefault(key, []).append((f, args[1]))
                    elif current.type == "const_declaration" and current.parent is not None and \
                            current.parent.type not in {"declaration_list"}:
                        for element in current.named_children:
                            pieces = _named(element)
                            if element.type == "const_element" and len(pieces) > 1:
                                table.setdefault(f.text(pieces[0]), []).append((f, pieces[-1]))
                    stack.extend(current.named_children)
            self._defines = table
        return self._defines

    def _constant(self, f, node, depth) -> tuple:
        text = f.text(node).lstrip("\\")
        if text.upper() == "__CLASS__":
            cls = f.class_at(node)
            if cls:
                return (cls,)
            raise Unknown
        short = text.rsplit("\\", 1)[-1]
        found = self.defines().get(text) or self.defines().get(short)
        if not found or len(found) > 4:
            raise Unknown
        return self._guarded(("define", text), lambda: _union(
            [self.eval(df, value, Frame(), None, depth + 1) for df, value in found]))

    def _new(self, f, node, frame, scope, depth) -> tuple:
        target = next((c for c in node.named_children if c.type != "arguments"), None)
        if target is None:
            raise Unknown
        if target.type in {"name", "qualified_name", "relative_scope"}:
            cls = self._resolve_class(f, target, frame)
            if not cls:
                raise Unknown
            return (Obj(self._qualified(cls)),)
        if target.type == "anonymous_class":
            raise Unknown
        values = self.eval(f, target, frame, scope, depth + 1)
        if all(isinstance(v, str) and v for v in values):
            return tuple(Obj(self._qualified(v)) for v in values)
        raise Unknown

    # -- calls ------------------------------------------------------------------
    def _call(self, f, node, frame, scope, depth) -> tuple:
        project = self.project
        namespace = f.namespace_at(node.start_byte)
        if node.type == "function_call_expression":
            function = node.child_by_field_name("function")
            if function is None or function.type not in {"name", "qualified_name"}:
                raise Unknown
            name = f.text(function).lstrip("\\").lower()
            args, _ = self._call_arguments(f, node)
            if name in {"call_user_func", "call_user_func_array"} and args:
                results = []
                for unit, late in self._callable_targets(f, args[0], frame, scope, depth):
                    results.append(self._returns(unit, late, depth))
                if not results:
                    raise Unknown
                return _union(results)
            if name in {"is_array", "is_string", "is_bool", "is_int", "is_numeric", "empty"} and len(args) == 1:
                checks = {"is_array": lambda v: isinstance(v, Arr), "is_string": lambda v: isinstance(v, str),
                          "is_bool": lambda v: isinstance(v, bool),
                          "is_int": lambda v: isinstance(v, int) and not isinstance(v, bool),
                          "is_numeric": lambda v: not isinstance(v, bool) and (isinstance(v, (int, float)) or (
                              isinstance(v, str) and v.strip().lstrip("+-").replace(".", "", 1).isdigit())),
                          "empty": lambda v: not _truthy(v)}
                return _union([(checks[name](v),) for v in self.eval(f, args[0], frame, scope, depth + 1)])
            if name == "class_exists" and args:
                names = self.eval(f, args[0], frame, scope, depth + 1)
                if all(isinstance(v, str) and self._class(v) is not None for v in names):
                    return (True,)
                raise Unknown
            if name in {"strtolower", "strtoupper", "trim"} and len(args) == 1:
                fn = {"strtolower": str.lower, "strtoupper": str.upper, "trim": str.strip}[name]
                return _union([(fn(_as_string(v)),) for v in self.eval(f, args[0], frame, scope, depth + 1)])
            unit = project.lookup_function(project.class_candidates(f.text(function), namespace)
                                           + [f.text(function).lstrip("\\")])
            if unit is None:
                raise Unknown
            return self._returns(unit, "", depth)
        if node.type == "scoped_call_expression":
            scope_node = node.child_by_field_name("scope")
            name_node = node.child_by_field_name("name")
            if scope_node is None or name_node is None or name_node.type != "name":
                raise Unknown
            if scope_node.type in {"relative_scope", "name", "qualified_name"}:
                classes = [self._resolve_class(f, scope_node, frame)]
            else:
                classes = [v.cls if isinstance(v, Obj) else v
                           for v in self.eval(f, scope_node, frame, scope, depth + 1)]
            results = []
            for cls in classes:
                if not isinstance(cls, str) or not cls:
                    raise Unknown
                unit = project.lookup_method([self._qualified(cls)], f.text(name_node))
                if unit is None:
                    raise Unknown
                results.append(self._returns(unit, self._qualified(cls), depth))
            return _union(results)
        raise Unknown

    def _callable_targets(self, f, node, frame, scope, depth) -> list[tuple]:
        project = self.project
        namespace = f.namespace_at(node.start_byte)
        node = _strip(node)
        pairs = []
        if node.type == "array_creation_expression":
            items = [_named(c)[-1] for c in node.named_children
                     if c.type == "array_element_initializer" and _named(c)]
            if len(items) != 2:
                raise Unknown
            pairs = [(r, m) for r in self.eval(f, items[0], frame, scope, depth + 1)
                     for m in self.eval(f, items[1], frame, scope, depth + 1)]
        else:
            for value in self.eval(f, node, frame, scope, depth + 1):
                if isinstance(value, str) and "::" in value:
                    pairs.append(tuple(value.rsplit("::", 1)))
                elif isinstance(value, str):
                    unit = project._resolve_string_callable(value, namespace)
                    if unit is None:
                        raise Unknown
                    pairs.append((None, unit))
        targets = []
        for receiver, method in pairs:
            if receiver is None:
                targets.append((method, ""))
                continue
            cls = receiver.cls if isinstance(receiver, Obj) else receiver
            if not isinstance(cls, str) or not isinstance(method, str):
                raise Unknown
            cls = self._qualified(cls)
            unit = project.lookup_method([cls], method)
            if unit is None:
                raise Unknown
            targets.append((unit, cls))
        return targets

    def _returns(self, unit, late_static: str, depth) -> tuple:
        def compute():
            scope = self.unit_node(unit)
            if scope is None:
                raise Unknown
            f = self.project.files[unit[0]]
            body = scope.child_by_field_name("body")
            if body is None:
                raise Unknown
            frame = Frame(late_static=late_static)
            for name, default in self._parameters(scope):
                try:
                    values = self.eval(f, default, Frame(), None, depth + 1) if default is not None else (UNKNOWN,)
                except Unknown:
                    values = (UNKNOWN,)
                frame = frame.bind({name: values[0] if len(values) == 1 else UNKNOWN})
            if scope.type == "arrow_function":
                return self.eval(f, body, frame, scope, depth + 1)
            groups = []
            stack = [body]
            while stack:
                current = stack.pop()
                if current.type in FUNCTION_NODES or current.type in CLASS_NODES:
                    continue
                if current.type == "return_statement":
                    expression = _named(current)
                    groups.append(self.eval(f, expression[0], frame, scope, depth + 1) if expression else (None,))
                    continue
                stack.extend(current.named_children)
            if not groups:
                return (None,)
            return _union(groups)
        return self._guarded(("returns", unit, late_static), compute)

    def _guarded(self, key, compute) -> tuple:
        if key in self._active:
            raise Unknown
        self._active.add(key)
        try:
            return compute()
        finally:
            self._active.discard(key)

    # -- units and call sites ----------------------------------------------------
    def unit_of(self, f, node: Node):
        current = node.parent
        while current is not None:
            if current.type in FUNCTION_NODES:
                index = f.by_span.get((current.start_byte, current.end_byte))
                if index is not None:
                    return (f.path, index), current
                return (f.path, 0), current
            current = current.parent
        return (f.path, 0), None

    def unit_node(self, unit):
        if unit[1] == 0:
            return None
        if unit in self._unit_nodes:
            return self._unit_nodes[unit]
        f = self.project.files[unit[0]]
        span = f.decls[unit[1]].span
        node = f.root.descendant_for_byte_range(span["start_byte"], span["end_byte"])
        while node is not None and not (node.type in FUNCTION_NODES and node.start_byte == span["start_byte"]
                                        and node.end_byte == span["end_byte"]):
            node = node.parent
        self._unit_nodes[unit] = node
        return node

    @staticmethod
    def _parameters(scope: Node) -> list[tuple[str, Node | None]]:
        parameters = scope.child_by_field_name("parameters")
        found = []
        for parameter in (parameters.named_children if parameters is not None else []):
            if parameter.type not in {"simple_parameter", "property_promotion_parameter", "variadic_parameter"}:
                continue
            name = parameter.child_by_field_name("name")
            if name is None:
                continue
            raw = name.text.decode("utf-8", "replace").lstrip("$")
            default = parameter.child_by_field_name("default_value")
            found.append((raw, default if parameter.type != "variadic_parameter" else None))
        return found

    def _call_arguments(self, f, node: Node) -> tuple[list[Node], dict]:
        arguments = node.child_by_field_name("arguments")
        positional, named = [], {}
        for argument in (arguments.named_children if arguments is not None else []):
            if argument.type != "argument":
                continue
            children = _named(argument)
            if not children or any(c.type == "variadic_unpacking" for c in children):
                break
            label = argument.child_by_field_name("name")
            if label is not None:
                named[f.text(label)] = children[-1]
            elif not named:
                positional.append(children[-1])
        return positional, named

    def callers(self) -> dict:
        if self._callers is None:
            table: dict = {}
            project = self.project
            for path, f in project.files.items():
                if not f.valid:
                    continue
                for call in f.calls:
                    target = project.resolve_call(f, call)
                    if target is None:
                        continue
                    node = f.root.descendant_for_byte_range(call.span["start_byte"], call.span["end_byte"])
                    while node is not None and node.type not in CALL_NODES:
                        node = node.parent
                    if node is None:
                        continue
                    table.setdefault(target, []).append(((path, call.caller), node))
            self._callers = table
        return self._callers
