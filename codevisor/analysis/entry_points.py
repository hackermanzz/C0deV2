"""Web entry points, request guards, authorization findings and reachability.

Pure static analysis over bytes with the pinned PHP tree-sitter grammar. Nothing
is executed and submitted names are treated as data. The call graph reuses the
declarations and call sites of ``php_symbols.inspect_source``; ``$this->m()``,
``self::m()`` and project-unique method names are resolved here on top of it.

Priority formula (``annotate_findings``), clamped to 0..100:

    severity   high 50 / medium 30 / low 15
  + confidence high 25 / medium 15 / low 5
  + exposure   unauthenticated 25 / authenticated 10 / unknown 0
               possibly_unauthenticated 8 / possibly_authenticated 4
  - 10 when every attached entry has a capability guard on its path (proven paths only)

A path is proven when the resolver finds one target for each call on it. A path is
assumed when it follows an ambiguous method call into one of a few candidates.
Assumed paths give only the ``possibly_`` exposures. Guards and authorization
findings use proven paths only.

A page that calls a project login check before the code has the exposure ``possibly_authenticated`` there, when the
check can end the request but the engine cannot prove its result (see ``_login_gate``). The finding names the check.

A plain PHP page is open. Its entry records in ``session_spans`` the code that runs
only with a session (see page_conditions). A finding with its sink there has the
exposure ``authenticated`` for that page. A key that a visitor gets without a login,
for example a cart, does not count. ``session_check_findings`` reports a login check that stops nobody on PHP 8.
"""

from __future__ import annotations

import copy
import hashlib
import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque

from tree_sitter import Node, Parser

from codevisor.analysis.hook_values import Evaluator, Unknown
from codevisor.analysis.page_conditions import (INCLUDES, MAX_GUARD_DEPTH, guest_keys, included, reads_password,
                                                redirect_open_checks, session_regions, stops, url_open_checks)
from codevisor.analysis.php_symbols import PHP, inspect_source, php_fold
from codevisor.analysis.taint_engine import MAX_CANDIDATES

SCHEMA = 2
MAX_HOPS = 3
MAX_ENTRIES_PER_FINDING = 5
MAX_HOOK_CALLBACKS = 16
HOOK_RUN_FUNCTIONS = frozenset({"apply_filters", "apply_filters_ref_array", "do_action", "do_action_ref_array"})
MAX_DIAGNOSTICS = 100

NONCE_FUNCTIONS = frozenset({"check_ajax_referer", "check_admin_referer", "wp_verify_nonce"})
CAPABILITY_FUNCTIONS = frozenset({"current_user_can", "user_can", "is_super_admin"})
LOGGED_IN_FUNCTIONS = frozenset({"is_user_logged_in"})
STATE_FUNCTIONS = frozenset({
    "update_option", "add_option", "delete_option", "update_site_option",
    "update_user_meta", "add_user_meta", "delete_user_meta",
    "update_post_meta", "delete_post_meta",
    "wp_insert_user", "wp_update_user", "wp_delete_user", "wp_set_password",
    "wp_set_auth_cookie", "wp_set_current_user",
    "wp_insert_post", "wp_update_post", "wp_delete_post", "wp_trash_post",
    "wp_delete_attachment", "wp_handle_upload", "move_uploaded_file",
    "file_put_contents", "unlink", "add_role",
})
USER_META_FUNCTIONS = frozenset({"update_user_meta", "add_user_meta", "delete_user_meta"})
WPDB_METHODS = frozenset({"insert", "update", "delete", "replace", "query"})
ANY_RECEIVER_METHODS = frozenset({"set_role", "add_role", "add_cap"})
UNAUTH_HOOKS = frozenset({"init", "wp_loaded", "template_redirect", "parse_request",
                          "plugins_loaded", "admin_init"})
REGISTRATION_FUNCTIONS = frozenset({"add_action", "add_filter", "register_rest_route", "add_shortcode"})
CLASS_NODE_TYPES = frozenset({"class_declaration", "trait_declaration", "interface_declaration",
                              "enum_declaration"})
SKIP_FOR_SCRIPT = frozenset({"function_definition", "class_declaration", "trait_declaration",
                             "interface_declaration", "enum_declaration", "method_declaration",
                             "anonymous_function", "arrow_function", "anonymous_class"})
CALL_NODE_TYPES = frozenset({"function_call_expression", "member_call_expression",
                             "nullsafe_member_call_expression", "scoped_call_expression"})
SUPERGLOBALS = frozenset({"_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES"})
REQUEST_READ = re.compile(rb"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b")
DIRECT_ACCESS = re.compile(
    rb"defined\s*\(\s*['\"](?:ABSPATH|WPINC)['\"]\s*\)|function_exists\s*\(\s*['\"]add_action['\"]")
# A file that ends unless another file defined a constant, or unless it runs on the command line.
PART_GUARD = re.compile(rb"(?:if\s*\(\s*!\s*)?defined\s*\(\s*['\"](\w+)['\"]\s*\)|"
                        rb"if\s*\(\s*(?:PHP_SAPI|php_sapi_name\s*\(\s*\))\s*!==?\s*['\"]cli['\"]", re.I)
EXIT_WORD = re.compile(rb"\b(?:exit|die)\b", re.I)
# A function name that says "login check", names that say something else, and session keys that are no login.
LOGIN_NAME = re.compile(r"(?i)login|logged|auth|permi|session|admin|access|check_?user|require_?user")
OTHER_CHECK = re.compile(r"(?i)csrf|xsrf|token|nonce|captcha|logout|log_out|author")
SESSION_KEY = re.compile(rb"\$_SESSION\s*\[\s*['\"](\w+)['\"]")
LOGIN_KEYS = frozenset({"id", "uid", "user", "user_id", "userid", "username", "usuario", "level", "role"})
MAX_GATE_HOPS = 2
JSON_RESPONSE_FUNCTIONS = frozenset({"wp_send_json", "wp_send_json_success", "wp_send_json_error"})
SECRET_NAME = re.compile(r"['\"$]\w*(?:api_?key|secret|password|access_?token|private_?key)\b", re.I)
CURRENT_USER_ID = re.compile(r"^\s*get_current_user_id\s*\(\s*\)\s*$", re.I)

SEVERITY_POINTS = {"high": 50, "medium": 30, "low": 15}
CONFIDENCE_POINTS = {"high": 25, "medium": 15, "low": 5}
EXPOSURE_POINTS = {"unauthenticated": 25, "authenticated": 10,
                   "possibly_unauthenticated": 8, "possibly_authenticated": 4, "unknown": 0}
CAPABILITY_PENALTY = 10

SESSION_CHECK_RULE = "php.authz.session_check"
SESSION_CHECK_REASON = ('Without a login, this check compares 0 with an empty string. On PHP 8, 0 == "" is false, so the '
                        "check does not stop the visitor and the code behind it runs")
SESSION_CHECK_LIMITATIONS = [
    'On PHP 7, 0 == "" is true and this check works. The scan does not know the PHP version of the server.',
    "The scan does not decide what the code behind the check shows or changes.",
]

URL_CHECK_RULE = "php.authz.url_exception"
URL_CHECK_REASON = ("The check stops a visitor only if the URL does not have a text. The visitor chooses this part of the "
                    "URL: page.php/index.php can run page.php, and PHP_SELF then contains index.php")
URL_CHECK_LIMITATIONS = [
    "The web server must accept text after the file name of a PHP page. Apache with mod_php does this by default.",
    "The scan does not decide what the pages behind the check show or change.",
]

REDIRECT_CHECK_RULE = "php.authz.redirect_without_exit"
REDIRECT_CHECK_REASON = ("Without a login, this check sends a redirect, but it does not end the page. The code after the check "
                         "runs, and its output is in the response")
REDIRECT_CHECK_LIMITATIONS = ["The scan does not decide what the code after the check shows or changes."]

LIMITATIONS = [
    "Hook names, shortcode tags and callbacks are resolved from literals, and from bounded constant evaluation "
    "through variables, parameters filled by project callers, foreach over literal arrays, class constants, "
    "properties and functions returning literals (see hook_values.py); other dynamic names are diagnostics.",
    "Evaluated registrations are per caller and loop iteration; only simple guards such as if ($flag) are "
    "applied, so a hook registered under other runtime conditions may still be listed.",
    "Method calls on arbitrary receivers resolve only when the method name is unique in the project. "
    f"If the name has 2 to {MAX_CANDIDATES} declarations, the call gives only a \"possibly\" exposure, "
    "and never a guard or an authorization finding.",
    "Guards are collected from the handler and project callees up to 3 hops; ordering and branching are not modelled.",
    "A capability guard anywhere on that call tree suppresses authorization findings for the entry.",
    "Inheritance, imports and dynamic dispatch beyond the rules above are not resolved; $this->$name() with "
    "$name read from the request is expanded to the class's public methods, and $this->prop->m() resolves "
    "through a single $this->prop = new C() assignment.",
    "A likely login check is found by the name of the function or the session keys that it reads. The engine does not "
    "know if the function lets a visitor pass in another case, so the exposure is only \"possibly_authenticated\".",
    "A login check that compares 0 with an empty string is reported only if its other branch stops the page or "
    "redirects. Checks in class methods are not followed.",
    "Files with parse errors contribute registrations on a best-effort basis but no call graph.",
]


def _span(node: Node) -> dict:
    return {"start_byte": node.start_byte, "end_byte": node.end_byte,
            "start_line": node.start_point.row + 1, "end_line": node.end_point.row + 1}


def _contains(outer: dict, inner: dict) -> bool:
    return outer["start_byte"] <= inner["start_byte"] and inner["end_byte"] <= outer["end_byte"]


def _fold(name: str) -> str:
    return php_fold(name)


def _function_name(spelling: str) -> str:
    return _fold(spelling.lstrip("\\").rsplit("\\", 1)[-1])


def _split_method(spelling: str) -> tuple[str, str]:
    for separator in ("?->", "->", "::"):
        if separator in spelling:
            receiver, method = spelling.rsplit(separator, 1)
            return receiver.strip(), method.strip()
    return "", spelling


class _File:
    def __init__(self, path: str, data: bytes, parser: Parser):
        self.path = path
        self.data = data
        self.root = parser.parse(data).root_node
        self.error = None
        try:
            self.symbols = inspect_source(data)
        except Exception as exc:  # defensive: undecodable source
            self.symbols = None
            self.error = f"symbol extraction failed: {type(exc).__name__}"
        self.valid = bool(self.symbols and self.symbols.valid_ast)
        self.decls = self.symbols.declarations if self.symbols else []
        self.calls = sorted(self.symbols.calls, key=lambda c: c.span["start_byte"]) if self.valid else []
        self.starts = [c.span["start_byte"] for c in self.calls]
        self.by_span = {(d.span["start_byte"], d.span["end_byte"]): i
                        for i, d in enumerate(self.decls) if i}
        self.methods = [(d.span, d.name.rsplit("::", 1)[0]) for d in self.decls if d.kind == "method" and "::" in d.name]
        self.namespaces = self._namespaces()

    def _namespaces(self) -> list[tuple[int, int | None, str]]:
        found = []
        for child in self.root.named_children:
            if child.type != "namespace_definition":
                continue
            name = child.child_by_field_name("name")
            text = name.text.decode("utf-8", "replace") if name is not None else ""
            body = child.child_by_field_name("body")
            found.append((child.start_byte, child.end_byte if body is not None else None, text))
        return found

    def namespace_at(self, byte: int) -> str:
        current = ""
        for start, end, name in self.namespaces:
            if start <= byte and (end is None or byte < end):
                current = name
        return current

    def class_at(self, node: Node) -> str:
        parent = node.parent
        while parent is not None:
            if parent.type in CLASS_NODE_TYPES:
                name = parent.child_by_field_name("name")
                if name is None:
                    return ""
                text = name.text.decode("utf-8", "replace")
                ns = self.namespace_at(parent.start_byte)
                return f"{ns}\\{text}" if ns else text
            if parent.type == "anonymous_class":
                return ""
            parent = parent.parent
        return ""

    def enclosing_class(self, span: dict) -> str:
        best = None
        for method_span, class_name in self.methods:
            if _contains(method_span, span) and (
                    best is None or method_span["end_byte"] - method_span["start_byte"]
                    < best[0]["end_byte"] - best[0]["start_byte"]):
                best = (method_span, class_name)
        return best[1] if best else ""

    def text(self, node: Node) -> str:
        return self.data[node.start_byte:node.end_byte].decode("utf-8", "replace")


class _Project:
    def __init__(self, sources: list[tuple[str, bytes]]):
        parser = Parser(PHP)
        self.files: dict[str, _File] = {}
        self.diagnostics: list[str] = []
        for path, data in sorted(sources, key=lambda item: item[0]):
            if path in self.files:
                continue
            f = _File(path, data, parser)
            self.files[path] = f
            if f.error:
                self._diagnose(f"{path}: {f.error}")
            elif not f.valid:
                self._diagnose(f"{path}: parse error; call graph unavailable for this file")
        self.functions = defaultdict(list)
        self.methods = defaultdict(list)
        self.methods_short = defaultdict(list)
        self.methods_name = defaultdict(list)
        for path, f in self.files.items():
            if not f.valid:
                continue
            for index, decl in enumerate(f.decls):
                if not index:
                    continue
                unit = (path, index)
                if decl.kind == "function":
                    self.functions[_fold(decl.name)].append(unit)
                elif decl.kind == "method" and "::" in decl.name:
                    cls, method = decl.name.rsplit("::", 1)
                    self.methods[_fold(decl.name)].append(unit)
                    self.methods_short[(_fold(cls.rsplit("\\", 1)[-1]), _fold(method))].append(unit)
                    self.methods_name[_fold(method)].append(unit)
        self.method_classes = {cls for cls, _ in self.methods_short}
        self._callees: dict[tuple, list] = {}
        self._assumed_callees: dict[tuple, list] = {}
        self._unit_calls: dict[tuple, list] = {}
        self._parts: dict[str, bool] = {}
        self.login_checks: dict[tuple, bool] = {}
        self.scope_writes: dict[tuple, dict] = {}  # filled by page_conditions
        self.included_files: dict[str, set] = {}  # filled by page_conditions
        self.returned: dict[tuple, tuple] = {}  # {(unit, guest keys, php7): value}, filled by page_conditions
        self._values = None
        self._property_classes = None
        self._hook_units = None

    @property
    def values(self) -> Evaluator:
        if self._values is None:
            self._values = Evaluator(self)
        return self._values

    def is_part(self, path: str) -> bool:
        """True for a file that only runs when another file includes it."""
        if path not in self._parts:
            f = self.files[path]
            self._parts[path] = _script_entry(f, needs_read=False) is None
        return self._parts[path]

    def _diagnose(self, message: str) -> None:
        if len(self.diagnostics) < MAX_DIAGNOSTICS:
            self.diagnostics.append(message)

    # -- units ----------------------------------------------------------
    def decl(self, unit: tuple[str, int]):
        return self.files[unit[0]].decls[unit[1]]

    def unit_span(self, unit) -> dict:
        return self.decl(unit).span

    def unit_calls(self, unit) -> list:
        cached = self._unit_calls.get(unit)
        if cached is not None:
            return cached
        f = self.files[unit[0]]
        if not f.valid:
            result = []
        elif unit[1] == 0:
            result = [c for c in f.calls if c.caller == 0]
        else:
            span = f.decls[unit[1]].span
            lo = bisect_left(f.starts, span["start_byte"])
            hi = bisect_right(f.starts, span["end_byte"])
            result = [c for c in f.calls[lo:hi] if c.span["end_byte"] <= span["end_byte"]]
        self._unit_calls[unit] = result
        return result

    # -- lookups --------------------------------------------------------
    @staticmethod
    def _unique(units: list):
        return units[0] if len(set(units)) == 1 else None

    def lookup_function(self, candidates) -> tuple | None:
        for candidate in candidates:
            units = self.functions.get(_fold(candidate.lstrip("\\")))
            if units:
                return units[0]
        return None

    def lookup_method(self, class_candidates: list[str], method: str):
        for candidate in class_candidates:
            units = self.methods.get(_fold(f"{candidate.lstrip(chr(92))}::{method}"))
            if units:
                return units[0]
        if class_candidates:
            short = _fold(class_candidates[-1].rsplit("\\", 1)[-1])
            units = self.methods_short.get((short, _fold(method)))
            if units:
                return self._unique(units)
        return None

    def method_by_name(self, method: str):
        units = self.methods_name.get(_fold(method))
        return self._unique(units) if units else None

    def property_class(self, cls: str, prop: str) -> tuple[str, str] | None:
        """(class spelling, namespace) when ``$this->prop = new C(...)`` assigns one class in ``cls``."""
        if self._property_classes is None:
            found = defaultdict(set)
            for f in self.files.values():
                for node in _walk(f.root) if f.valid else ():
                    if node.type != "assignment_expression":
                        continue
                    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                    if (left is None or right is None or left.type != "member_access_expression"
                            or right.type != "object_creation_expression"
                            or f.text(left.child_by_field_name("object")) != "$this"):
                        continue
                    name = left.child_by_field_name("name")
                    created = [c for c in right.named_children if c.type in {"name", "qualified_name"}]
                    if name is not None and created:
                        found[(_fold(f.class_at(node)), f.text(name))].add(
                            (f.text(created[0]), f.namespace_at(node.start_byte)))
            self._property_classes = found
        classes = self._property_classes.get((_fold(cls), prop), ())
        return next(iter(classes)) if len(classes) == 1 else None

    def resolve_call(self, f: _File, call):
        if call.mode == "function":
            return self.lookup_function(call.candidates)
        receiver, method = _split_method(call.spelling)
        if call.candidates and "::" in call.candidates[0]:
            cls, name = call.candidates[0].rsplit("::", 1)
            return self.lookup_method([cls], name) or self.method_by_name(name)
        folded = _fold(receiver)
        if folded in {"$this", "self", "static"}:
            cls = f.enclosing_class(call.span)
            found = self.lookup_method([cls], method) if cls else None
            return found or self.method_by_name(method)
        if folded.endswith("wpdb") or folded == "parent":
            return None
        property_match = re.fullmatch(r"\$this->(\w+)", receiver)
        created = self.property_class(f.enclosing_class(call.span), property_match[1]) if property_match else None
        if created:
            found = self.lookup_method(self.class_candidates(*created), method)
            if found:
                return found
        return self.method_by_name(method)

    def callees(self, unit) -> list[tuple[tuple, object]]:
        cached = self._callees.get(unit)
        if cached is not None:
            return cached
        f = self.files[unit[0]]
        found = []
        for call in self.unit_calls(unit):
            target = self.resolve_call(f, call)
            if target is not None:
                found.append((target, call))
            elif call.mode == "function" and _function_name(call.spelling) in HOOK_RUN_FUNCTIONS:
                found.extend((callback, call) for callback in self.hook_callbacks(f, call))
        self._callees[unit] = found
        return found

    def assumed_callees(self, unit) -> list[tuple[tuple, object]]:
        """(candidate, call) for each ambiguous method call that has at most MAX_CANDIDATES candidates."""
        cached = self._assumed_callees.get(unit)
        if cached is not None:
            return cached
        f = self.files[unit[0]]
        found = []
        for call in self.unit_calls(unit):
            if call.mode == "function" or self.resolve_call(f, call) is not None:
                continue
            receiver, method = _split_method(call.spelling)
            if _fold(receiver) == "parent" or _fold(receiver).endswith("wpdb"):
                continue
            if call.candidates and "::" in call.candidates[0] \
                    and _fold(receiver.rsplit("\\", 1)[-1]) not in self.method_classes:
                continue  # the call names a class outside the project
            candidates = self.methods_name.get(_fold(method), [])
            if len(candidates) <= MAX_CANDIDATES:
                found.extend((candidate, call) for candidate in candidates)
        self._assumed_callees[unit] = found
        return found

    def hook_callbacks(self, f: _File, call) -> list:
        """Project callbacks registered for the literal hook name a do_action/apply_filters call runs."""
        node = f.root.descendant_for_byte_range(call.span["start_byte"], call.span["end_byte"])
        while node is not None and node.type not in CALL_NODE_TYPES:
            node = node.parent
        args = _arguments(node) if node is not None else []
        name = self.string_value(f, args[0]) if args else None
        if name is None:
            return []
        if self._hook_units is None:
            self._hook_units = defaultdict(list)
            for path, other in self.files.items():
                for registration in _walk(other.root) if other.valid else ():
                    if registration.type != "function_call_expression":
                        continue
                    kind, function = _call_name(other, registration)
                    arguments = _arguments(registration)
                    hook = self.string_value(other, arguments[0]) if arguments else None
                    if kind != "function" or function not in {"add_action", "add_filter"} or hook is None \
                            or len(arguments) < 2:
                        continue
                    _, callback = self.resolve_callback(other, arguments[1],
                                                        other.namespace_at(registration.start_byte),
                                                        other.class_at(registration))
                    if callback is not None and callback not in self._hook_units[hook]:
                        self._hook_units[hook].append(callback)
        return self._hook_units.get(name, [])[:MAX_HOOK_CALLBACKS]

    def reach(self, unit, assumed: bool = False) -> dict:
        """Breadth-first closure: unit -> (hops, parent unit, call from parent).

        ``assumed`` also follows every candidate of an ambiguous method call.
        """
        seen = {unit: (0, None, None)}
        queue = deque([unit])
        while queue:
            current = queue.popleft()
            hops = seen[current][0]
            if hops >= MAX_HOPS:
                continue
            edges = self.callees(current)
            if assumed:
                edges = edges + self.assumed_callees(current)
            for target, call in edges:
                if target not in seen:
                    seen[target] = (hops + 1, current, call)
                    queue.append(target)
        return seen

    def assumed_reach(self, unit) -> list[dict]:
        """Units that only an assumed path reaches, with the ambiguous calls on that path."""
        proven, reach = self.reach(unit), self.reach(unit, assumed=True)
        items = []
        for target, (hops, _, _) in reach.items():
            if target in proven:
                continue
            guesses = [f"{_clip(call.spelling, 60)}() at {parent[0]}:{call.span['start_line']} "
                       f"runs {self.decl(child).name}()"
                       for parent, call, child in _chain(reach, target)
                       if (child, call) in self.assumed_callees(parent)]
            items.append({"path": target[0], "span": dict(self.unit_span(target)), "hops": hops,
                          "guesses": guesses})
        return items

    # -- text helpers ---------------------------------------------------
    def string_value(self, f: _File, node: Node | None) -> str | None:
        if node is None:
            return None
        if node.type == "string":
            raw = f.data[node.start_byte + 1:node.end_byte - 1].decode("utf-8", "replace")
            return raw.replace("\\\\", "\\").replace("\\'", "'")
        if node.type == "encapsed_string":
            if any(c.type not in {"string_content", "escape_sequence"} for c in node.named_children):
                return None
            raw = f.data[node.start_byte + 1:node.end_byte - 1].decode("utf-8", "replace")
            return raw.replace("\\\\", "\\").replace('\\"', '"')
        return None

    def literal_prefix(self, f: _File, node: Node | None) -> tuple[str, bool]:
        """Leading literal text of a string expression and whether it is the whole value."""
        if node is None:
            return "", False
        value = self.string_value(f, node)
        if value is not None:
            return value, True
        if node.type == "encapsed_string":
            prefix = ""
            for child in node.named_children:
                if child.type == "string_content":
                    prefix += f.text(child)
                else:
                    break
            return prefix, False
        if node.type == "binary_expression":
            operator = node.child_by_field_name("operator")
            if operator is not None and f.text(operator) == ".":
                left, complete = self.literal_prefix(f, node.child_by_field_name("left"))
                if not complete:
                    return left, False
                right, right_complete = self.literal_prefix(f, node.child_by_field_name("right"))
                return left + right, right_complete
        if node.type == "parenthesized_expression" and node.named_children:
            return self.literal_prefix(f, node.named_children[0])
        return "", False

    # -- callbacks ------------------------------------------------------
    @staticmethod
    def class_candidates(raw: str, namespace: str, *, literal: bool = False) -> list[str]:
        raw = raw.strip()
        if raw.startswith("\\"):
            return [raw[1:]]
        if literal or not namespace:
            return [raw]
        return [f"{namespace}\\{raw}", raw]

    def resolve_callback(self, f: _File, node: Node | None, namespace: str, cls: str):
        """Return (spelling, unit | None) for a callable expression."""
        if node is None:
            return "", None
        while node.type == "parenthesized_expression" and node.named_children:
            node = node.named_children[0]
        spelling = f.text(node)
        if node.type in {"anonymous_function", "arrow_function"}:
            index = f.by_span.get((node.start_byte, node.end_byte))
            return "{closure}", (f.path, index) if index else None
        value = self.string_value(f, node)
        if value is not None:
            return value, self._resolve_string_callable(value, namespace)
        if node.type == "array_creation_expression":
            return spelling, self._resolve_array_callable(f, node, namespace, cls)
        if node.type in {"function_call_expression", "member_call_expression",
                         "scoped_call_expression"} and "..." in spelling[-8:]:
            return spelling, self._resolve_first_class(f, node, namespace, cls)
        return spelling, None

    def _resolve_string_callable(self, value: str, namespace: str):
        if "::" in value:
            cls, method = value.rsplit("::", 1)
            return self.lookup_method(self.class_candidates(cls, namespace, literal=True), method)
        name = value.lstrip("\\")
        candidates = [name]
        if namespace and "\\" not in name:
            candidates.append(f"{namespace}\\{name}")
        return self.lookup_function(candidates)

    def _resolve_first_class(self, f: _File, node: Node, namespace: str, cls: str):
        if node.type == "function_call_expression":
            name = node.child_by_field_name("function")
            if name is not None and name.type in {"name", "qualified_name"}:
                return self.lookup_function(self.class_candidates(f.text(name), namespace))
            return None
        name = node.child_by_field_name("name")
        scope = node.child_by_field_name("object") or node.child_by_field_name("scope")
        if name is None or scope is None:
            return None
        method = f.text(name)
        receiver = _fold(f.text(scope))
        if receiver in {"$this", "self", "static"}:
            return (self.lookup_method([cls], method) if cls else None) or self.method_by_name(method)
        if scope.type in {"name", "qualified_name"}:
            return self.lookup_method(self.class_candidates(f.text(scope), namespace), method)
        return self.method_by_name(method)

    def _resolve_array_callable(self, f: _File, node: Node, namespace: str, cls: str):
        items = [c.named_children[-1] for c in node.named_children
                 if c.type == "array_element_initializer" and c.named_children]
        if len(items) != 2:
            return None
        target, method_node = items
        method = self.string_value(f, method_node)
        if not method or "::" in method:
            return None
        text = f.text(target)
        folded = _fold(text)
        if target.type == "variable_name":
            if folded == "$this" and cls:
                return self.lookup_method([cls], method) or self.method_by_name(method)
            return self.method_by_name(method)
        if folded == "__class__":
            return (self.lookup_method([cls], method) if cls else None) or self.method_by_name(method)
        if target.type == "class_constant_access_expression":
            parts = target.named_children
            if len(parts) == 2 and f.text(parts[1]).lower() == "class":
                scope = f.text(parts[0])
                if _fold(scope) in {"self", "static"}:
                    return (self.lookup_method([cls], method) if cls else None) or self.method_by_name(method)
                return self.lookup_method(self.class_candidates(scope, namespace), method)
            return None
        if target.type == "object_creation_expression":
            names = [c for c in target.named_children if c.type in {"name", "qualified_name"}]
            if names:
                return (self.lookup_method(self.class_candidates(f.text(names[0]), namespace), method)
                        or self.method_by_name(method))
            return self.method_by_name(method)
        class_text = self.string_value(f, target)
        if class_text is not None:
            return self.lookup_method(self.class_candidates(class_text, namespace, literal=True), method)
        if target.type in {"name", "qualified_name"}:
            return self.lookup_method(self.class_candidates(text, namespace), method)
        return self.method_by_name(method)

    def first_argument_text(self, f: _File, span: dict) -> str | None:
        node = f.root.descendant_for_byte_range(span["start_byte"], span["end_byte"])
        while node is not None and node.type not in CALL_NODE_TYPES:
            node = node.parent
        if node is None:
            return None
        arguments = node.child_by_field_name("arguments")
        if arguments is None:
            return None
        for argument in arguments.named_children:
            if argument.type == "argument":
                return f.text(argument)
        return None


# -- argument helpers -----------------------------------------------------

def _arguments(node: Node) -> list[Node]:
    arguments = node.child_by_field_name("arguments")
    result = []
    if arguments is None:
        return result
    for argument in arguments.named_children:
        if argument.type != "argument":
            continue
        children = [c for c in argument.named_children if c.type != "comment"]
        if children:
            result.append(children[-1])
    return result


def _array_items(node: Node):
    """Yield (key_node | None, value_node) for each element of an array literal."""
    for element in node.named_children:
        if element.type != "array_element_initializer":
            continue
        children = [c for c in element.named_children if c.type != "comment"]
        if len(children) == 2:
            yield children[0], children[1]
        elif len(children) == 1:
            yield None, children[0]


def _walk(root: Node):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def _call_name(f: _File, node: Node) -> tuple[str, str]:
    """Return (kind, folded name) where kind is 'function' or 'method'."""
    if node.type == "function_call_expression":
        target = node.child_by_field_name("function")
        if target is not None and target.type in {"name", "qualified_name"}:
            return "function", _function_name(f.text(target))
    elif node.type in {"member_call_expression", "nullsafe_member_call_expression"}:
        target = node.child_by_field_name("name")
        if target is not None and target.type == "name":
            return "method", _fold(f.text(target))
    return "", ""


def _stable_id(prefix: str, length: int, *parts) -> str:
    digest = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()
    return prefix + digest[:length]


# -- discovery ------------------------------------------------------------

def _classify_hook(hook: str) -> tuple[str, bool | None]:
    folded = _fold(hook)
    if folded.startswith("wp_ajax_nopriv_"):
        return "wp_ajax_nopriv", True
    if folded.startswith("wp_ajax_"):
        return "wp_ajax", False
    if folded.startswith("admin_post_nopriv_"):
        return "admin_post_nopriv", True
    if folded.startswith("admin_post_"):
        return "admin_post", False
    return "wp_hook", True if folded in UNAUTH_HOOKS else None


def _label(f: _File, node: Node, arg_nodes: list[Node], keep: int) -> str:
    name = node.child_by_field_name("function") or node.child_by_field_name("name")
    shown = ", ".join(f.text(a) for a in arg_nodes[:keep])
    base = f.text(name) if name is not None else "call"
    return f"{base}({shown}, …)" if shown else f"{base}(…)"


def _script_entry(f: _File, needs_read: bool = True):
    """Return the first top-level request read when the file is a directly reachable script.

    Without ``needs_read``, the first statement is enough when nothing reads the request.
    """
    statements = []
    for child in f.root.named_children:
        if child.type == "namespace_definition":
            body = child.child_by_field_name("body")
            statements.extend(body.named_children if body is not None else [])
        else:
            statements.append(child)
    guarded, first = False, None
    alone = True  # no earlier code can define the constant that a guard asks for
    for statement in statements:
        if statement.type in SKIP_FOR_SCRIPT or statement.type in {"php_tag", "text", "comment", "text_interpolation"}:
            continue
        first = first or statement
        read = None
        stack = [statement]
        while stack and read is None:
            node = stack.pop()
            if node.type in SKIP_FOR_SCRIPT:
                continue
            if node.type == "variable_name" and f.text(node).lstrip("$") in SUPERGLOBALS:
                read = node
                break
            stack.extend(reversed(node.named_children))
        if read is not None:
            return None if guarded else read
        chunk = f.data[statement.start_byte:statement.end_byte]
        if len(chunk) <= 400 and EXIT_WORD.search(chunk) and (
                DIRECT_ACCESS.search(chunk) or alone and PART_GUARD.match(chunk)
                and not re.match(rb"if\s*\(\s*defined", chunk)):
            guarded = True
        alone = alone and not re.search(rb"\b(?:include|require|define)(?:_once)?\b", chunk)
    return None if needs_read or guarded else first


def _wrapper_guard_names(project: _Project, method: str) -> set[str]:
    """Functions that every project method with this name calls directly (empty when there is none)."""
    units = project.methods_name.get(_fold(method), [])
    called = [{_function_name(c.spelling) for c in project.unit_calls(unit) if c.mode == "function"}
              for unit in units]
    return set.intersection(*called) if called else set()


def _collect_guards(project: _Project, reach: dict, permission_unit=None) -> dict:
    """Guards in the reached units; a permission callback's own capability checks are what is being decided."""
    found = {"nonce": {}, "capability": {}, "logged_in": {}}
    guard_sets = (("nonce", NONCE_FUNCTIONS), ("capability", CAPABILITY_FUNCTIONS),
                  ("logged_in", LOGGED_IN_FUNCTIONS))
    for unit in reach:
        path = unit[0]
        for call in project.unit_calls(unit):
            if call.mode == "function":
                names_called = {_function_name(call.spelling)}
            elif project.resolve_call(project.files[path], call) is None:
                names_called = _wrapper_guard_names(project, _split_method(call.spelling)[1])
            else:
                continue
            for key, names in guard_sets:
                if names_called & names and not (unit == permission_unit and key != "nonce"):
                    found[key][(path, call.span["start_byte"])] = {"path": path, "span": dict(call.span)}
    return {key: [value for _, value in sorted(items.items())] for key, items in found.items()}


def _request_dispatch(project: _Project, unit) -> tuple[str, list[tuple]] | None:
    """(call spelling, units) when a method runs ``$this->$name()`` with ``$name`` read from the request.

    The units are every public, non-static, non-magic method of the handler's class except the handler.
    """
    node = project.values.unit_node(unit)
    f = project.files[unit[0]]
    cls = f.enclosing_class(project.unit_span(unit))
    if node is None or not cls:
        return None
    from_request = set()
    for n in _walk(node):
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if (n.type == "assignment_expression" and left is not None and right is not None
                and REQUEST_READ.search(f.data, right.start_byte, right.end_byte)):
            from_request.add(f.text(left))
    for call in _walk(node):
        if call.type != "member_call_expression":
            continue
        name = call.child_by_field_name("name")
        if (name is not None and name.type == "variable_name" and f.text(name) in from_request
                and _fold(f.text(call.child_by_field_name("object"))) in {"$this", "self", "static"}):
            methods = [(path, index) for path, file in project.files.items() if file.valid
                       for index, d in enumerate(file.decls) if index and d.kind == "method"
                       and d.name.rsplit("::", 1)[0] == cls and d.public and not d.static
                       and not d.name.rsplit("::", 1)[1].startswith("__") and (path, index) != unit]
            return f"{f.text(call.child_by_field_name('object'))}->{f.text(name)}()", methods
    return None


def _session_spans(project: _Project, page_unit: tuple[str, int], reach: dict, guest: frozenset) -> list[dict]:
    """Code that the page runs only with a session: blocks of code, and functions that only such code calls.

    A function that open code also calls is not listed, and neither is code whose call is not known.
    """
    page = page_unit[0]
    spans, guarded = [], {}

    def add(path, first, last, keys):
        spans.append({"path": path, "span": {"start_byte": first["start_byte"], "end_byte": last["end_byte"],
                                             "start_line": first["start_line"], "end_line": last["end_line"]},
                      "keys": sorted(keys)})

    opened = {page_unit}
    queue = deque([page_unit])
    while queue:
        unit = queue.popleft()
        f = project.files[unit[0]]
        scope = f.root if not unit[1] else project.values.unit_node(unit)
        if scope is None:
            continue
        regions, includes = session_regions(project, f, scope, page, guest)
        for first, last, keys in regions:
            add(f.path, _span(first), _span(last), keys)
        targets = [(path, 0) for path in includes]
        for target, call in project.callees(unit):
            keys = [k for first, last, k in regions
                    if first.start_byte <= call.span["start_byte"] and call.span["end_byte"] <= last.end_byte]
            if keys:
                guarded.setdefault(target, set()).update(*keys)
            else:
                targets.append(target)
        for target in targets:
            if target not in opened:
                opened.add(target)
                queue.append(target)

    for unit, (_, parent, _) in reach.items():  # a parent comes before its callees
        if unit in opened:
            continue
        keys = guarded.setdefault(unit, set())
        keys.update(guarded.get(parent, ()))
        if keys:
            add(unit[0], project.unit_span(unit), project.unit_span(unit), keys)
    return sorted(spans, key=lambda item: (item["path"], item["span"]["start_byte"], item["span"]["end_byte"]))


def _login_gate(project: _Project, page: str) -> tuple[int, str] | None:
    """(end byte, text) of the first login check of a page that cannot be proven, or None.

    The check is a statement at the top level of the page that always runs: a call of a project function that can end
    the request, an ``if`` that stops the page when a project function says no, or an include of a file with such
    a check. The function must read a session key or have the name of a login check. A page that reads a password
    is probably the login itself, so it stays open.
    """
    f = project.files[page]
    if any(reads_password(project, f, node) for node in _walk(f.root)):
        return None
    return _file_gate(project, page, page, frozenset())


def _file_gate(project: _Project, path: str, page: str, seen: frozenset) -> tuple[int, str] | None:
    f = project.files[path]
    if not f.valid or path in seen or len(seen) > MAX_GUARD_DEPTH:
        return None
    calls = {(call.span["start_byte"], call.span["end_byte"]): call for call in project.unit_calls((path, 0))}

    def checks(node, must_exit):
        """The spelling of the first call in ``node`` that asks a login check."""
        for inner in _walk(node):
            call = _call_at(calls, inner)
            unit = _one_target(project, f, call)
            if unit is not None and _is_login_check(project, unit, must_exit):
                return call.spelling
        return None

    for statement in f.root.named_children:
        if statement.type == "expression_statement" and statement.named_children:
            expression = statement.named_children[0]
            if expression.type in INCLUDES:
                target = included(project, f, expression, page)
                gate = _file_gate(project, target, page, seen | {path}) if target else None
                if gate:
                    return statement.end_byte, gate[1]
            else:
                spelling = checks(expression, True)
                if spelling:
                    return statement.end_byte, f"{_clip(spelling, 60)}() at {path}:{statement.start_point.row + 1}"
        elif statement.type == "if_statement":
            body = statement.child_by_field_name("body")
            if body is None or not (stops(body, path == page) or _ends(project, f, calls, body)):
                continue
            denied = _denied(f, statement.child_by_field_name("condition"))
            spelling = next(filter(None, (checks(node, False) for node in denied)), None)
            if spelling:
                return statement.end_byte, f"{_clip(spelling, 60)}() at {path}:{statement.start_point.row + 1}"
    return None


def _denied(f: _File, condition: Node) -> list[Node]:
    """The parts of a condition that make it true when they say no: ``!check()``, ``check() == false``.

    With ``&&``, another part can let the visitor pass, so nothing is certain.
    """
    while condition.type == "parenthesized_expression" and condition.named_children:
        condition = condition.named_children[0]
    if condition.type == "unary_op_expression" and f.text(condition).startswith("!"):
        return [condition.named_children[-1]]
    if condition.type != "binary_expression":
        return []
    operator = f.text(condition.child_by_field_name("operator")).lower()
    sides = [condition.child_by_field_name("left"), condition.child_by_field_name("right")]
    if operator in ("||", "or"):
        return [node for side in sides for node in _denied(f, side)]
    if operator in ("==", "==="):
        return [side for side, other in (sides, sides[::-1]) if f.text(other).lower() == "false"]
    return []


def _call_at(calls: dict, node: Node):
    """The call site of a call node. The span of a call site is the called name, without the arguments."""
    arguments = node.child_by_field_name("arguments") if node.type in CALL_NODE_TYPES else None
    name = arguments.prev_sibling if arguments is not None else None
    return calls.get((node.start_byte, name.end_byte)) if name is not None else None


def _gated_spans(project: _Project, page_unit, reach: dict, start: int) -> list[dict]:
    """The page after its login check, and the functions that no earlier code of the page calls."""
    f = project.files[page_unit[0]]
    before, queue = set(), deque([page_unit])
    while queue:
        unit = queue.popleft()
        targets = [target for target, call in project.callees(unit)
                   if unit != page_unit or call.span["end_byte"] <= start]
        if not unit[1]:  # the open code of a file that is included before the check runs too
            targets += [(path, 0) for node in _walk(project.files[unit[0]].root)
                        if node.type in INCLUDES and (unit != page_unit or node.end_byte <= start)
                        for path in [included(project, project.files[unit[0]], node, f.path)] if path]
        for target in targets:
            if target not in before:
                before.add(target)
                queue.append(target)
    page = {"start_byte": start, "end_byte": len(f.data)}
    return [{"path": f.path, "span": page},
            *({"path": unit[0], "span": dict(project.unit_span(unit))} for unit in reach
              if unit != page_unit and unit not in before)]


def _included_parts(project: _Project, page: str, session: list[dict], gated: list[dict]) -> list[tuple[str, int]]:
    """(path, hops) of the files that a page includes and that a browser cannot run alone.

    A part that is included behind a login check is added to the spans of that check.
    """
    found, queue = {page: 0}, deque([page])
    while queue:
        path = queue.popleft()
        f = project.files[path]
        for node in _walk(f.root) if found[path] < MAX_HOPS else ():
            target = included(project, f, node, page) if node.type in INCLUDES else None
            if target is None or target in found or not project.is_part(target):
                continue
            found[target] = found[path] + 1
            queue.append(target)
            whole = _span(project.files[target].root)
            for spans in (session, gated):
                outer = next((item for item in spans if item["path"] == path and _contains(item["span"], _span(node))),
                             None)
                if outer:
                    spans.append({**outer, "path": target, "span": whole})
    return [(path, hops) for path, hops in found.items() if hops]


def _ends(project: _Project, f: _File, calls: dict, body: Node) -> bool:
    """True when the last statement of a branch calls a project function that can end the request."""
    last = body.named_children[-1] if body.type in {"compound_statement", "colon_block"} and body.named_children else body
    call = _call_at(calls, last.named_children[0]) \
        if last.type == "expression_statement" and last.named_children else None
    unit = _one_target(project, f, call)
    return unit is not None and _can_exit(project, unit)


def _one_target(project: _Project, f: _File, call):
    """The project function that a call runs, or None when the project declares the function more than once."""
    unit = project.resolve_call(f, call) if call is not None else None
    if unit is None or call.mode == "function" and len(set(project.functions[_fold(project.decl(unit).name)])) > 1:
        return None
    return unit


def _near_units(project: _Project, unit) -> list[tuple]:
    """The function and the project functions that it calls, up to ``MAX_GATE_HOPS`` calls away."""
    return [found for found, (hops, _, _) in project.reach(unit).items() if hops <= MAX_GATE_HOPS]


def _can_exit(project: _Project, unit) -> bool:
    span = project.unit_span
    return any(EXIT_WORD.search(project.files[u[0]].data, span(u)["start_byte"], span(u)["end_byte"])
               for u in _near_units(project, unit))


def _is_login_check(project: _Project, unit, must_exit: bool) -> bool:
    known = project.login_checks.get((unit, must_exit))
    if known is None:
        name = project.decl(unit).name.rsplit("::", 1)[-1]
        span = project.unit_span(unit)
        keys = [key.decode() for key in SESSION_KEY.findall(
            project.files[unit[0]].data, span["start_byte"], span["end_byte"])]
        known = not OTHER_CHECK.search(name) \
            and bool(LOGIN_NAME.search(name) or any(LOGIN_NAME.search(key) or key in LOGIN_KEYS for key in keys)) \
            and (not must_exit or _can_exit(project, unit))
        project.login_checks[unit, must_exit] = known
    return known


def discover_entry_points(sources: list[tuple[str, bytes]], outputs=()) -> dict:
    """``outputs``: files that print a stored value or have an open login check. The result then has ``output_pages``:
    entries for those of them that a browser can open although they read no request value."""
    project = _project_for(sources)
    entries: list[dict] = []
    unresolved = 0

    def make_entry(f, *, kind, hook, route, methods, unauthenticated, permission, registration_span,
                   spelling, unit, id_extra="", inference=None, dispatcher=None):
        nonlocal unresolved
        if unit is not None:
            decl = project.decl(unit)
            handler = {"spelling": spelling, "path": unit[0], "span": dict(decl.span),
                       "name": decl.name}
            reach = project.reach(unit)
        else:
            handler = {"spelling": spelling, "path": None, "span": None, "name": None}
            reach = {}
            unresolved += 1
        is_permission = (inference or {}).get("phase") == "permission_callback"
        guards = _collect_guards(project, {**project.reach(dispatcher), **reach} if dispatcher else reach,
                                 unit if is_permission else None)
        reach_items = sorted(({"path": u[0], "span": dict(project.unit_span(u)), "hops": hops}
                              for u, (hops, _, _) in reach.items()),
                             key=lambda item: (item["hops"], item["path"], item["span"]["start_byte"]))
        dispatch = _request_dispatch(project, unit) if unit is not None and dispatcher is None else None
        entries.append({
            "id": _stable_id("E", 12, kind, f.path, registration_span["start_byte"],
                             registration_span["end_byte"], hook, route, spelling, id_extra),
            "kind": kind, "hook": hook, "route": route, "methods": methods,
            "unauthenticated": unauthenticated, "permission_callback": permission,
            "registration": {"path": f.path, "span": registration_span},
            "handler": handler, "guards": guards, "reach": reach_items,
            "assumed_reach": project.assumed_reach(unit) if unit is not None else [],
            **({"inference": inference} if inference else {}),
        })
        if dispatch:
            # One entry per method the request can select, so guards of one method do not cover the others.
            for method_unit in dispatch[1]:
                make_entry(f, kind=kind, hook=hook, route=route, methods=methods, unauthenticated=unauthenticated,
                           permission=permission, registration_span=registration_span,
                           spelling=project.decl(method_unit).name, unit=method_unit,
                           id_extra=f"{id_extra}{project.decl(method_unit).name}",
                           inference={**(inference or {}), "dispatch": dispatch[0]}, dispatcher=unit)

    uses_session = any(b"_SESSION" in f.data for f in project.files.values())
    guest = guest_keys(project) if uses_session else frozenset()

    def script(path, f, read):
        """The entry of a page whose code starts to work at the node ``read``."""
        file_span = f.decls[0].span if f.decls else {"start_byte": 0, "end_byte": len(f.data),
                                                     "start_line": 1, "end_line": 1}
        unit = (path, 0) if f.valid else None
        reach = project.reach(unit) if unit else {}
        handler = {"spelling": "{main}", "path": path, "span": dict(file_span), "name": "{main}"}
        reach_items = sorted(({"path": u[0], "span": dict(project.unit_span(u)), "hops": hops,
                               **({"main_only": True} if u[1] == 0 else {})}
                              for u, (hops, _, _) in reach.items()),
                             key=lambda item: (item["hops"], item["path"], item["span"]["start_byte"]))
        if not reach_items:
            reach_items = [{"path": path, "span": dict(file_span), "hops": 0, "main_only": True}]
        registration = _span(read)
        session = _session_spans(project, unit, reach, guest) if unit and uses_session else []
        gate = _login_gate(project, path) if unit else None
        gated = _gated_spans(project, unit, reach, gate[0]) if gate else []
        for part, hops in _included_parts(project, path, session, gated) if unit else ():
            reach_items.append({"path": part, "span": _span(project.files[part].root), "hops": hops, "main_only": True})
        return {
            "id": _stable_id("E", 12, "script", path, registration["start_byte"], "", "", "{main}", ""),
            "kind": "script", "hook": None, "route": None, "methods": None,
            "unauthenticated": True, "permission_callback": None,
            "registration": {"path": path, "span": registration},
            "handler": handler, "guards": _collect_guards(project, reach), "reach": reach_items,
            "assumed_reach": project.assumed_reach(unit) if unit is not None else [],
            "functions": [decl.span for decl in f.decls[1:]] if f.valid else [],
            **({"session_spans": session} if session else {}),
            **({"login_gate": {"text": gate[1], "spans": gated}} if gate else {}),
        }

    for path, f in project.files.items():
        for node in _walk(f.root):
            if node.type in {"function_call_expression", "member_call_expression"}:
                kind, name = _call_name(f, node)
                if name not in REGISTRATION_FUNCTIONS:
                    continue
                if kind == "method" and name not in {"add_action", "add_filter"}:
                    continue
                _register(project, f, node, kind, name, make_entry)

        read = _script_entry(f)
        if read is not None:
            entries.append(script(path, f, read))

    entries.sort(key=lambda e: (e["registration"]["path"], e["registration"]["span"]["start_byte"], e["id"]))
    result = {"schema": SCHEMA, "entries": entries, "handlers_unresolved": unresolved,
              "diagnostics": list(project.diagnostics), "limitations": list(LIMITATIONS)}
    if outputs:
        known = {entry["registration"]["path"] for entry in entries if entry["kind"] == "script"}
        parts = {included(project, f, node, f.path) for f in project.files.values() for node in _walk(f.root)
                 if node.type in INCLUDES}
        pages = [(path, project.files[path]) for path in sorted(set(outputs) - known - parts) if path in project.files]
        starts = [(path, f, _script_entry(f, needs_read=False)) for path, f in pages]
        result["output_pages"] = [script(path, f, start) for path, f, start in starts if start is not None]
    return result


def _route_part(project: _Project, f: _File, node: Node) -> str | None:
    """A route namespace or path: a literal, or the single string a variable or concatenation evaluates to."""
    value = project.string_value(f, node)
    if value is not None:
        return value
    unit, scope = project.values.unit_of(f, node)
    try:
        values = {v for frame in project.values.frames(f, node, unit, scope, 0)
                  for v in project.values.eval(f, node, frame, scope, 0)}
    except Unknown:
        return None
    return values.pop() if len(values) == 1 and isinstance(next(iter(values)), str) else None


def _register(project: _Project, f: _File, node: Node, kind: str, name: str, make_entry) -> None:
    args = _arguments(node)
    namespace = f.namespace_at(node.start_byte)
    cls = f.class_at(node)
    span = _span(node)

    if name in {"add_action", "add_filter", "add_shortcode"}:
        if len(args) < 2:
            return
        hook_node, callback_node = args[0], args[1]
        if kind == "method":
            # plugin-boilerplate loader: $loader->add_action($hook, $component, 'method')
            if len(args) < 3 or project.string_value(f, args[2]) is None:
                return
            component = args[1]
            method = project.string_value(f, args[2])
            unit = None
            if _fold(f.text(component)) == "$this" and cls:
                unit = project.lookup_method([cls], method)
            unit = unit or project.method_by_name(method)
            spelling = f"{f.text(component)}, '{method}'"
        else:
            spelling, unit = project.resolve_callback(f, callback_node, namespace, cls)
        prefix, complete = project.literal_prefix(f, hook_node)
        if kind != "method" and (not complete or unit is None) and _register_evaluated(
                project, f, node, name, hook_node, callback_node, complete, make_entry):
            return
        if name == "add_shortcode":
            if not complete:
                project._diagnose(f"{f.path}:{span['start_line']}: add_shortcode with non-literal tag")
                return
            make_entry(f, kind="shortcode", hook=prefix, route=None, methods=None, unauthenticated=None,
                       permission=None, registration_span=span, spelling=spelling, unit=unit)
            return
        if not complete:
            entry_kind, unauth = _classify_hook(prefix)
            if prefix and entry_kind != "wp_hook":
                project._diagnose(f"{f.path}:{span['start_line']}: dynamic hook suffix after '{prefix}'")
                make_entry(f, kind=entry_kind, hook=prefix + "*", route=None, methods=None,
                           unauthenticated=unauth, permission=None, registration_span=span,
                           spelling=spelling, unit=unit)
            else:
                project._diagnose(f"{f.path}:{span['start_line']}: {name} with non-literal hook name")
            return
        entry_kind, unauth = _classify_hook(prefix)
        make_entry(f, kind=entry_kind, hook=prefix, route=None, methods=None, unauthenticated=unauth,
                   permission=None, registration_span=span, spelling=spelling, unit=unit)
        return

    # register_rest_route
    if len(args) < 3:
        return
    namespace_value = _route_part(project, f, args[0])
    route_value = _route_part(project, f, args[1])
    route = None
    if namespace_value is not None and route_value is not None:
        route = namespace_value.rstrip("/") + "/" + route_value.lstrip("/")
    definitions = []
    options = args[2]
    if options.type != "array_creation_expression":
        project._diagnose(f"{f.path}:{span['start_line']}: register_rest_route options are not a literal array")
        make_entry(f, kind="rest_route", hook=None, route=route, methods=None, unauthenticated=None,
                   permission=None, registration_span=span, spelling=f.text(options)[:80], unit=None)
        return
    items = list(_array_items(options))
    nested = [v for k, v in items if k is None and v.type == "array_creation_expression"]
    if nested:
        definitions = nested
    elif items:
        definitions = [options]
    for definition in definitions:
        keyed = {}
        for key, value in _array_items(definition):
            key_text = project.string_value(f, key) if key is not None else None
            if key_text is not None:
                keyed[_fold(key_text)] = value
        if "callback" not in keyed and "methods" not in keyed:
            continue
        callback = keyed.get("callback")
        spelling, unit = project.resolve_callback(f, callback, namespace, cls) if callback is not None else ("", None)
        permission_node = keyed.get("permission_callback")
        if permission_node is None:
            permission, unauth = "missing", True
        elif (project.string_value(f, permission_node) or "").lstrip("\\") == "__return_true":
            permission, unauth = "__return_true", True
        else:
            permission, unauth = "custom", None
        methods_node = keyed.get("methods")
        methods = None
        if methods_node is not None:
            methods = project.string_value(f, methods_node)
            if methods is None:
                methods = f.text(methods_node)
        registration = _span(definition) if definition is not options else span
        make_entry(f, kind="rest_route", hook=None, route=route, methods=methods,
                   unauthenticated=unauth, permission=permission, registration_span=registration,
                   spelling=spelling, unit=unit, id_extra=registration["start_byte"])
        if permission == "custom":
            # WordPress runs the permission callback for every request, anonymous ones included.
            permission_spelling, permission_unit = project.resolve_callback(f, permission_node, namespace, cls)
            if permission_unit is not None:
                make_entry(f, kind="rest_route", hook=None, route=route, methods=methods,
                           unauthenticated=True, permission="custom", registration_span=registration,
                           spelling=permission_spelling, unit=permission_unit,
                           id_extra=f"{registration['start_byte']}permission",
                           inference={"phase": "permission_callback"})


INFERENCE_NOTE = ("Evaluated statically from literals; each project caller and loop iteration is a separate "
                  "context and registrations under a literally false guard are dropped.")


def _clip(text: str, limit: int = 120) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _register_evaluated(project: _Project, f: _File, node: Node, name: str, hook_node: Node,
                        callback_node: Node, complete: bool, make_entry) -> bool:
    """Register entries for a hook name or callback found by bounded constant evaluation."""
    values, partial = project.values.registrations(f, node, hook_node, callback_node)
    if not values or (complete and all(unit is None for _, _, unit in values)):
        return False
    span = _span(node)
    for hook, spelling, unit in values:
        inference = {
            "hook_expression": None if complete else _clip(f.text(hook_node)),
            "callback_expression": _clip(f.text(callback_node)),
            "handler_evaluated": unit is not None and project.resolve_callback(
                f, callback_node, f.namespace_at(node.start_byte), f.class_at(node))[1] != unit,
            "partial": partial, "note": INFERENCE_NOTE,
        }
        extra = project.decl(unit).name if unit is not None else ""
        if name == "add_shortcode":
            make_entry(f, kind="shortcode", hook=hook, route=None, methods=None, unauthenticated=None,
                       permission=None, registration_span=span, spelling=spelling, unit=unit,
                       id_extra=extra, inference=inference)
            continue
        entry_kind, unauth = _classify_hook(hook)
        make_entry(f, kind=entry_kind, hook=hook, route=None, methods=None, unauthenticated=unauth,
                   permission=None, registration_span=span, spelling=spelling, unit=unit,
                   id_extra=extra, inference=inference)
    if partial:
        project._diagnose(f"{f.path}:{span['start_line']}: {name} evaluated in some calling contexts only")
    return True


# -- authorization findings ------------------------------------------------

def _state_change_name(call) -> str | None:
    if call.mode == "function":
        name = _function_name(call.spelling)
        return name if name in STATE_FUNCTIONS else None
    receiver, method = _split_method(call.spelling)
    method = _fold(method)
    if method in ANY_RECEIVER_METHODS:
        return method
    if method in WPDB_METHODS and _fold(receiver).endswith("wpdb"):
        return f"wpdb->{method}"
    return None


def _discloses_secret(project: _Project, f: _File, call) -> bool:
    """A wp_send_json* call whose argument names an API key, secret, password or token."""
    if call.mode != "function" or _function_name(call.spelling) not in JSON_RESPONSE_FUNCTIONS:
        return False
    argument = project.first_argument_text(f, call.span)
    return argument is not None and bool(SECRET_NAME.search(argument))


def _reads_request(project: _Project, reach: dict) -> bool:
    for unit in reach:
        f = project.files[unit[0]]
        if unit[1] == 0:
            if _script_entry(f) is not None:
                return True
            continue
        span = f.decls[unit[1]].span
        if REQUEST_READ.search(f.data, span["start_byte"], span["end_byte"]):
            return True
    return False


CONDITION_NODES = frozenset({"if_statement", "else_if_clause", "switch_statement", "while_statement",
                             "conditional_expression"})


def _call_uses_request(project: _Project, unit, call) -> bool:
    """True when the call's arguments, or a condition enclosing it in its function, read the request.

    A condition that tests a local variable assigned from a request read counts as a request read.
    """
    scope = project.values.unit_node(unit)
    if scope is None:
        return False
    f = project.files[unit[0]]
    from_request = {f.text(n.child_by_field_name("left")) for n in _walk(scope)
                    if n.type == "assignment_expression" and n.child_by_field_name("left") is not None
                    and n.child_by_field_name("right") is not None
                    and REQUEST_READ.search(f.data, n.child_by_field_name("right").start_byte,
                                            n.child_by_field_name("right").end_byte)}
    node = scope.descendant_for_byte_range(call.span["start_byte"], call.span["end_byte"])
    while node is not None and node.type not in CALL_NODE_TYPES:
        node = node.parent
    if node is None:
        return False
    arguments = node.child_by_field_name("arguments")
    if arguments is not None and REQUEST_READ.search(f.data, arguments.start_byte, arguments.end_byte):
        return True
    for parent in _ancestors(node, scope):
        condition = parent.child_by_field_name("condition") if parent.type in CONDITION_NODES else None
        if condition is None:
            continue
        if REQUEST_READ.search(f.data, condition.start_byte, condition.end_byte):
            return True
        text = f.text(condition)
        if any(re.search(re.escape(name) + r"\b", text) for name in from_request):
            return True
    return False


def _ancestors(node: Node, stop: Node):
    parent = node.parent
    while parent is not None and parent != stop:
        yield parent
        parent = parent.parent


def _state_change_uses_request(project: _Project, target, call, chain: list[tuple]) -> bool:
    """The state-change call, or any call site on the chain from the handler, depends on request data."""
    return (_call_uses_request(project, target, call)
            or any(_call_uses_request(project, parent, via) for parent, via, _ in chain))


_PROJECT_CACHE: dict = {}


def _project_for(sources: list[tuple[str, bytes]]) -> _Project:
    key = tuple(sorted((path, hashlib.sha1(data).hexdigest()) for path, data in sources))
    cached = _PROJECT_CACHE.get("project")
    if cached is not None and cached[0] == key:
        return cached[1]
    project = _Project(sources)
    _PROJECT_CACHE["project"] = (key, project)
    return project


def _scope_of(entry: dict, project: _Project) -> dict:
    handler = entry["handler"]
    if entry["kind"] == "script":
        kind = "file"
    else:
        decl = project.decl((handler["path"], project.files[handler["path"]].by_span[
            (handler["span"]["start_byte"], handler["span"]["end_byte"])]))
        kind = decl.kind
    return {"path": handler["path"], "name": handler["name"], "kind": kind, "span": dict(handler["span"])}


def _entry_label(entry: dict) -> str:
    return {"wp_ajax": "wp_ajax", "wp_ajax_nopriv": "unauthenticated wp_ajax",
            "admin_post": "admin_post", "admin_post_nopriv": "unauthenticated admin_post",
            "rest_route": "REST route", "wp_hook": "WordPress hook", "script": "script",
            "shortcode": "shortcode"}.get(entry["kind"], entry["kind"])


def authorization_findings(sources: list[tuple[str, bytes]], entries: dict) -> list[dict]:
    project = _project_for(sources)
    findings: dict[str, dict] = {}
    for entry in entries.get("entries", []):
        handler = entry["handler"]
        if handler["path"] is None or handler["path"] not in project.files:
            continue
        f = project.files[handler["path"]]
        if entry["kind"] == "script":
            unit = (handler["path"], 0)
        else:
            index = f.by_span.get((handler["span"]["start_byte"], handler["span"]["end_byte"]))
            if index is None:
                continue
            unit = (handler["path"], index)
        kind = entry["kind"]
        unauth = entry["unauthenticated"]
        authenticated_form = kind in {"wp_ajax", "admin_post"}
        wants_authz = unauth is True or authenticated_form
        wants_csrf = authenticated_form or (kind == "wp_hook" and entry["hook"] == "admin_init")
        if kind == "rest_route" and entry["permission_callback"] == "custom":
            continue
        if not wants_authz and not wants_csrf:
            continue
        reach = project.reach(unit)
        if kind in {"wp_hook"} and not _reads_request(project, reach):
            continue
        has_capability = bool(entry["guards"]["capability"])
        has_nonce = bool(entry["guards"]["nonce"])
        changes = []
        for target, (hops, _, _) in reach.items():
            tf = project.files[target[0]]
            for call in project.unit_calls(target):
                name = _state_change_name(call)
                if name is None and _discloses_secret(project, tf, call):
                    changes.append((target, call, call.spelling, hops, True))
                    continue
                if name is None:
                    continue
                if name in USER_META_FUNCTIONS:
                    first = project.first_argument_text(tf, call.span)
                    if first is not None and CURRENT_USER_ID.match(first.split(",")[0]):
                        continue
                changes.append((target, call, name, hops, False))
        changes.sort(key=lambda item: (item[0][0], item[1].span["start_byte"]))
        scope = _scope_of(entry, project)
        label = _registration_label(project, entry)
        for target, call, name, hops, discloses in changes:
            chain = _chain(reach, target)
            for rule_class, applies in (("missing_authorization", wants_authz and not has_capability),
                                        ("csrf", wants_csrf and not has_nonce and not discloses)):
                if not applies:
                    continue
                finding = _authz_finding(project, entry, rule_class, scope, label, target, call, name,
                                         hops, chain, discloses,
                                         kind != "wp_hook" or _state_change_uses_request(project, target, call, chain))
                findings.setdefault(finding["id"], finding)
    return sorted(findings.values(), key=lambda x: (x["sink"]["path"], x["sink"]["span"]["start_byte"],
                                                    x["rule"], x["source"]["span"]["start_byte"]))


def _chain(reach: dict, target) -> list[tuple]:
    chain = []
    current = target
    while reach[current][1] is not None:
        chain.append((reach[current][1], reach[current][2], current))
        current = reach[current][1]
    chain.reverse()
    return chain


def _registration_label(project: _Project, entry: dict) -> str:
    registration = entry["registration"]
    f = project.files[registration["path"]]
    span = registration["span"]
    snippet = f.data[span["start_byte"]:span["end_byte"]].decode("utf-8", "replace")
    if entry["kind"] == "script":
        return "top-level request read"
    head = re.match(r"\s*([\\\w:>\-$]+)\s*\(\s*((?:'[^']*'|\"[^\"]*\")?)", snippet)
    if entry["kind"] == "rest_route":
        return f"register_rest_route('{entry['route'] or '…'}', …)"
    inference = entry.get("inference")
    if inference and head:
        source = inference.get("hook_expression")
        detail = f" (hook name evaluated from {source})" if source else " (callback evaluated)"
        if inference.get("dispatch"):
            detail = f" (method selected by the request through {inference['dispatch']})"
        return f"{head.group(1)}('{entry['hook']}', …){detail}"
    if head:
        return f"{head.group(1)}({head.group(2)}, …)"
    return snippet[:60]


def _authz_finding(project, entry, rule_class, scope, label, target, call, name, hops, chain,
                   discloses=False, request_dependent=True) -> dict:
    rule = f"php.{'authz' if rule_class == 'missing_authorization' else 'csrf'}.{entry['kind']}"
    unauth = entry["unauthenticated"]
    registration = entry["registration"]
    if rule_class == "missing_authorization":
        severity = "high" if unauth is True else "medium"
        cwe = "CWE-862"
        title = f"{name} reachable from {_entry_label(entry)} handler without a capability check"
        if discloses:
            title = f"Secret returned by {name} from {_entry_label(entry)} handler without a capability check"
    else:
        severity = "medium"
        cwe = "CWE-352"
        title = f"{name} reachable from {_entry_label(entry)} handler without a nonce check"
    confidence = "high" if hops == 0 else "medium"
    limitations = []
    if entry["kind"] == "rest_route":
        confidence = "medium"
        limitations.append("REST routes with a missing or __return_true permission_callback may be intentionally public.")
    if entry["kind"] == "wp_hook":
        confidence = "low" if hops else "medium"
        limitations.append("The hook runs on many requests; conditions and custom validation guarding the "
                           "state change are not modelled, only a request-superglobal read is required.")
        if not request_dependent:
            severity = confidence = "low"
            limitations.append("The state change does not depend on request data in its arguments "
                               "or enclosing conditions.")
    if hops:
        limitations.append(f"The state change is {hops} call hop(s) from the handler in the project call graph.")
    steps = [{"path": registration["path"], "span": dict(registration["span"]),
              "reason": f"Handler registered via {label}"}]
    for parent, via, child in chain:
        steps.append({"path": parent[0], "span": dict(via.span),
                      "reason": f"Calls {via.spelling}"})
    steps.append({"path": target[0], "span": dict(call.span), "reason": f"{'Secret returned by' if discloses else 'State change'} {call.spelling}"})
    sink_path = target[0]
    finding = {
        "id": _stable_id("F", 16, rule, sink_path, call.span["start_byte"], registration["path"],
                         registration["span"]["start_byte"]),
        "rule": rule, "class": rule_class, "cwe": cwe, "title": title,
        "severity": severity, "confidence": confidence,
        "source": {"path": registration["path"], "span": dict(registration["span"]),
                   "kind": "entry_registration", "label": label},
        "sink": {"path": sink_path, "span": dict(call.span), "name": call.spelling, "argument": None,
                 "label": f"{call.spelling}(…)"},
        "scope": scope, "steps": steps, "sanitizers": [], "interprocedural": bool(hops),
        "limitations": limitations, "entry_id": entry["id"],
    }
    reachability = _reachability([entry], scope_hops={entry["id"]: 0})
    finding["reachability"] = reachability
    finding["priority"] = priority_score(finding, reachability)
    return finding


def session_check_findings(sources: list[tuple[str, bytes]], entries: dict, checks: dict) -> list[dict]:
    """One finding for each page and login check that stops nobody on PHP 8. ``checks``: see php8_open_checks."""
    project = _project_for(sources)
    findings = []
    for entry in (*entries["entries"], *entries.get("output_pages", ())):
        page = entry["registration"]
        for f, condition, keys in checks.get(page["path"], ()) if entry["kind"] == "script" else ():
            names = ", ".join(f"$_SESSION['{key}']" for key in keys)
            sink = {"path": f.path, "span": _span(condition)}
            findings.append({
                "id": _stable_id("F", 16, SESSION_CHECK_RULE, f.path, condition.start_byte, page["path"]),
                "rule": SESSION_CHECK_RULE, "class": "missing_authorization", "cwe": "CWE-862",
                "title": f"Login check of {_clip(names, 80)} does not stop a visitor on PHP 8",
                "severity": "high", "confidence": "high",
                "source": {"path": page["path"], "span": dict(page["span"]), "kind": "entry_registration",
                           "label": "page opened without a login"},
                "sink": {**sink, "name": "login check", "argument": None, "label": _clip(f.text(condition))},
                "scope": _scope_of(entry, project),
                "steps": [{"path": page["path"], "span": dict(page["span"]),
                           "reason": "A visitor opens the page without a login"},
                          {**sink, "reason": SESSION_CHECK_REASON}],
                "sanitizers": [], "interprocedural": f.path != page["path"],
                "limitations": list(SESSION_CHECK_LIMITATIONS), "entry_id": entry["id"],
            })
    return findings


def open_check_findings(sources: list[tuple[str, bytes]]) -> list[dict]:
    """One finding for each login check that the URL can skip, or that redirects and does not stop."""
    project = _project_for(sources)
    findings = []
    for rule, checks, cwe, confidence, problem, reason, limitations in (
            (URL_CHECK_RULE, url_open_checks, "CWE-288", "medium", "has an exception that the URL can meet",
             URL_CHECK_REASON, URL_CHECK_LIMITATIONS),
            (REDIRECT_CHECK_RULE, redirect_open_checks, "CWE-698", "high", "redirects but does not stop the page",
             REDIRECT_CHECK_REASON, REDIRECT_CHECK_LIMITATIONS)):
        for f, condition, keys in checks(project):
            if not any(LOGIN_NAME.search(key) or key.lower().endswith("id") or key.lower() in LOGIN_KEYS for key in keys):
                continue
            if rule == REDIRECT_CHECK_RULE and _login_gate(project, f.path):
                continue  # a second check probably stops the visitor
            names = ", ".join(f"$_SESSION['{key}']" for key in keys)
            place = {"path": f.path, "span": _span(condition)}
            findings.append({
                "id": _stable_id("F", 16, rule, f.path, condition.start_byte),
                "rule": rule, "class": "missing_authorization", "cwe": cwe,
                "title": f"Login check of {_clip(names, 80)} {problem}",
                "severity": "high", "confidence": confidence,
                "source": {**place, "kind": "entry_registration", "label": "request without a login"},
                "sink": {**place, "name": "login check", "argument": None, "label": _clip(f.text(condition))},
                "scope": {"path": f.path, "name": "{main}", "kind": "file", "span": _span(f.root)},
                "steps": [{**place, "reason": reason}],
                "sanitizers": [], "interprocedural": False, "limitations": list(limitations),
            })
    return findings


# -- annotation -------------------------------------------------------------

def priority_score(finding: dict, reachability: dict) -> int:
    entries = reachability["entries"]
    score = (SEVERITY_POINTS.get(finding.get("severity"), 0)
             + CONFIDENCE_POINTS.get(finding.get("confidence"), 0)
             + EXPOSURE_POINTS[reachability["exposure"]])
    if entries and not entries[0].get("assumed") and all(item["guards"]["capability"] for item in entries):
        score -= CAPABILITY_PENALTY
    return max(0, min(100, score))


def _reachability(entries: list[dict], scope_hops: dict, assumed: bool = False) -> dict:
    """``assumed``: only assumed paths connect these entries to the code."""
    items = []
    for entry in entries:
        items.append({
            "id": entry["id"], "kind": entry["kind"], "hook": entry["hook"], "route": entry["route"],
            "unauthenticated": entry["unauthenticated"], "hops": scope_hops[entry["id"]],
            "guards": {key: bool(entry["guards"].get(key)) for key in ("nonce", "capability", "logged_in")},
            **({"assumed": True} if assumed else {}),
            **({"likely_gate": entry["likely_gate"]} if "likely_gate" in entry else {}),
        })
    order = {True: 0, False: 1, None: 2}
    items.sort(key=lambda item: (order[item["unauthenticated"]], item["hops"], item["id"]))
    values = [item["unauthenticated"] for item in items]
    exposure = "unauthenticated" if True in values else "authenticated" if False in values else "unknown"
    unproven = exposure == "authenticated" and all("likely_gate" in item for item in items if
                                                   item["unauthenticated"] is False)
    if exposure != "unknown" and (assumed or unproven):
        exposure = f"possibly_{exposure}"
    return {"entries": items[:MAX_ENTRIES_PER_FINDING], "exposure": exposure}


def _entries_for_scope(index: list[dict], scope: dict | None, source: dict | None = None,
                       reach: str = "reach") -> tuple[list[dict], dict]:
    """Entries reaching the sink scope, or the function where the finding's source is read.

    The second value gives the nearest item of the entry's ``reach`` list by entry ID.
    """
    if not scope or not scope.get("span") or not scope.get("path"):
        return [], {}
    # The open code of a page reads the source: only this page starts the flow. The sink can be in a function that
    # each page calls, for example the one that sends all SQL statements.
    page = next((entry for entry in index if source and source.get("span") and entry["kind"] == "script"
                 and reach == "reach" and _page_of(entry) == source.get("path")
                 and not any(_contains(span, source["span"]) for span in entry.get("functions", ()))), None)
    if page:
        hops = [item for item in page["reach"] if item["path"] == scope["path"] and (
            scope.get("kind") == "file" if item.get("main_only") else _contains(item["span"], scope["span"]))]
        return [page], {page["id"]: min(hops, key=lambda item: item["hops"], default={"hops": 0})}
    # Entries that reach the sink decide. The function that reads the source can be a helper that every page calls.
    matched, nearest = _match_entries(index, scope, None, reach)
    if matched or scope.get("kind") == "file" or not source:
        return matched, nearest
    return _match_entries(index, scope, source, reach)


def _match_entries(index: list[dict], scope: dict, source: dict | None, reach: str) -> tuple[list[dict], dict]:
    source_span = source.get("span") if source else None
    matched, nearest = [], {}
    for entry in index:
        best = None
        for item in entry[reach]:
            if item["path"] == scope["path"]:
                if item.get("main_only"):
                    hit = scope.get("kind") == "file"
                else:
                    hit = _contains(item["span"], scope["span"])
                if hit and (best is None or item["hops"] < best["hops"]):
                    best = item
            if (source_span and item["path"] == source.get("path") and not item.get("main_only")
                    and _contains(item["span"], source_span)
                    and (best is None or item["hops"] < best["hops"])):
                best = item
        if best is not None:
            matched.append(entry)
            nearest[entry["id"]] = best
    return matched, nearest


def _page_of(entry: dict) -> str | None:
    """The file whose open code the entry runs."""
    return next((item["path"] for item in entry.get("reach", ()) if item.get("main_only") and not item["hops"]), None)


def _for_sink(entry: dict, sink: dict | None, source: dict | None = None) -> dict:
    """The entry as it is for this sink: a page needs a login when the sink runs only with a session."""
    def inside(spans):
        # A source in the open code of this page: the flow runs only after the page read it.
        return any(item["path"] == place["path"] and _contains(item["span"], place["span"])
                   for place in (sink, source if source and source.get("path") == _page_of(entry) else None)
                   if place and place.get("span") for item in spans)

    if inside(entry.get("session_spans", ())):
        return {**entry, "unauthenticated": False, "guards": {**entry["guards"], "logged_in": [True]}}
    if inside(entry.get("login_gate", {}).get("spans", ())):
        return {**entry, "unauthenticated": False, "likely_gate": entry["login_gate"]["text"]}
    return entry


def _reach(index: list[dict], scope: dict | None, sink: dict | None, source: dict | None) -> tuple[dict, str | None]:
    """Reachability of one place, and the limitation to add when only an assumed path reaches it."""
    matched, nearest = _entries_for_scope(index, scope, source)
    assumed = not matched
    if assumed:
        matched, nearest = _entries_for_scope(index, scope, source, "assumed_reach")
    matched = [_for_sink(entry, sink, source) for entry in matched]
    reachability = _reachability(matched, {ident: item["hops"] for ident, item in nearest.items()}, assumed)
    if not (assumed and matched):
        gate = next((item["likely_gate"] for item in reachability["entries"] if "likely_gate" in item), None)
        return reachability, gate and reachability["exposure"] == "possibly_authenticated" and (
            f"The login check {gate} probably protects this code. The engine did not prove it.") or None
    first = nearest[reachability["entries"][0]["id"]]
    return reachability, ("No proven call path from an entry point reaches this code. The nearest path assumes that "
                          + " and that ".join(first["guesses"]) + ".")


def _annotate_stored(index: list[dict], finding: dict) -> None:
    """A stored finding: the attacker enters at a write, and the value leaves at the sink.

    The finding takes its flow and reachability from the write that is easiest to reach.
    """
    stored = finding["stored"]
    for write in stored["writes"]:
        write["reachability"], note = _reach(index, write["scope"], write, write["source"])
        if note:
            write["limitations"] = [*write["limitations"], note]
    stored["writes"].sort(key=lambda write: (
        -CONFIDENCE_POINTS[write["confidence"]], -EXPOSURE_POINTS[write["reachability"]["exposure"]],
        write["path"], write["span"]["start_byte"]))
    first = stored["writes"][0]
    for key in ("source", "steps", "sanitizers", "confidence", "interprocedural", "limitations", "title"):
        finding[key] = first[key]
    finding["reachability"] = first["reachability"]
    # The source belongs to the writing request, so it must not add entries to the output.
    stored["output_reachability"] = _reach(index, finding.get("scope"), finding.get("sink"), None)[0]
    for write in stored["writes"]:
        for key in ("scope", "sanitizers", "limitations", "title", "interprocedural"):
            del write[key]


def annotate_findings(report: dict, entries: dict) -> dict:
    result = copy.deepcopy(report)
    index = [e for e in entries.get("entries", []) if e.get("reach")]
    pages = [*index, *entries.get("output_pages", [])]
    findings = result.get("findings", [])
    for finding in findings:
        if "stored" in finding:
            _annotate_stored(pages, finding)
            reachability = finding["reachability"]
        else:
            reachability, note = _reach(pages if finding.get("rule") == SESSION_CHECK_RULE else index,
                                        finding.get("scope"), finding.get("sink"), finding.get("source"))
            if note:
                finding.setdefault("limitations", []).append(note)
            if finding.get("rule") in (URL_CHECK_RULE, REDIRECT_CHECK_RULE):  # each page behind the check is open
                reachability = {**reachability, "exposure": "unauthenticated"}
            finding["reachability"] = reachability
        finding["priority"] = priority_score(finding, reachability)
    findings.sort(key=lambda item: (-item["priority"], item.get("id", "")))
    result["findings"] = findings
    result["entry_summary"] = dict(sorted(Counter(e["kind"] for e in entries.get("entries", [])).items()))
    return result
