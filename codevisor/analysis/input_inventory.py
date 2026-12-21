"""Source-backed entry markers for defensive review of PHP uploads."""

from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import re

from tree_sitter import Parser

from codevisor.analysis.php_symbols import PHP


MAX_MARKERS = 512
MAX_CONTROLS = 512
CONTROL_NAMES = {
    "filter_input": "filter", "filter_var": "filter",
    "filter_input_array": "unknown_filter", "filter_var_array": "unknown_filter",
    "htmlspecialchars": "encoding", "htmlentities": "encoding", "rawurlencode": "encoding",
    "urlencode": "encoding", "esc_html": "encoding", "esc_attr": "encoding", "esc_url": "encoding",
    "sanitize_text_field": "sanitization", "sanitize_email": "sanitization",
    "sanitize_key": "sanitization", "wp_kses": "sanitization", "wp_kses_post": "sanitization",
    "ctype_digit": "validation", "is_numeric": "validation", "is_email": "validation",
}
HANDLING_LABELS = {
    "default_raw": "Default or raw filter. Check for validation before use.",
    "unknown_filter": "Filter configuration needs inspection.",
    "encoding": "Possible encoding. Check the output context.",
    "sanitization": "Possible sanitization. Check what the transformation allows.",
    "validation": "Possible validation. Check how failure is handled.",
    "unseen": "No recognized direct check at the read or in the next simple statement.",
}
VALIDATION_FILTERS = {
    b"FILTER_VALIDATE_" + suffix for suffix in
    (b"INT", b"FLOAT", b"BOOLEAN", b"BOOL", b"EMAIL", b"DOMAIN", b"URL", b"IP", b"MAC", b"REGEXP")
}
SANITIZATION_FILTERS = {
    b"FILTER_SANITIZE_" + suffix for suffix in
    (b"EMAIL", b"ENCODED", b"NUMBER_FLOAT", b"NUMBER_INT", b"SPECIAL_CHARS",
     b"FULL_SPECIAL_CHARS", b"STRING", b"STRIPPED", b"URL", b"ADD_SLASHES")
}
GLOBALS = {
    b"$_GET": "query", b"$_POST": "form", b"$_COOKIE": "cookies", b"$_REQUEST": "request",
    b"$_FILES": "files", b"$_SERVER": "server", b"$_ENV": "process",
}
FILTER_TYPES = {
    b"INPUT_GET": "query", b"INPUT_POST": "form", b"INPUT_COOKIE": "cookies",
    b"INPUT_SERVER": "server", b"INPUT_ENV": "process",
}
HEADER_KEY = re.compile(rb"(?:HTTP_[A-Z0-9_]+|CONTENT_TYPE|CONTENT_LENGTH)")
LITERAL = re.compile(rb"""(?:'([^'\\]*)'|"([^"\\$]*)")""")


def _literal(node):
    if node is None:
        return None
    match = LITERAL.fullmatch(node.text)
    return (match[1] if match[1] is not None else match[2]) if match else None


def _values(node):
    return (child for child in node.named_children if child.type != "comment")


def _argument(node, position=0):
    args = node.child_by_field_name("arguments")
    if args:
        for index, arg in enumerate(_values(args)):
            if arg.type != "argument" or arg.child_by_field_name("name") is not None:
                return None
            if index == position:
                return next(_values(arg), None)
    return None


def _write_only(node):
    while node.parent is not None:
        parent = node.parent
        if parent.type == "subscript_expression" and parent.named_child(0) == node:
            node = parent
        else:
            return (parent.type == "assignment_expression" and parent.child_by_field_name("left") == node
                    or parent.type == "unset_statement")
    return False


def _site(node):
    if node.type == "variable_name" and node.text in GLOBALS and not _write_only(node):
        if node.text == b"$_SERVER" and node.parent is not None and node.parent.type == "subscript_expression":
            parent = node.parent
            values = _values(parent)
            if next(values, None) == node and HEADER_KEY.fullmatch(_literal(next(values, None)) or b""):
                return "headers", "server_header", parent
        return GLOBALS[node.text], "request_global", node

    if node.type != "function_call_expression":
        return None
    function = node.child_by_field_name("function")
    if function is None or function.type not in {"name", "qualified_name"}:
        return None
    arguments = node.child_by_field_name("arguments")
    first = next(_values(arguments), None) if arguments else None
    if first is not None and first.type == "variadic_placeholder":
        return None  # PHP first-class callable syntax does not read a value.
    name = function.text.lower().removeprefix(b"\\")
    if name in {b"getallheaders", b"apache_request_headers"}:
        return "headers", "header_function", function
    if name == b"getenv":
        arg = _argument(node)
        # A second argument may restrict the lookup to local environment values.
        if (HEADER_KEY.fullmatch(_literal(arg) or b"")
                and sum(1 for _ in _values(arguments)) == 1):
            return "headers", "environment_header", arg
        return "process", "environment", function
    if name in {b"filter_input", b"filter_input_array"}:
        arg = _argument(node)
        if arg is not None and arg.text in FILTER_TYPES:
            if name == b"filter_input" and arg.text == b"INPUT_SERVER":
                key = _argument(node, 1)
                if HEADER_KEY.fullmatch(_literal(key) or b""):
                    return "headers", "filtered_header", key
            return FILTER_TYPES[arg.text], "input_filter", function
    if name == b"register_rest_route":
        return "framework", "rest_route", function
    if name == b"readline":
        return "process", "console_input", function
    if name in {b"file_get_contents", b"fopen", b"add_action", b"fgets", b"stream_get_contents"}:
        arg = _argument(node)
        literal = _literal(arg)
        if name in {b"file_get_contents", b"fopen"} and literal in {b"php://input", b"php://stdin"}:
            return ("body" if literal == b"php://input" else "process"), "input_stream", arg
        if name == b"add_action" and literal and literal.startswith((b"wp_ajax_", b"admin_post_")):
            return "framework", "wordpress_action", arg
        if name in {b"fgets", b"stream_get_contents"} and arg is not None and arg.text == b"STDIN":
            return "process", "console_input", arg
    return None


def _filter_kind(node, args, position):
    if any(arg.child_by_field_name("name") or arg.named_child(0) is None
           or arg.named_child(0).type == "variadic_unpacking" for arg in args):
        return "unknown_filter"
    if len(args) == position:
        return "default_raw"
    option = _argument(node, position)
    if not option or option.type != "name":
        return "unknown_filter"
    if option.text in {b"FILTER_DEFAULT", b"FILTER_UNSAFE_RAW"}:
        return "default_raw" if len(args) == position + 1 else "unknown_filter"
    if option.text in VALIDATION_FILTERS:
        return "validation"
    if option.text in SANITIZATION_FILTERS:
        return "sanitization"
    return "unknown_filter"


def call_result(node):
    """Record the immediate syntactic use, without inferring what happens later."""
    parent = node.parent
    while parent and parent.type == "parenthesized_expression":
        node, parent = parent, parent.parent
    if parent and parent.type == "expression_statement":
        return {"use": "discarded"}
    if parent and parent.type == "return_statement":
        return {"use": "returned"}
    if parent and parent.type == "assignment_expression" and parent.child_by_field_name("right") == node:
        target = parent.child_by_field_name("left")
        if target.type == "variable_name" and target.end_byte - target.start_byte <= 160:
            return {"use": "assigned", "target": target.text.decode("utf-8", "replace")}
    if parent and parent.type == "argument":
        return {"use": "argument"}
    return {"use": "expression"}


def _control(node):
    if node is None or node.type != "function_call_expression":
        return None
    function = node.child_by_field_name("function")
    if function is None or function.type not in {"name", "qualified_name"}:
        return None
    name = function.text.lower().removeprefix(b"\\").decode("utf-8", "replace")
    kind = CONTROL_NAMES.get(name)
    if not kind:
        return None
    args = list(_values(node.child_by_field_name("arguments")))
    if not args or args[0].type == "variadic_placeholder":
        return None
    if kind == "filter":
        kind = _filter_kind(node, args, 2 if name == "filter_input" else 1)
    return {"name": function.text.decode("utf-8", "replace"), "kind": kind, "span": _span(function),
            "result": call_result(node)}


def _value_control(call):
    control = _control(call)
    # The first argument of filter_input is a source selector, not the value being filtered.
    if control and control["name"].lower().lstrip("\\") not in {"filter_input", "filter_input_array"}:
        return control


def _following_control(statement, variable):
    following = statement.next_named_sibling
    while following and following.type == "comment":
        following = following.next_named_sibling
    if not following or following.type not in {"expression_statement", "return_statement", "echo_statement"}:
        return None
    call = next(_values(following), None)
    if call and call.type == "assignment_expression":
        call = call.child_by_field_name("right")
    control = _value_control(call)
    arg = _argument(call) if control else None
    if arg and arg.type == "variable_name" and arg.text == variable.text:
        return control


def _handling(node):
    """Only associate an exact first argument or a simple, adjacent variable use."""
    own = _control(node)
    if own and own["kind"] != "default_raw":
        return {**own, "relation": "input filter"}
    while (node.parent and node.parent.type == "subscript_expression"
           and node.parent.named_child(0) == node):
        node = node.parent
    parent = node.parent
    if parent and parent.type == "argument":
        call = parent.parent.parent
        control = _value_control(call)
        if control and _argument(call) == node:
            return {**control, "relation": "direct argument"}
    if parent and parent.type == "assignment_expression" and parent.child_by_field_name("right") == node:
        variable = parent.child_by_field_name("left")
        statement = parent.parent
        if variable.type == "variable_name" and statement.type == "expression_statement":
            control = _following_control(statement, variable)
            if control:
                return {**control, "relation": "same variable in next statement"}
    if own:
        return {**own, "relation": "input filter"}
    return {"kind": "unseen"}


def _span(node):
    return {"start_byte": node.start_byte, "end_byte": node.end_byte,
            "start_line": node.start_point.row + 1, "end_line": node.end_point.row + 1}


def _syntax_nodes(source, references=None, path=None):
    root = Parser(PHP).parse(source).root_node
    if root.has_error:
        return None
    if references:
        references.scan(path, root)

    def walk():
        stack = [root]
        while stack:
            node = stack.pop()
            if node.type in {"function_call_expression", "variable_name"}:
                yield node
            stack.extend(reversed(node.named_children))
    return walk()


def syntax_markers(source):
    nodes = _syntax_nodes(source)
    if nodes is None:
        return None
    sites = filter(None, map(_site, nodes))
    return ((category, rule, _span(anchor)) for category, rule, anchor in sites)


def source_bytes(folder, path, expected_digest):
    try:
        folder = Path(folder).resolve(strict=True)
        source = (folder / path).resolve(strict=True)
        if not source.is_relative_to(folder) or not source.is_file():
            return None
        data = source.read_bytes()
    except (OSError, ValueError, RuntimeError):
        return None
    return data if sha256(data).hexdigest() == expected_digest else None


def build_input_inventory(folder, sources, references=None):
    items, counts = [], Counter()
    controls = {"items": [], "total": 0, "counts": Counter()}
    first_ids = set()
    ordinal = 0
    skipped = 0
    for source in sources:
        data = source_bytes(folder, source["path"], source["sha256"])
        nodes = _syntax_nodes(data, references, source["path"]) if data is not None else None
        if nodes is None:
            skipped += 1
            continue
        for node in nodes:
            control = _control(node)
            if control:
                controls["total"] += 1
                controls["counts"][control["name"].lower().lstrip("\\")] += 1
                if len(controls["items"]) < MAX_CONTROLS:
                    controls["items"].append({**control, "id": controls["total"], "path": source["path"],
                                              "sha256": source["sha256"]})
            site = _site(node)
            if not site:
                continue
            category, rule, anchor = site
            ordinal += 1
            counts[category] += 1
            if counts[category] == 1:
                # Keep the first occurrence of late categories even after a long run of one kind.
                first_ids.add(ordinal)
                if len(items) == MAX_MARKERS:
                    for index in range(len(items) - 1, -1, -1):
                        if items[index]["id"] not in first_ids:
                            items.pop(index)
                            break
            if len(items) < MAX_MARKERS:
                items.append({"id": ordinal, "category": category, "rule": rule, "handling": _handling(node),
                              "path": source["path"], "sha256": source["sha256"], "span": _span(anchor)})
    inventory = {"items": items, "counts": dict(counts), "skipped_files": skipped, "controls": controls,
                 "truncated": sum(counts.values()) > len(items)}
    if references:
        references.catalog(inventory, sources, MAX_CONTROLS)
    return inventory


def verify_inputs(folder, entries):
    """Check only the model sample. Read and reparse each requested file at most once."""
    groups = defaultdict(list)
    for item in entries:
        item["model_review"]["result"] = "unavailable"
        groups[item["path"], item["sha256"]].append(item)
    for (path, digest), items in groups.items():
        data = source_bytes(folder, path, digest)
        if data is None:
            continue
        pending = {}
        for item in items:
            span = item["span"]
            if not 0 <= span["start_byte"] < span["end_byte"] <= len(data):
                continue
            if item["model_review"]["check"] == "anchor":
                item["model_review"]["result"] = "verified"
            elif item["model_review"]["check"] == "syntax":
                pending[span["start_byte"]] = item
        if pending:
            for category, rule, span in syntax_markers(data) or ():
                match = pending.get(span["start_byte"])
                if match and (category, rule, span) == (match["category"], match["rule"], match["span"]):
                    match["model_review"]["result"] = "verified"
                    del pending[span["start_byte"]]
                    if not pending:
                        break
