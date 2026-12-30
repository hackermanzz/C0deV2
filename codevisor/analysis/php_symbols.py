"""Source declarations and call sites from the pinned PHP tree-sitter grammar."""

from dataclasses import dataclass
from typing import TypedDict

from tree_sitter import Language, Node, Parser
from tree_sitter_php import language_php


class Span(TypedDict):
    start_byte: int
    end_byte: int
    start_line: int
    end_line: int


@dataclass(frozen=True)
class Declaration:
    kind: str
    name: str
    span: Span
    name_span: Span | None
    conditional: bool = False
    static: bool = False
    public: bool = True
    reference_bindings: bool = False


@dataclass(frozen=True)
class CallSite:
    caller: int
    spelling: str
    span: Span
    candidates: tuple[str, ...]
    mode: str
    limitation: str | None
    import_context: int | None
    positional_arity: int | None


@dataclass
class SourceSymbols:
    declarations: list[Declaration]
    calls: list[CallSite]
    import_contexts: set[int]
    valid_ast: bool


@dataclass(frozen=True)
class Context:
    namespace: str = ""
    import_context: int = -1
    class_name: str = ""
    caller: int = 0
    conditional: bool = False


PHP = Language(language_php())
CLASS_TYPES = frozenset({
    "class_declaration", "anonymous_class", "interface_declaration",
    "trait_declaration", "enum_declaration",
})
DECLARATION_TYPES = {
    "function_definition": "function",
    "method_declaration": "method",
    "anonymous_function": "closure",
    "arrow_function": "closure",
}
CALL_TYPES = frozenset({
    "function_call_expression", "scoped_call_expression",
    "member_call_expression", "nullsafe_member_call_expression",
})
PLAIN_CONTAINER_TYPES = frozenset({"program", "declaration_list"})
QUALIFIED_TYPES = frozenset({"name", "qualified_name", "relative_name"})
ASCII_FOLD = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _span(node: Node, end: Node | None = None) -> Span:
    end = node if end is None else end
    return {
        "start_byte": node.start_byte, "end_byte": end.end_byte,
        "start_line": node.start_point.row + 1, "end_line": end.end_point.row + 1,
    }


def _text(source: bytes, node: Node) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8", "replace")


def php_fold(name: str) -> str:
    """Fold the ASCII part of an identifier as PHP does for names."""
    return name.translate(ASCII_FOLD)


def _in_namespace(namespace: str, name: str) -> str:
    return f"{namespace}\\{name}" if namespace else name


def _name_candidates(raw: str, namespace: str, *, global_fallback: bool) -> tuple[str, ...]:
    if raw.startswith("\\"):
        return (raw[1:],)
    if php_fold(raw).startswith("namespace\\"):
        return (_in_namespace(namespace, raw.split("\\", 1)[1]),)
    qualified = _in_namespace(namespace, raw)
    if global_fallback and namespace and "\\" not in raw:
        return (qualified, raw)
    return (qualified,)


def _first_class_callable(node: Node) -> bool:
    arguments = node.child_by_field_name("arguments")
    return arguments is not None and any(
        child.type == "variadic_placeholder" for child in arguments.named_children
    )


def _call(source: bytes, node: Node, context: Context) -> CallSite:
    candidates = ()
    limitation = None
    if node.type == "function_call_expression":
        first = last = node.child_by_field_name("function")
        mode = "function"
        if first is not None and first.type in QUALIFIED_TYPES:
            candidates = _name_candidates(_text(source, first), context.namespace, global_fallback=True)
        else:
            limitation = "Dynamic function target depends on the value of the callable expression."
    elif node.type == "scoped_call_expression":
        first = node.child_by_field_name("scope")
        last = node.child_by_field_name("name")
        mode = "method"
        if first is not None and first.type in QUALIFIED_TYPES and last is not None and last.type == "name":
            receiver = _text(source, first)
            if php_fold(receiver) in {"self", "parent", "static"}:
                limitation = "Relative class calls require inheritance or late-binding analysis."
            else:
                (qualified,) = _name_candidates(receiver, context.namespace, global_fallback=False)
                candidates = (f"{qualified}::{_text(source, last)}",)
        else:
            limitation = "Static method target depends on a computed class or method name."
    else:
        first = node.child_by_field_name("object")
        last = node.child_by_field_name("name")
        mode = "method"
        limitation = "Instance method target depends on the receiver and its runtime type."

    if first is None or last is None:
        first = last = node
        limitation = "The grammar does not identify the callable expression."
    if _first_class_callable(node):
        limitation = "First-class callable references require tracking the resulting callable value."

    spelling = source[first.start_byte:last.end_byte].decode("utf-8", "replace")
    imports = context.import_context
    raw_first = _text(source, first)
    if raw_first.startswith("\\") or php_fold(raw_first).startswith("namespace\\"):
        imports = None
    arity = None
    arguments = node.child_by_field_name("arguments")
    if candidates and limitation is None and arguments is not None and not arguments.has_error:
        nodes = [arg for arg in arguments.named_children if arg.type != "comment"]
        if all(arg.type == "argument" and arg.child_by_field_name("name") is None
               and all(child.type != "variadic_unpacking" for child in arg.named_children) for arg in nodes):
            arity = len(nodes)
    return CallSite(context.caller, spelling, _span(first, last), candidates, mode, limitation, imports, arity)


def _root_contexts(root: Node) -> list[tuple[Node, Context]]:
    """Attach semicolon-form namespaces to their following top-level siblings."""
    context = Context()
    pending = []
    for child in root.named_children:
        pending.append((child, context))
        if child.type == "namespace_definition" and child.child_by_field_name("body") is None:
            name = child.child_by_field_name("name")
            context = Context(name.text.decode("utf-8", "replace") if name is not None else "", child.start_byte)
    return pending


def inspect_source(source: bytes) -> SourceSymbols:
    root = Parser(PHP).parse(source).root_node
    declarations = [Declaration("file", "<file>", {
        "start_byte": 0, "end_byte": len(source), "start_line": 1,
        "end_line": source.count(b"\n") + 1,
    }, None)]
    result = SourceSymbols(declarations, [], set(), not root.has_error)
    if root.has_error:
        return result

    pending = list(reversed(_root_contexts(root)))
    while pending:
        node, context = pending.pop()
        kind = DECLARATION_TYPES.get(node.type)
        name = node.child_by_field_name("name")
        if node.type == "namespace_definition":
            body = node.child_by_field_name("body")
            if body is not None:
                namespace = _text(source, name) if name is not None else ""
                nested = Context(namespace, node.start_byte)
                pending.extend((child, nested) for child in reversed(body.named_children))
            continue
        if node.type == "namespace_use_declaration":
            result.import_contexts.add(context.import_context)
            continue
        if node.type in CLASS_TYPES:
            class_name = _in_namespace(context.namespace, _text(source, name)) if name else ""
            context = Context(context.namespace, context.import_context, class_name,
                              context.caller, context.conditional or node.type != "class_declaration")
        elif kind is not None:
            spelling = _text(source, name) if name is not None else "{closure}"
            if kind == "function":
                qualified = _in_namespace(context.namespace, spelling)
            elif kind == "method" and context.class_name:
                qualified = f"{context.class_name}::{spelling}"
            else:
                qualified = spelling
            parameters = node.child_by_field_name("parameters")
            reference_parameters = parameters is not None and any(
                parameter.child_by_field_name("reference_modifier") is not None
                for parameter in parameters.named_children
            )
            reference_captures = any(
                child.type == "anonymous_function_use_clause"
                and any(capture.type == "by_ref" for capture in child.named_children)
                for child in node.named_children
            )
            declared = Declaration(
                kind, qualified, _span(node), _span(name) if name is not None else None,
                context.conditional or context.caller != 0 or (kind == "method" and not context.class_name),
                any(child.type == "static_modifier" for child in node.named_children),
                not any(child.type == "visibility_modifier" and php_fold(_text(source, child)) != "public"
                        for child in node.named_children),
                reference_parameters or reference_captures,
            )
            context = Context(context.namespace, context.import_context, context.class_name, len(declarations), True)
            declarations.append(declared)
        elif node.type in CALL_TYPES:
            result.calls.append(_call(source, node, context))
        elif node.type not in PLAIN_CONTAINER_TYPES and context.caller == 0:
            context = Context(context.namespace, context.import_context, context.class_name, 0, True)

        pending.extend((child, context) for child in reversed(node.named_children))
    return result
