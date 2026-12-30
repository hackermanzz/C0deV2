"""Source-level taint engine over the PHP tree-sitter AST.

Pure static analysis: bytes are parsed and walked, nothing is executed.  The
vulnerability catalog lives in ``vuln_rules``.  Public entry point:
``scan_project(sources, max_findings=2000, reviews=None, database=None)``.

``reviews`` lists project validators that a person or a model reviewed. A review never removes a trace. A
finding whose traces all pass a reviewed validator of its class moves to the ``suppressed`` list.

``database`` (a ``stored_values.Database``) is given for a standalone application only. The engine then also follows
a value that a page writes to a database column to the page that reads the column and prints it (stored XSS).
"""

import hashlib
import re
import sys
import time
from collections import deque, namedtuple

from tree_sitter import Parser

from codevisor.analysis import stored_values as sv
from codevisor.analysis import vuln_rules as vr
from codevisor.analysis.php_symbols import PHP

ENGINE_VERSION = 7
TIME_BUDGET_SECONDS = 60.0
NODE_BUDGET = 400_000
SCOPE_WORK_BUDGET = 1_500_000
MAX_DEPTH = 260
MAX_STEPS = 24
MAX_FACTS = 12           # per key path of one variable
MAX_PARTS = 64           # exact key paths of one variable or parameter; more become any key
MERGED_PART_FACTOR = 8   # the any-key part takes the merged keys, so its limits are larger
MAX_KEY_DEPTH = 3        # a deeper trace covers everything below this depth
MAX_LOOP_ROUNDS = 16     # rounds of nested loops over fixed lists that are followed one by one
MAX_REPLACED = 32        # replaced keys that one trace records
MAX_SANITIZERS = 8
MAX_HITS_PER_PARAM = 16
MAX_ANALYSES = 6
MAX_CANDIDATES = 3  # an ambiguous call with more candidates is not followed
MAX_DIAGNOSTICS = 200
RECURSION_LIMIT = 9000
MAX_COLUMN_FACTS = 32    # write flows that are kept for one database column
MAX_WRITES = 20          # writes that one stored finding lists
MAX_SQL_TEXT = 65536     # a longer SQL text counts as unknown

Origin = namedtuple("Origin", "path span kind label conf param upload")
# One trace. ``assumed`` names the call targets that it takes for granted (empty: the flow is proven).
# ``at``: key path inside the current value; () is the value itself and everything in it.
# ``minus``: key paths below ``at`` that a later write or a check replaced.
# ``when``: {(key symbol, literal key)}: the trace exists only if the symbol has that key.
# ``read``: for a parameter fact, the key path of the parameter that is used.
# ``reviewed``: {(function id, classes)}: reviewed validators that make the value safe for these classes.
# ``rewritten``: for a parameter fact, a function changed the text, so a review of the argument no longer holds.
# ``column``: (table, column): the value stands at this column in an SQL text that the code builds.
# ``stored``: a ``Stored``: the value was written to a database column (and then read from it).
Fact = namedtuple("Fact", "origin steps neut weak sans inter assumed reviewed rewritten column stored at minus "
                  "when read", defaults=(frozenset(), frozenset(), False, (), (), (), frozenset(), frozenset(), ()))
# The database call that writes, with its scope, and the database call that reads (None until a read).
Stored = namedtuple("Stored", "table column path span scope read_path read_span")
SinkInfo = namedtuple("SinkInfo", "rule cls path span name argument label base_conf scope notes")
Effect = namedtuple("Effect", "target fact")  # target: SinkInfo, (class key, property) or None for a return
Param = namedtuple("Param", "name variadic default")
Arg = namedtuple("Arg", "node name spread")

NONE = frozenset()
ALL = vr.ALL
CONF_NAMES = ("high", "medium", "low")
LEAFY = frozenset({
    "string", "encapsed_string", "heredoc", "nowdoc", "comment", "text", "name",
    "variable_name", "integer", "float", "boolean", "null", "qualified_name",
    "namespace_name", "php_tag", "text_interpolation", "string_content",
    "relative_name",
})
# Expressions that pass the SQL text before them on to their parts.
TEXT_NODES = frozenset({"binary_expression", "encapsed_string", "heredoc", "parenthesized_expression"})
TABLE_KEY = "\0table:"   # + table: the class key under which the written values of a table are kept
UPLOAD_OPEN = "\0upload"   # state entry: no check of the name of an uploaded file ran on this path
UPLOAD_TARGETS = frozenset({"move_uploaded_file", "copy", "rename"})
UPLOAD_SERVER_PATHS = frozenset((key,) for key in vr.FILES_SERVER_KEYS)
HARMLESS_TEXT = "\0harmless"  # mark of a check of the characters: a function name can still pass it
HARMLESS = ALL - {"code_injection"}
OTHER_CLASSES = ALL - {"xss"}  # a value from the database is followed for cross-site scripting only
CLASS_LIKE = frozenset({
    "class_declaration", "interface_declaration", "trait_declaration",
    "enum_declaration", "anonymous_class",
})
INCLUDES = frozenset({
    "include_expression", "include_once_expression", "require_expression",
    "require_once_expression",
})
ARITH_OPS = frozenset({"+", "-", "*", "/", "%", "**", "<<", ">>", "&", "|", "^"})
KEEP_OPS = frozenset({".", "??"})
SKIPS = frozenset({"break_statement", "continue_statement", "goto_statement"})  # can pass over a check
ALIASING = frozenset({"reference_assignment_expression", "by_ref", "global_declaration"})
STATEMENT_CALLS = frozenset({"function_call_expression", "member_call_expression", "scoped_call_expression"})
REVIEW_KINDS = frozenset({"returns_clean", "true_if_safe", "false_if_safe", "exits_if_unsafe"})
BOOLEAN_KINDS = ("true_if_safe", "false_if_safe")  # in the order of the two sides of a condition
LOOPS = frozenset({"foreach_statement", "for_statement", "while_statement", "do_statement"})
CLOSURES = frozenset({"anonymous_function", "arrow_function"})
BLOCKS = frozenset({"program", "compound_statement", "colon_block", "case_statement", "default_statement"})
JUMPS = frozenset({"break_statement", "continue_statement", "return_statement", "goto_statement", "throw_expression"})

# Array keys are strings: a literal key, or one of these marks, which start with a NUL byte.
ANY = "\0*"              # a key that the engine cannot resolve
DEEP = "\0/"             # last element of ``read``: everything below this part is used
KEYS = "\0k"             # the keys of an array, not its elements
PARAM_KEY = "\0p"        # + index: the key that the caller gives in that parameter
LOCAL_KEY = "\0v"        # + name: the unknown value of a variable that is written at most once
GLOBAL_USE = re.compile(rb"""\bglobal\s+(\$[^;]*);|\$GLOBALS\s*\[\s*['"](\w+)""")
INT_KEY = re.compile(r"(?:0|-?[1-9][0-9]*)\Z")
CONSTANT_KEYS = {"null": "", "false": "0", "true": "1"}


class _Budget(Exception):
    """Total wall-time budget exhausted."""


class _ScopeBudget(Exception):
    """One scope exceeded its work budget."""


def span_of(node):
    return (node.start_byte, node.end_byte, node.start_point.row + 1, node.end_point.row + 1)


def span_dict(span):
    return {"start_byte": span[0], "end_byte": span[1],
            "start_line": span[2], "end_line": span[3]}


def cap_steps(steps, limit=MAX_STEPS):
    if len(steps) <= limit:
        return steps
    return steps[:2] + steps[-(limit - 2):]


def neutralized(cls, neut):
    """True when a fact with these neutralized classes cannot reach a sink of class cls."""
    if cls == "sqli" and vr.SQLI_ESCAPED in neut and vr.SQLI_UNQUOTED not in neut:
        return True
    return cls in neut


def open_quote(sql):
    """The SQL quote character still open at the end of the text, or None."""
    quote = None
    i = 0
    while i < len(sql):
        c = sql[i]
        if c == "\\":
            i += 1
        elif c in "'\"":
            if quote is None:
                quote = c
            elif quote == c:
                quote = None
        i += 1
    return quote


def mark_sql_position(t, sql_before):
    """Record whether a value follows an open SQL quote (literal text unknown: no change)."""
    if not t or not sql_before:
        return t
    quoted = open_quote(sql_before) is not None
    out = []
    for f in t:
        if quoted:
            if vr.SQLI_ESCAPED in f.neut:
                f = f._replace(neut=f.neut | {"sqli"})
        elif "sqli" not in f.neut and (f.origin.param is not None or vr.SQLI_ESCAPED in f.neut):
            f = f._replace(neut=f.neut | {vr.SQLI_UNQUOTED})
        out.append(f)
    return tuple(out)


# ---------------------------------------------------------------------- key paths
def is_literal(key):
    return key[:1] != "\0"


def literal_key(data, node):
    """The normalized array key of a literal string or integer node, else None."""
    while node is not None and node.type == "parenthesized_expression":
        node = next((c for c in node.named_children if c.type != "comment"), None)
    if node is None:
        return None
    text = data[node.start_byte:node.end_byte].decode("utf-8", "replace")
    if node.type in ("string", "encapsed_string"):
        if any(c.type != "string_content" for c in node.named_children) or "\\" in text or "\0" in text:
            return None
        return text[1:-1]
    if node.type == "integer" or node.type == "unary_op_expression" and text.startswith("-"):
        digits = re.fullmatch(r"(-?)\s*(0[0-7]+|0[xX][0-9a-fA-F]+|0[bB][01]+|[0-9]+)", text.replace("_", ""))
        if digits is None:
            return None
        sign, number = digits.groups()
        value = int(number, 8) if re.fullmatch(r"0[0-7]+", number) else int(number, 0)
        return str(-value if sign else value)
    return None


def next_position(position, key):
    """Next automatic integer key of an array literal after an element with this key, or None if it is unknown."""
    if position is None or not is_literal(key) or key.startswith("-") and INT_KEY.match(key):
        return None
    return max(position, int(key) + 1) if INT_KEY.match(key) else position


def literal_items(node, resolve):
    """(key, value) of each element of an array literal, or None. ``resolve`` gives a literal or ANY."""
    if node is None or node.type != "array_creation_expression":
        return None
    out = []
    position = 0
    for item in node.named_children:
        kids = [c for c in item.named_children if c.type != "comment"]
        if item.type == "comment":
            continue
        if item.type != "array_element_initializer" or not kids or kids[-1].type == "variadic_unpacking":
            return None
        key = resolve(kids[0]) if len(kids) > 1 else ANY if position is None else str(position)
        position = next_position(position, key)
        out.append((key, resolve(kids[-1])))
    return out


def own_nodes(root):
    """Every node of one function body, without the bodies of the functions and classes inside it."""
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(c for c in node.named_children
                     if c.type not in LEAFY and c.type not in CLOSURES and c.type not in CLASS_LIKE
                     and c.type != "function_definition")


def add_condition(when, symbol, key):
    """``when`` with "symbol has this key" added, or None if it contradicts a known condition."""
    for known, value in when:
        if known == symbol:
            return when if value == key else None
    return when | {(symbol, key)}


def match_key(a, b, when):
    """Conditions under which two keys are equal, or None if they never are."""
    if a == b:
        return when
    if KEYS in (a, b):
        return None
    if ANY in (a, b):
        return when
    if is_literal(a):
        return None if is_literal(b) else add_condition(when, b, a)
    return add_condition(when, a, b) if is_literal(b) else when


def settle(path, when):
    """Replace symbols whose key the conditions already fix."""
    if not when or all(is_literal(k) for k in path):
        return path
    known = dict(when)
    return tuple(known.get(k, k) for k in path)


def below(minus, path):
    """Replaced paths as seen from ``path``, or None if ``path`` itself was replaced."""
    if not minus:
        return minus
    out = []
    for m in minus:
        n = min(len(m), len(path))
        if m[:n] == path[:n]:
            if len(m) <= len(path):
                return None
            out.append(m[len(path):])
    return frozenset(out)


def extend_read(read, path):
    """A longer parameter path. The cut is safe: no argument path is longer than MAX_KEY_DEPTH."""
    return read if read[-1:] == (DEEP,) else (read + path)[:MAX_KEY_DEPTH]


def select(f, key):
    """The fact after a read of ``key``, or None if its value is stored under another key."""
    key, = settle((key,), f.when)
    if f.at:
        when = match_key(key, f.at[0], f.when)
        return None if when is None else f._replace(at=f.at[1:], when=when)
    minus = below(f.minus, (key,))
    if minus is None:
        return None
    if f.origin.param is None:
        return f if not f.minus else f._replace(minus=minus)
    return f._replace(minus=minus, read=extend_read(f.read, (key,)))


def place(f, key):
    """The fact after its value is stored under ``key``."""
    at = settle((key,), f.when) + f.at
    if len(at) > MAX_KEY_DEPTH:
        return f._replace(at=at[:MAX_KEY_DEPTH], minus=NONE)
    return f._replace(at=at)


def without(f, path):
    """The fact after a write or a check replaced the literal ``path``, or None if nothing is left."""
    n = min(len(f.at), len(path))
    if f.at[:n] != path[:n]:
        return f
    if len(f.at) >= len(path):
        return None
    if len(f.minus) >= MAX_REPLACED:
        return f
    return f._replace(minus=f.minus | {path[len(f.at):]})


def collapse(f):
    """The fact after the whole array became one text, or an array with the values as keys."""
    read = f.read if f.origin.param is None else extend_read(f.read, (DEEP,))
    return f._replace(at=(), minus=NONE, read=read)


def any_key(f):
    """The fact after a function moved the elements to other keys."""
    if f.at[:1] == (KEYS,):
        return f
    return f._replace(at=(ANY,) + f.at[1:]) if f.at else f._replace(minus=NONE)


def renumber(f):
    """The fact after a function gave new integer keys and kept the string keys."""
    if f.at:
        return any_key(f) if INT_KEY.match(f.at[0]) else f
    return f._replace(minus=frozenset(m for m in f.minus if not INT_KEY.match(m[0])))


def widen(f):
    """The same trace with any key in place of each exact key."""
    at, read = (tuple(k if k in (DEEP, KEYS) else ANY for k in path) for path in (f.at, f.read))
    return f._replace(at=at, minus=NONE, when=NONE, read=read)


def export(f):
    """The fact as other functions see it: keys of local variables are unknown there."""
    if not f.when and not f.at and not f.read:
        return f
    at, read = (tuple(ANY if k.startswith(LOCAL_KEY) else k for k in settle(path, f.when))
                for path in (f.at, f.read))
    return f._replace(at=at, read=read, when=frozenset(c for c in f.when if c[0].startswith(PARAM_KEY)))


def depends_on_caller(f):
    """True when the caller's arguments decide whether or where the trace exists."""
    return any(symbol.startswith(PARAM_KEY) for symbol, _ in f.when) or \
        any(k.startswith(PARAM_KEY) for k in f.at)


def bind_path(path, bind):
    return tuple(bind(int(k[len(PARAM_KEY):])) if k.startswith(PARAM_KEY) else k for k in path)


def bind_when(conditions, bind, when):
    """Conditions of a callee as the caller sees them, added to ``when``; None if they are not met."""
    for symbol, key in sorted(conditions):
        when = match_key(bind(int(symbol[len(PARAM_KEY):])), key, when)
        if when is None:
            return None
    return when


def bind_fact(f, bind):
    """A callee fact at one call; ``bind`` gives the key that the call passes in a parameter."""
    if not depends_on_caller(f):
        return f
    when = bind_when(f.when, bind, NONE)
    return None if when is None else f._replace(at=settle(bind_path(f.at, bind), when), when=when)


def follow(f, used, bind):
    """Path fields of the argument fact ``f`` after the callee used its parameter as ``used`` says.

    Returns {at, minus, when, read}, or None if the callee uses another part of the argument.
    """
    when = bind_when(used.when, bind, f.when)
    if when is None:
        return None
    read = settle(bind_path(used.read, bind), when)
    rest, tail = f.at[len(read):], read[len(f.at):]
    for index, key in enumerate(read[:len(f.at)]):
        if key == DEEP:
            rest, tail = (), (DEEP,)
            break
        when = match_key(key, f.at[index], when)
        if when is None:
            return None
    minus = NONE if tail == (DEEP,) else below(f.minus, tail) if tail else below(used.minus, rest)
    if minus is None:
        return None
    minus |= used.minus if tail else f.minus
    at = settle(bind_path(used.at, bind) + rest, when)
    if len(at) > MAX_KEY_DEPTH:
        at, minus = at[:MAX_KEY_DEPTH], NONE
    return {"at": at, "minus": minus, "when": when,
            "read": extend_read(f.read, tail) if f.origin.param is not None and tail else f.read}


# --------------------------------------------------------------------- fact sets
def shape(f):
    # The scope of a write is a dict: only the table, the column and the place of the write count.
    return (f.read, f.at, f.minus, f.when, f.reviewed, f.rewritten, f.column, f.stored[:4])


def part_limit(f, limit):
    """Size limit for the facts that share the key paths of ``f``."""
    keys = f.at + f.read
    merged = keys and not f.minus and not f.when and not any(is_literal(k) for k in keys)
    return limit * MERGED_PART_FACTOR if merged else limit


def fact_key(f):
    o = f.origin
    return (o.path, o.span[0], o.span[1], o.param, f.neut, f.weak, bool(f.assumed)) + shape(f)


def covers_path(a, b):
    return all(x == y or x == ANY and y not in (DEEP, KEYS) for x, y in zip(a, b))


def covers(f, g):
    """True when f makes g redundant: at least as dangerous, not less certain and not a narrower trace."""
    if not (f.neut <= g.neut and f.weak <= g.weak and (not f.assumed or bool(g.assumed))):
        return False
    if not (f.reviewed <= g.reviewed and f.rewritten >= g.rewritten):
        return False
    if f.column != g.column or f.stored[:4] != g.stored[:4]:
        return False
    if not f.when <= g.when or len(f.read) != len(g.read) or len(f.at) > len(g.at) or \
            not covers_path(f.read, g.read) or not covers_path(f.at, g.at):
        return False
    if len(f.at) < len(g.at):
        return f.origin.param is None and not f.minus
    return f.minus <= g.minus


def proven_first(items, limit):
    """Apply a size cap that drops assumed entries before proven entries."""
    if len(items) <= limit:
        return items
    return sorted(items, key=lambda item: bool(item.assumed))[:limit]


def bounded(facts):
    """Apply the size limits: extra key paths become any key, then assumed facts go before proven facts."""
    if len(facts) <= MAX_FACTS:
        return tuple(facts)
    groups = {}
    parts = {}  # review state -> number of groups; reviewed traces never crowd out other traces
    for f in facts:
        review = f.reviewed, f.rewritten
        # A stored value keeps its row key: any key would mix the columns. MAX_COLUMN_FACTS limits these facts.
        if shape(f) not in groups and parts.get(review, 0) >= MAX_PARTS and not f.stored:
            f = widen(f)
        if shape(f) not in groups and not f.stored:
            parts[review] = parts.get(review, 0) + 1
        group = groups.setdefault(shape(f), [])
        if not any(g.origin == f.origin and covers(g, f) for g in group):
            group.append(f)
    return tuple(f for group in groups.values() for f in proven_first(group, part_limit(group[0], MAX_FACTS)))


def t_join(a, b):
    if not b or a is b:
        return a
    if not a:
        return b
    result = list(a)
    for f in b:
        skip = replaced = False
        for index, g in enumerate(result):
            if g.origin is not f.origin and g.origin != f.origin:
                continue
            if covers(g, f):
                skip = True
                break
            if covers(f, g):
                result[index] = None
                replaced = True
        if replaced:
            result = [g for g in result if g is not None]
        if not skip:
            result.append(f)
    return bounded(result)


def t_map(t, change, *args):
    """Apply a key-path function to each fact, drop the lost facts and join the rest."""
    if not t:
        return t
    out = [g for g in (change(f, *args) for f in t) if g is not None]
    return t_join(tuple(out[:1]), tuple(out[1:])) if len(out) > 1 else tuple(out)


def t_place(t, path):
    for key in reversed(path):
        t = t_map(t, place, key)
    return t


def t_text(t):
    """Facts of the value itself: an array element does not reach the text of its array."""
    return tuple(f for f in t if not f.at) if any(f.at for f in t) else t


def t_keys(t):
    """Facts of the keys of an array."""
    return t_map(t, select, KEYS)


def t_step(t, step):
    if not t:
        return t
    return tuple(f._replace(steps=cap_steps(f.steps + (step,))) for f in t)


def t_reviewed(t, mark):
    """Add a review mark. It says nothing about array keys, and a mark never drops a fact."""
    if not mark:
        return t
    return tuple(f if f.origin.kind == "unsure" or f.at[:1] == (KEYS,) else f._replace(reviewed=f.reviewed | mark)
                 for f in t)


def harmless(t, _):
    """Facts after a check that the text has only harmless characters."""
    return tuple(f if is_marker(f) else f._replace(neut=f.neut | HARMLESS) for f in t)


def unreviewed(f):
    """The fact on a path where a validator did not necessarily run."""
    return f._replace(reviewed=NONE) if f.reviewed else f


def changed(f):
    """The fact after a function changed its text."""
    return f._replace(reviewed=NONE, rewritten=f.origin.param is not None)


def function_id(path, start_byte):
    """Stable name of one function declaration for reviews."""
    return "V" + hashlib.sha256(("%s|%d" % (path, start_byte)).encode("utf-8")).hexdigest()[:16]


def source_key(kind, label, path, start_byte):
    """Identity of a source. Each read of the same request value counts as the same source."""
    return (kind, label) if kind == "request_global" else (path, start_byte)


def t_sanitize(t, name, path, span, neut, weak):
    if not t:
        return t
    record = (name, path, span, neut, weak)
    out = []
    for f in t:
        merged = f.neut | neut
        if merged >= ALL:
            continue
        sans = f.sans if len(f.sans) >= MAX_SANITIZERS else f.sans + (record,)
        out.append(f._replace(neut=merged, weak=f.weak | weak, sans=sans))
    return tuple(out)


def assumption_text(targets):
    """One limitation that names every call target a finding assumes."""
    names = sorted(targets)
    text = "The engine assumed that this flow runs %s." % ", ".join(name + "()" for name in names)
    if len(names) == 1:
        text = "The engine assumed that this call runs %s()." % names[0]
    if any("::" in name for name in names):
        text += " The receiver class is unknown."
    if any("::" not in name for name in names):
        text += " The project declares the function more than once."
    return text


# A superglobal or property that this scope did not write holds this fact. A read replaces it with
# the request value or with the facts of the class.
OUTSIDE = (Fact(Origin("", (0, 0, 0, 0), "outside", "", "high", None, False), (), NONE, NONE, (), False),)
# Result of an unknown function that got untrusted input. It is never reported, but a write of it
# to an array key is no proof that the key is clean.
UNSURE = (Fact(Origin("", (0, 0, 0, 0), "unsure", "", "high", None, False), (), NONE, NONE, (), False),)


def is_marker(f):
    """True for the internal facts, which are never findings: the two above and a prepared write statement."""
    return f.origin.kind in ("outside", "unsure", "statement")


def initial(key):
    """Facts of a state entry that the scope did not write."""
    if key in vr.SUPERGLOBAL_SOURCES or key in ("_SERVER", UPLOAD_OPEN) or "::" in key or \
            key.startswith("this->") and key.count("->") == 1:
        return OUTSIDE
    return ()


def state_join(a, b):
    if a is None:
        return b
    if b is None:
        return a
    out = dict(a)
    for key, value in b.items():
        out[key] = t_join(out[key] if key in out else initial(key), value)
    for key in a.keys() - b.keys():
        start = initial(key)
        if start:
            out[key] = t_join(out[key], start)
    return out


def state_sig(st):
    return {k: frozenset(fact_key(f) for f in v) for k, v in st.items()}


def join_all(states):
    result = None
    for s in states:
        result = state_join(result, s)
    return result


def put(bucket, key, item, limit):
    """Add an effect to a bounded dict; assumed effects never replace or crowd out proven effects."""
    old = bucket.get(key)
    if old is not None:
        if item.fact.assumed or not old.fact.assumed:
            return
    elif len(bucket) >= limit:
        spare = [k for k, v in bucket.items() if v.fact.assumed]
        if item.fact.assumed or not spare:
            return
        del bucket[spare[-1]]
    bucket[key] = item


class Summary:
    """Effects of one function: values that reach a sink, a property or the return value.

    ``effects`` maps (kind, parameter, review state) to {key-path shape: {identity: Effect}}. The parameter is
    None for a source inside the function. The limits apply to each shape and review state.
    """
    LIMITS = {"hit": MAX_HITS_PER_PARAM, "property": 8, "return": 8}

    def __init__(self):
        self.effects = {}

    def add(self, kind, target, f):
        f = export(f)
        shapes = self.effects.setdefault((kind, f.origin.param, f.reviewed, f.rewritten), {})
        if shape(f) not in shapes and len(shapes) >= MAX_PARTS and not f.stored:
            f = widen(f)
        name = (target.rule, target.path, target.span[0], target.argument) if kind == "hit" else target
        put(shapes.setdefault(shape(f), {}), (name, f.origin, f.neut, f.weak), Effect(target, f),
            part_limit(f, self.LIMITS[kind]))

    def items(self):
        for (kind, param, *_), shapes in self.effects.items():
            for effects in shapes.values():
                for effect in effects.values():
                    yield kind, param, effect

    def sig(self):
        return {group: {part: {identity: bool(x.fact.assumed) for identity, x in effects.items()}
                        for part, effects in shapes.items()}
                for group, shapes in self.effects.items()}


class FuncDecl:
    def __init__(self, did, path, node, display, kind, name_l, class_key, ns, imports, params):
        self.id = did
        self.path = path
        self.node = node
        self.display = display
        self.kind = kind
        self.name_l = name_l
        self.class_key = class_key
        self.ns = ns
        self.imports = imports
        self.params = params          # [Param]
        self.pindex = {p.name: i for i, p in enumerate(params)}
        self.variadic_last = bool(params and params[-1].variadic)


class ClassInfo:
    def __init__(self, key, display, parent):
        self.key = key
        self.display = display
        self.parent = parent
        self.traits = []


def new_imports():
    return {"class": {}, "function": {}}


class Engine:
    def __init__(self, sources, max_findings, reviews=None, database=None):
        self.sources = sources
        self.database = database      # None: no stored XSS
        self.codeigniter = any(b"CodeIgniter" in data or b"BASEPATH" in data for _, data in sources)
        self.declared = {}            # table -> {column in lower case: (column, type)} of the SQL file
        self.written = {}             # table -> {column in lower case: column} of the writes
        self.statements = {}          # (path, start byte, end byte) -> (SQL texts, columns of their SELECTs) or None
        self.main_reads = set()       # (table key, column or "*") that the top level of a file read
        self.reread = False           # a column that was already read has new values
        self.max_findings = max_findings
        self.recording = reviews is not None   # collect the review candidates
        self.given_reviews = list(reviews or ())
        self.reviews = {}             # decl id -> (function id, kind, parameter, classes)
        self.ignored_reviews = set()  # function ids of reviews that are out of date or unknown
        self.data = {}                # path -> bytes of each parsed file
        self.globals = None           # result of global_names()
        self.by_fid = {}              # function id -> decl
        self.callees = {}             # decl id -> ids of the functions that its body can call
        self.reached = {}             # (decl id, parameter) -> source keys that a caller passes
        self.forwards = {}            # (decl id, parameter) -> parameters that get this parameter
        self.return_sites = {}        # decl id -> spans of the calls that returned a parameter
        self.condition_sites = {}     # decl id -> (path, start byte) of calls in conditions and statements
        self.suppressed = {}          # id -> finding whose trace passed a reviewed validator of its class
        self.suppressed_assumed = set()
        self.suppressed_by = {}       # id -> function ids of these validators
        self.unreviewed_ids = set()   # ids with a trace that no review covers
        self.suppressed_capped = False
        self.deadline = time.monotonic() + TIME_BUDGET_SECONDS
        self.tick = 0
        self.depth = 0
        self.truncated = False
        self.limitations = list(vr.LIMITATIONS)
        self.diagnostics = []
        self.diag_seen = set()
        self.files = {}               # path -> (data, root)
        self.files_parsed = 0
        self.files_with_errors = 0
        self.decls = []
        self.functions = {}           # key -> [decl]
        self.methods = {}             # (class_key, name) -> decl
        self.methods_by_name = {}     # name -> [decl] over every class
        self.classes = {}
        self.constants = {}           # (class_key, name) -> literal key, or None
        self.constant_items = {}      # (class_key, name) -> literal_items() of its array, or None
        self.byref_names = set()      # functions and methods with a by-reference parameter
        self.writes = {}              # (path, scope start byte) -> result of scope_writes()
        self.checks = {}              # decl id -> result of check_of()
        self.called = set()           # decl ids that a followed call reaches from another function
        self.open_calls = set()       # decl ids that an unfollowed call or a hook can reach with any key
        self.summaries = {}
        self.deps = {}
        self.findings = {}
        self.assumed_ids = set()      # ids of findings that depend on an assumed call target
        self.capped = False
        self.scope_ids = set()
        self.sources_seen = set()
        self.sinks_seen = set()
        self.unknown = set()
        self.resolved = set()
        self.forked = set()           # ambiguous call sites followed into each candidate
        self.over_cap = set()         # ambiguous call sites with too many candidates
        self.ambiguous = set()        # array_map callables that name several declarations
        self.unresolved_methods = 0
        self.deep_files = set()
        self.props = {}               # (class_key, prop) -> tainted facts written anywhere in the class
        self.prop_readers = {}        # (class_key, prop) -> decl ids that read it
        self.hook_params = {}         # decl id -> {hook: {source position: core sanitizer or None}}
        self.queue = deque()
        self.queued = set()
        self.counts = {}
        if database is not None:
            self.declared = {table: {name.lower(): (name, kind) for name, kind in columns}
                             for table, columns in database.tables.items()}
            for text in vr.STORED_LIMITATIONS:
                self.limit(text)

    def enqueue(self, did):
        if did not in self.queued:
            self.queue.append(did)
            self.queued.add(did)

    def add_hook_source(self, decl, hook, positions):
        known = self.hook_params.setdefault(decl.id, {}).setdefault(hook, {})
        if any(p not in known for p in positions):
            known.update(positions)
            self.enqueue(decl.id)

    def add_prop_facts(self, key, facts):
        old = self.props.get(key, ())
        table = key[0].startswith(TABLE_KEY)
        if table and len(old) >= MAX_COLUMN_FACTS:
            if not {fact_key(f) for f in facts} <= {fact_key(f) for f in old}:
                self.limit("A database column has more than %d write flows. The others were not followed."
                           % MAX_COLUMN_FACTS)
            return
        new = t_join(old, facts)
        if new is not old and {fact_key(f) for f in new} != {fact_key(f) for f in old}:
            self.props[key] = new
            readers = self.prop_readers.get(key, set())
            if table:
                any_column = key[0], "*"
                readers = readers | self.prop_readers.get(any_column, set())
                self.reread = self.reread or key in self.main_reads or any_column in self.main_reads
            for rid in sorted(readers):
                self.enqueue(rid)

    def sql_of(self, path, node):
        """(SQL texts, columns that their SELECTs return) of a database call, or None."""
        site = path, node.start_byte, node.end_byte
        if site not in self.statements:
            texts = self.database.read(*site)
            self.statements[site] = None if texts is None else (
                texts, [item for text in texts for item in sv.selected_columns(text) or ()])
        return self.statements[site]

    def column_name(self, table, column):
        """The spelling of a column: from the SQL file, else from a write."""
        declared = self.declared.get(table, {}).get(column)
        return declared[0] if declared else self.written[table][column]

    def class_chain(self, class_key):
        out = []
        stack = [class_key]
        while stack and len(out) < 16:
            key = stack.pop(0)
            if key is None or key in out:
                continue
            out.append(key)
            info = self.classes.get(key)
            if info is not None:
                stack.extend(info.traits)
                stack.append(info.parent)
        return out

    # ------------------------------------------------------------ diagnostics
    def diag(self, path, code, message):
        key = (path, code)
        if key in self.diag_seen or len(self.diagnostics) >= MAX_DIAGNOSTICS:
            return
        self.diag_seen.add(key)
        self.diagnostics.append({"path": path, "code": code, "message": message})

    def limit(self, text):
        if text not in self.limitations:
            self.limitations.append(text)

    # ---------------------------------------------------------------- parsing
    def parse_all(self):
        parser = Parser(PHP)
        for path, data in sorted(self.sources, key=lambda item: item[0]):
            if time.monotonic() > self.deadline:
                self.truncated = True
                self.limit("Time budget exhausted while parsing; remaining files were not scanned.")
                self.diag(path, "time_budget_exceeded", "file skipped: time budget exhausted")
                continue
            if path in self.files:
                continue
            self.data[path] = data
            try:
                root = parser.parse(data).root_node
            except Exception as error:  # parser failure is data, never fatal
                self.diag(path, "parse_failed", "tree-sitter could not parse the file: %s" % type(error).__name__)
                continue
            self.files_parsed += 1
            if self.collect(path, data, root):
                self.files[path] = (data, root)

    def collect(self, path, data, root):
        """Register declarations; return False when the file exceeds the node budget."""
        count = 0
        errors = 0
        first_error = None
        stack = [("node", root, ("", None, "", new_imports()))]
        while stack:
            kind, node, ctx = stack.pop()
            count += 1
            if count > NODE_BUDGET:
                self.truncated = True
                self.limit("A file exceeded the per-file node budget and was skipped.")
                self.diag(path, "node_budget_exceeded", "file has more than %d syntax nodes" % NODE_BUDGET)
                return False
            ty = node.type
            if ty == "ERROR" or node.is_missing:
                errors += 1
                if first_error is None:
                    first_error = node.start_point.row + 1
            ns, class_key, class_display, imports = ctx
            if kind == "seq":
                children = []
                for c in node.children:
                    if c.type == "namespace_definition":
                        name = c.child_by_field_name("name")
                        body = c.child_by_field_name("body")
                        new_ns = self.src(data, name) if name is not None else ""
                        if body is None:
                            ns, imports = new_ns, new_imports()
                        else:
                            stack.append(("seq", body, (new_ns, class_key, class_display, new_imports())))
                        continue
                    if c.type == "namespace_use_declaration":
                        self.parse_use(data, c, imports)
                        continue
                    children.append((c, (ns, class_key, class_display, imports)))
                for c, cctx in reversed(children):
                    stack.append(("node", c, cctx))
                continue
            if ty == "program":
                stack.append(("seq", node, ctx))
                continue
            if ty in LEAFY:
                continue
            if ty in CLASS_LIKE:
                name_node = node.child_by_field_name("name")
                if ty == "anonymous_class":
                    name = "class@anonymous"
                    key = "class@anonymous#%s#%d" % (path, node.start_byte)
                    display = name
                else:
                    name = self.src(data, name_node) if name_node is not None else "?"
                    full = (ns + "\\" + name) if ns else name
                    key = full.lower()
                    display = full
                parent = None
                for c in node.children:
                    if c.type == "base_clause":
                        for n in c.named_children:
                            if n.type in ("name", "qualified_name"):
                                parent = self.class_key(self.src(data, n), ns, imports)
                                break
                self.classes[key] = ClassInfo(key, display, parent)
                body = node.child_by_field_name("body")
                if body is not None:
                    stack.append(("node", body, (ns, key, display, imports)))
                continue
            if ty == "const_element" and class_key is not None:
                named = [c for c in node.named_children if c.type != "comment"]
                if len(named) == 2:
                    constant = (class_key, self.src(data, named[0]))
                    self.constants[constant] = literal_key(data, named[1])
                    items = literal_items(named[1], lambda n: ANY if literal_key(data, n) is None else literal_key(data, n))
                    known = self.constant_items.get(constant, items)  # a second declaration can have another list
                    self.constant_items[constant] = items if items == known else None
                continue
            if ty == "use_declaration" and class_key is not None:
                info = self.classes.get(class_key)
                if info is not None:
                    for n in node.named_children:
                        if n.type in ("name", "qualified_name"):
                            info.traits.append(self.class_key(self.src(data, n), ns, imports))
                continue
            if ty in ("function_definition", "method_declaration"):
                name_node = node.child_by_field_name("name")
                body = node.child_by_field_name("body")
                if name_node is not None and body is not None and (ty == "function_definition" or class_key):
                    name = self.src(data, name_node)
                    params = self.params_of(data, node)
                    plist = node.child_by_field_name("parameters")
                    if plist is not None and any(
                            c.type == "reference_modifier" for p in plist.named_children for c in p.children):
                        self.byref_names.add(name.lower())
                    if ty == "function_definition":
                        display = (ns + "\\" + name) if ns else name
                        decl = FuncDecl(len(self.decls), path, node, display, "function",
                                        display.lower(), None, ns, imports, params)
                        self.functions.setdefault(display.lower(), []).append(decl)
                    else:
                        display = "%s::%s" % (class_display, name)
                        decl = FuncDecl(len(self.decls), path, node, display, "method",
                                        name.lower(), class_key, ns, imports, params)
                        self.methods.setdefault((class_key, name.lower()), decl)
                        self.methods_by_name.setdefault(name.lower(), []).append(decl)
                    self.decls.append(decl)
                    self.summaries[decl.id] = Summary()
                if body is not None:
                    stack.append(("node", body, (ns, None if ty == "function_definition" else class_key,
                                                 class_display, imports)))
                continue
            if ty == "namespace_definition":
                name = node.child_by_field_name("name")
                body = node.child_by_field_name("body")
                if body is not None:
                    stack.append(("seq", body, (self.src(data, name) if name is not None else "",
                                                class_key, class_display, new_imports())))
                continue
            children = node.children
            for c in reversed(children):
                stack.append(("node", c, ctx))
        if errors:
            self.files_with_errors += 1
            self.diag(path, "syntax_error_partial",
                      "%d syntax error node(s), first near line %s; erroneous subtrees were skipped"
                      % (errors, first_error))
        return True

    @staticmethod
    def src(data, node):
        return data[node.start_byte:node.end_byte].decode("utf-8", "replace")

    def params_of(self, data, node):
        params = []
        plist = node.child_by_field_name("parameters")
        if plist is None:
            return params
        for p in plist.named_children:
            if p.type in ("simple_parameter", "variadic_parameter", "property_promotion_parameter"):
                nm = p.child_by_field_name("name")
                if nm is not None:
                    default = p.child_by_field_name("default_value")
                    key = literal_key(data, default)
                    if key is None and default is not None:
                        key = CONSTANT_KEYS.get(self.src(data, default).lower())
                    params.append(Param(self.src(data, nm).lstrip("$"), p.type == "variadic_parameter",
                                        ANY if key is None else key))
        return params

    def parse_use(self, data, node, imports):
        text = re.sub(r"\s+", " ", self.src(data, node)).strip().rstrip(";").strip()
        text = re.sub(r"^use\s+", "", text, flags=re.I)
        kind = "class"
        low = text.lower()
        if low.startswith("function "):
            kind, text = "function", text[9:]
        elif low.startswith("const "):
            return
        prefix = ""
        if "{" in text:
            prefix, rest = text.split("{", 1)
            prefix = prefix.strip().strip("\\") + "\\"
            text = rest.rstrip("} ").strip()
        for item in text.split(","):
            item = item.strip()
            if not item:
                continue
            item_kind = kind
            lowered = item.lower()
            if lowered.startswith("function "):
                item_kind, item = "function", item[9:].strip()
            elif lowered.startswith("const "):
                continue
            parts = re.split(r"\s+as\s+", item, flags=re.I)
            full = (prefix + parts[0].strip().lstrip("\\")).lower()
            alias = parts[1].strip().lower() if len(parts) > 1 else full.rsplit("\\", 1)[-1]
            imports[item_kind][alias] = full

    # ------------------------------------------------------------- resolution
    def class_key(self, raw, ns, imports):
        low = raw.strip().lower()
        if low.startswith("\\"):
            return low[1:]
        if low.startswith("namespace\\"):
            low = low[10:]
            return (ns.lower() + "\\" + low) if ns else low
        first, _, rest = low.partition("\\")
        if first in imports["class"]:
            base = imports["class"][first]
            return base + ("\\" + rest if rest else "")
        return (ns.lower() + "\\" + low) if ns else low

    def function_candidates(self, raw, ns, imports):
        """Every declaration under the first key that PHP name resolution finds."""
        low = raw.strip().lower()
        keys = []
        if low.startswith("\\"):
            keys.append(low[1:])
        elif low.startswith("namespace\\"):
            keys.append((ns.lower() + "\\" if ns else "") + low[10:])
        elif "\\" in low:
            first, _, rest = low.partition("\\")
            if first in imports["class"]:
                keys.append(imports["class"][first] + "\\" + rest)
            keys.append((ns.lower() + "\\" if ns else "") + low)
        else:
            if low in imports["function"]:
                keys.append(imports["function"][low])
            if ns:
                keys.append(ns.lower() + "\\" + low)
            keys.append(low)
        for key in keys:
            found = self.functions.get(key)
            if found:
                return found
        return []

    def find_method(self, class_key, mname):
        seen = set()
        stack = [class_key]
        while stack and len(seen) < 16:
            key = stack.pop(0)
            if key is None or key in seen:
                continue
            seen.add(key)
            decl = self.methods.get((key, mname))
            if decl is not None:
                return decl
            info = self.classes.get(key)
            if info is not None:
                stack.extend(info.traits)
                stack.append(info.parent)
        return None

    def constant(self, table, class_key, name, late):
        """Entry of a class constant in ``table``, or None. ``late``: `static::X`, which a subclass can replace."""
        value = next((table[(c, name)] for c in self.class_chain(class_key) if (c, name) in table), None)
        if value is None or late and any(
                n == name and v != value and class_key in self.class_chain(c) for (c, n), v in table.items()):
            return None
        return value

    def scope_writes(self, path, root, data):
        """({variable: number of writes}, {variable: its last plain assignment}, shared variables) of a scope.

        A write in a loop or through a reference counts twice. ANY counts the writes to unknown variables.
        A shared variable has a second name (a reference or ``global``) that can also change it.
        """
        site = (path, root.start_byte)
        if site in self.writes:
            return self.writes[site]
        counts, assigned, shared = self.writes[site] = {}, {}, set()
        writers = self.byref_names | vr.OUT_PARAMS.keys() | vr.ARRAY_APPEND | vr.ARRAY_REINDEX | vr.ARRAY_CHANGES
        stack = [(root, 1)]
        while stack:
            node, weight = stack.pop()
            ty = node.type
            if ty in LEAFY or node is not root and (ty in CLASS_LIKE or ty == "function_definition"):
                continue
            targets = []
            if ty in ("assignment_expression", "augmented_assignment_expression"):
                left = node.child_by_field_name("left")
                targets = [(left, weight)]
                if ty == "assignment_expression" and left is not None and left.type == "variable_name":
                    assigned[self.src(data, left)[1:]] = node
            elif ty == "update_expression":
                targets = [(node.child_by_field_name("argument"), weight)]
            elif ty == "catch_clause":
                targets = [(node.child_by_field_name("name"), weight)]
            elif ty == "reference_assignment_expression":
                targets = [(node.child_by_field_name(side), 2) for side in ("left", "right")]
            elif ty in ("by_ref", "global_declaration", "static_variable_declaration", "unset_statement"):
                targets = [(c, 2) for c in node.named_children]
            elif ty == "foreach_statement":
                body = node.child_by_field_name("body")
                targets = [(c, 2) for c in node.named_children[1:] if c != body]
            elif ty.endswith("call_expression"):
                name = node.child_by_field_name("function") or node.child_by_field_name("name")
                args = node.child_by_field_name("arguments")
                called = self.src(data, name).lower().rsplit("\\", 1)[-1] if name is not None else ""
                if args is not None and called in writers:
                    targets = [(c.named_children[-1], 2) for c in args.named_children if c.named_children]
                if called == "extract":
                    counts[ANY] = counts.get(ANY, 0) + 1
            while targets:
                target, times = targets.pop()
                if target is None:
                    continue
                if target.type == "variable_name":
                    name = self.src(data, target)[1:]
                    counts[name] = counts.get(name, 0) + times
                    if ty in ALIASING:
                        shared.add(name)
                elif target.type == "dynamic_variable_name":
                    counts[ANY] = counts.get(ANY, 0) + times
                elif target.type == "subscript_expression":
                    targets.append((target.named_children[0], times))
                elif target.type in ("list_literal", "pair", "by_ref", "parenthesized_expression"):
                    targets.extend((c, times) for c in target.named_children)
            if ty in LOOPS:
                weight = 2
            stack.extend((c, weight) for c in node.named_children)
        return counts, assigned, shared

    def check_of(self, decl):
        """(parameter index, key path, mark) of the values that are safe if it returns true, and if false."""
        if decl.id not in self.checks:
            self.checks[decl.id] = NONE, NONE   # a function that calls itself is no check
            self.checks[decl.id] = self.find_check(decl)
        return self.checks[decl.id]

    def find_check(self, decl):
        """Only a function whose single exit returns a check of parameters that it does not change is a check."""
        body = decl.node.child_by_field_name("body")
        if body is None or decl.path not in self.files:
            return NONE, NONE
        exits = [n for n in own_nodes(body) if n.type in ("return_statement", "yield_expression")]
        if len(exits) != 1 or exits[0].type != "return_statement" or exits[0].parent != body:
            return NONE, NONE
        scope = self.decl_scope(decl, None)
        expr = scope.first_named(exits[0])
        if expr is None or any(n.type == "function_call_expression" and not scope.list_is_fixed(n)
                               for n in own_nodes(expr)):
            return NONE, NONE
        writes, *_ = self.scope_writes(decl.path, decl.node, scope.data)
        fixed = {p.name for p in decl.params if not p.variadic and not writes.get(p.name) and not writes.get(ANY)}
        return tuple(frozenset((decl.pindex[name], path, mark) for name, path, mark in side if name in fixed)
                     for side in scope.guard_sets(expr))

    # ----------------------------------------------------------------- reviews
    def global_names(self):
        """Variables of the file scope that a function can change through ``global`` or ``$GLOBALS``."""
        if self.globals is None:
            self.globals = set()
            for data in self.data.values():
                for names, key in GLOBAL_USE.findall(data):
                    self.globals.update(re.findall(r"\$(\w+)", names.decode("utf-8", "replace")))
                    self.globals.add(key.decode("utf-8", "replace"))
        return self.globals

    def index_functions(self):
        self.by_fid = {function_id(d.path, d.node.start_byte): d for d in self.decls}

    def direct_callees(self, decl):
        """Ids of every project function that a call or a callable string in this function can name."""
        found = self.callees.get(decl.id)
        if found is not None:
            return found
        found = self.callees[decl.id] = set()
        data = self.data[decl.path]
        info = self.classes.get(decl.class_key)
        stack = [decl.node]
        while stack:
            node = stack.pop()
            stack.extend(node.named_children)
            ty = node.type
            targets = []
            if ty == "function_call_expression":
                fn = node.child_by_field_name("function")
                if fn is not None and fn.type in ("name", "qualified_name", "relative_name"):
                    targets = self.function_candidates(self.src(data, fn), decl.ns, decl.imports)
            elif ty.endswith("call_expression"):
                nm = node.child_by_field_name("name")
                if nm is not None and nm.type == "name":
                    targets = self.methods_by_name.get(self.src(data, nm).lower(), [])
            elif ty == "object_creation_expression":
                for c in node.named_children:
                    if c.type in ("name", "qualified_name", "relative_scope"):
                        word = self.src(data, c).lower()
                        key = decl.class_key if word in ("self", "static") else \
                            (info.parent if info is not None else None) if word == "parent" else \
                            self.class_key(word, decl.ns, decl.imports)
                        targets = [self.find_method(key, "__construct")] if key else []
            elif ty in ("string", "encapsed_string"):
                literal = self.src(data, node)[1:-1].replace("\\\\", "\\")
                cls, _, method = literal.rpartition("::")
                if cls:
                    targets = [self.find_method(vr.fold(cls), method.lower())]
                elif literal:
                    targets = list(self.function_candidates(literal, decl.ns, decl.imports))
                    pair = node.parent.parent if node.parent is not None else None
                    if pair is not None and pair.type == "array_creation_expression" and pair.named_child_count == 2:
                        targets += self.methods_by_name.get(literal.lower(), [])
            found.update(t.id for t in targets if t is not None)
        return found

    def digest(self, decl):
        """Hash of the source of the function and of every project function that it can call."""
        seen = {decl.id}
        stack = [decl]
        while stack:
            for did in self.direct_callees(stack.pop()):
                if did not in seen:
                    seen.add(did)
                    stack.append(self.decls[did])
        parts = sorted(
            (d.path, d.node.start_byte,
             hashlib.sha256(self.data[d.path][d.node.start_byte:d.node.end_byte]).hexdigest())
            for d in (self.decls[did] for did in seen))
        return hashlib.sha256(repr(parts).encode("utf-8")).hexdigest()

    def describe(self, decl):
        return {"id": function_id(decl.path, decl.node.start_byte), "name": decl.display, "path": decl.path,
                "span": span_dict(span_of(decl.node)), "parameters": [p.name for p in decl.params],
                "digest": self.digest(decl)}

    def load_reviews(self):
        """Accept the reviews of functions that still have the reviewed source. Ignore every other entry."""
        for entry in self.given_reviews:
            try:
                fid, parameter, kind = entry["function_id"], entry["parameter"], entry["kind"]
                classes = frozenset(entry["classes"])
                decl = self.by_fid.get(fid)
                valid = (decl is not None and decl.id not in self.reviews and kind in REVIEW_KINDS
                         and classes and classes <= ALL and type(parameter) is int
                         and 0 <= parameter < len(decl.params) and not decl.params[parameter].variadic
                         and entry["digest"] == self.digest(decl))
            except (KeyError, TypeError):
                fid = entry.get("function_id") if isinstance(entry, dict) else None
                valid = False
            if valid:
                self.reviews[decl.id] = (fid, kind, parameter, classes)
            elif isinstance(fid, str):
                self.ignored_reviews.add(fid)

    def review_mark(self, targets, kind):
        """The mark of a call, only if every function that it can run has a review of this kind."""
        reviews = [self.reviews.get(decl.id) for decl in targets]
        if not reviews or not all(r is not None and r[1] == kind for r in reviews):
            return NONE
        classes = frozenset.intersection(*(r[3] for r in reviews))
        return frozenset((r[0], classes) for r in reviews) if classes else NONE

    # --------------------------------------------------------------- analysis
    def analyze(self):
        for d in sorted(self.decls, key=lambda d: (d.path, d.node.start_byte)):
            self.enqueue(d.id)
        for _ in range(4):
            self.drain()
            self.reread = False
            self.analyze_mains()
            self.release_uncalled()
            if not self.queue and not self.reread:
                break
        self.drain()
        self.release_uncalled()

    def release_uncalled(self):
        """Report traces that wait for a key from the caller when no followed call gives one."""
        for did, summary in self.summaries.items():
            if did in self.called and did not in self.open_calls:
                continue
            for kind, param, effect in summary.items():
                if param is not None or kind == "return":
                    continue
                f = bind_fact(effect.fact, lambda index: ANY)
                if kind == "hit":
                    self.emit(f, effect.target)
                else:
                    self.add_prop_facts(effect.target, (f,))

    def analyze_mains(self):
        for path in sorted(self.files):
            data, root = self.files[path]
            info = {"path": path, "name": "{main}", "kind": "file", "span": span_dict(span_of(root))}
            scope = Scope(self, path, data, "", new_imports(), None, info, None, None, False)
            try:
                scope.ex_seq(root.children, {})
            except _ScopeBudget:
                self.scope_budget(path, "{main}")

    def drain(self):
        while self.queue:
            did = self.queue.popleft()
            self.queued.discard(did)
            # Reviewed traces add states that reach a function at different times: give them more rounds.
            if self.counts.get(did, 0) >= MAX_ANALYSES * (2 if self.reviews else 1):
                continue
            self.counts[did] = self.counts.get(did, 0) + 1
            decl = self.decls[did]
            if decl.path not in self.files:
                continue
            summary = Summary()
            try:
                self.analyze_decl(decl, summary)
            except _ScopeBudget:
                self.scope_budget(decl.path, decl.display)
            if self.summaries[did].sig() != summary.sig():
                self.summaries[did] = summary
                for dep in sorted(self.deps.get(did, ())):
                    self.enqueue(dep)
            else:
                self.summaries[did] = summary

    def scope_budget(self, path, name):
        self.truncated = True
        self.limit("A scope exceeded its work budget and was only partly analyzed.")
        self.diag(path, "scope_budget_exceeded", "scope %s exceeded the work budget" % name)

    def decl_scope(self, decl, summary):
        data, _ = self.files[decl.path]
        info = {"path": decl.path, "name": decl.display,
                "kind": "function" if decl.kind == "function" else "method",
                "span": span_dict(span_of(decl.node))}
        scope = Scope(self, decl.path, data, decl.ns, decl.imports, decl.class_key, info, decl, summary, False)
        scope.param_keys = {p.name: PARAM_KEY + str(i) for i, p in enumerate(decl.params) if not p.variadic}
        return scope

    def analyze_decl(self, decl, summary):
        scope = self.decl_scope(decl, summary)
        st = {}
        plist = decl.node.child_by_field_name("parameters")
        index = 0
        if plist is not None:
            for p in plist.named_children:
                if p.type not in ("simple_parameter", "variadic_parameter", "property_promotion_parameter"):
                    continue
                nm = p.child_by_field_name("name")
                if nm is None:
                    continue
                name = scope.vname(nm)
                scope.types[name] = None
                sp = span_of(p)
                origin = Origin(decl.path, sp, "param", "$" + name, "high", index, False)
                st[name] = (Fact(origin, ((decl.path, sp, "parameter $%s of %s()" % (name, decl.display)),),
                                 NONE, NONE, (), False),)
                if p.type == "property_promotion_parameter" and decl.class_key:
                    scope.store_prop(decl.class_key, name, st[name], p)
                if self.reviews and scope.shared(name):
                    st[name] = scope.rewrite(st[name])
                index += 1
        for hook, positions in sorted(self.hook_params.get(decl.id, {}).items()):
            scope.seed_hook_params(decl.node, hook, positions, st)
        body = decl.node.child_by_field_name("body")
        if body is not None:
            scope.ex_seq(body.children, st)

    # --------------------------------------------------------------- findings
    def confidence(self, f, sink):
        conf = sink.base_conf
        if vr.CONFIDENCE_RANK[f.origin.conf] > vr.CONFIDENCE_RANK[conf]:
            conf = f.origin.conf
        if sink.cls in f.weak or sink.cls == "header_injection":
            conf = "low"
        if f.inter:
            conf = CONF_NAMES[min(2, CONF_NAMES.index(conf) + 1)]
        return "low" if f.assumed else conf

    def emit(self, f, sink):
        if f.stored:
            self.emit_stored(f, sink)
            return
        cls = sink.cls
        o = f.origin
        conf = self.confidence(f, sink)
        assumed = bool(f.assumed)
        rule = sink.rule
        if sink.name in UPLOAD_TARGETS and sink.argument == 1:
            # PHP removes the folders from the client's file name: its extension is the risk, not its path.
            named = o.upload and "full_path" not in o.label
            if named != (cls == "file_upload"):
                return
        fid = "F" + hashlib.sha256(("%s|%s|%d|%s|%d" % (
            rule, sink.path, sink.span[0], o.path, o.span[0])).encode("utf-8")).hexdigest()[:16]
        names, found, assumed_ids = self.bucket(f, sink, fid)
        existing = found.get(fid)
        if existing is not None:
            was_assumed = fid in assumed_ids
            if assumed and not was_assumed:
                return
            if assumed == was_assumed and \
                    vr.CONFIDENCE_RANK[existing["confidence"]] <= vr.CONFIDENCE_RANK[conf]:
                return
        elif not self.make_room(found, assumed_ids, assumed, names):
            return
        if assumed:
            assumed_ids.add(fid)
        else:
            assumed_ids.discard(fid)
        found[fid] = self.finding(fid, rule, f, sink, conf,
                                  "%s: %s reaches %s" % (vr.CLASS_INFO[cls]["title"], o.label, sink.name))

    def bucket(self, f, sink, fid):
        """(reviewed validators of the trace, the findings and the assumed ids that it belongs to)."""
        names = {name for name, classes in f.reviewed if sink.cls in classes}
        if names:
            self.suppressed_by.setdefault(fid, set()).update(names)
            return names, self.suppressed, self.suppressed_assumed
        if self.reviews:
            self.unreviewed_ids.add(fid)
        return names, self.findings, self.assumed_ids

    def make_room(self, found, assumed_ids, assumed, names):
        """True if a new finding can be added to ``found``."""
        if len(found) < self.max_findings * 3:
            return True
        if names:
            self.suppressed_capped = True
        else:
            self.capped = True
        if assumed or not assumed_ids:
            return False
        dropped = max(assumed_ids)  # a proven finding takes the place of an assumed one
        assumed_ids.remove(dropped)
        del found[dropped]
        return True

    def finding(self, fid, rule, f, sink, conf, title):
        cls = sink.cls
        o = f.origin
        steps = cap_steps(f.steps + ((sink.path, sink.span, "reaches " + sink.label),))
        sanitizers = []
        for name, spath, sspan, neut, weak in f.sans:
            if cls in weak:
                effect = "weak"
            elif cls not in neut:
                effect = "neutralizes_other_class"
            else:
                continue
            sanitizers.append({"name": name, "path": spath, "span": span_dict(sspan), "effect": effect})
        limitations = list(sink.notes)
        if f.inter and not f.stored:
            limitations.append("Flow crosses a function boundary through call summaries; "
                               "reachability of the call site is not evaluated.")
        if f.assumed:
            limitations.append(assumption_text(f.assumed))
        if o.kind == "wp_hook_param":
            limitations.append("Source is a WordPress hook argument; the hook is assumed "
                               "to run with the visitor's request values.")
        elif o.conf != "high":
            limitations.append("Source recognised by accessor name only.")
        for s in sanitizers:
            if s["effect"] == "weak":
                limitations.append("%s only weakly neutralizes %s." % (s["name"], cls))
        info = vr.CLASS_INFO[cls]
        return {
            "id": fid,
            "rule": rule,
            "class": cls,
            "cwe": info["cwe"],
            "title": title,
            "severity": info["severity"],
            "confidence": conf,
            "source": {"path": o.path, "span": span_dict(o.span), "kind": o.kind, "label": o.label},
            "sink": {"path": sink.path, "span": span_dict(sink.span), "name": sink.name,
                     "argument": sink.argument, "label": sink.label},
            "scope": sink.scope,
            "steps": [{"path": p, "span": span_dict(s), "reason": r} for p, s, r in steps],
            "sanitizers": sanitizers[:MAX_SANITIZERS],
            "interprocedural": bool(f.inter),
            "limitations": limitations,
        }

    def emit_stored(self, f, sink):
        """One finding for each output and column. It collects the writes that reach the output."""
        table, column, path, span, scope, read_path, read_span = f.stored
        low = column.lower()
        name = "%s.%s" % (table, self.column_name(table, low))
        kind = self.declared.get(table, {}).get(low, (None, None))[1]
        conf = self.confidence(f, sink)  # medium at most: a stored value is always ``inter``
        text = kind is None or sv.holds_text(kind)
        if not text:
            conf = "low"
        fid = "F" + hashlib.sha256(("php.xss.stored|%s|%d|%s.%s" % (
            sink.path, sink.span[0], table, low)).encode("utf-8")).hexdigest()[:16]
        names, found, assumed_ids = self.bucket(f, sink, fid)
        entry = self.finding(fid, "php.xss.stored", f, sink, conf,
                             "Stored cross-site scripting: %s saved in %s reaches %s"
                             % (f.origin.label, name, sink.name))
        entry["limitations"].append("One page stores the value and another request prints it. The scan does not "
                                    "check that both use the same row.")
        if not text:
            entry["limitations"].append("The SQL file declares %s as %s. A column of this type cannot store HTML."
                                        % (name, kind))
        assumed = bool(f.assumed)
        finding = found.get(fid)
        if finding is None:
            if not self.make_room(found, assumed_ids, assumed, names):
                return
            finding = found[fid] = dict(entry, stored={"table": table, "column": name.partition(".")[2],
                                                       "type": kind, "writes": {}})
            if assumed:
                assumed_ids.add(fid)
        if not assumed:
            assumed_ids.discard(fid)
        writes = finding["stored"]["writes"]
        key = path, span[0], f.origin.path, f.origin.span[0]
        old = writes.get(key)
        if old is None or vr.CONFIDENCE_RANK[conf] < vr.CONFIDENCE_RANK[old["confidence"]]:
            writes[key] = {
                "path": path, "span": span_dict(span), "scope": scope,
                "read": {"path": read_path, "span": span_dict(read_span)},
                **{field: entry[field] for field in (
                    "source", "steps", "sanitizers", "confidence", "interprocedural", "limitations", "title")}}

    @staticmethod
    def finish_stored(finding):
        """Sort the writes of a stored finding. The best write gives the finding its source and its flow."""
        stored = finding["stored"]
        writes = sorted(stored["writes"].values(), key=lambda w: (
            vr.CONFIDENCE_RANK[w["confidence"]], w["path"], w["span"]["start_byte"], w["source"]["span"]["start_byte"]))
        reads = [w.pop("read") for w in writes]
        for field in ("source", "steps", "sanitizers", "confidence", "interprocedural", "limitations", "title"):
            finding[field] = writes[0][field]
        stored.update(read=reads[0], writes=writes[:MAX_WRITES], writes_omitted=max(0, len(writes) - MAX_WRITES))

    # ------------------------------------------------------------------- run
    def run(self):
        old_limit = sys.getrecursionlimit()
        sys.setrecursionlimit(max(old_limit, RECURSION_LIMIT))
        try:
            try:
                self.parse_all()
                if self.recording:
                    self.index_functions()
                    self.load_reviews()
                self.analyze()
            except _Budget:
                self.truncated = True
                self.limit("Time budget exhausted; results are partial.")
                self.diag("", "time_budget_exceeded", "analysis stopped after %.0f seconds" % TIME_BUDGET_SECONDS)
        finally:
            sys.setrecursionlimit(old_limit)
        return self.result()

    def ordered(self, findings, assumed_ids, capped, name):
        """(sorted findings, True if the list was cut)."""
        ordered = sorted(
            findings,
            key=lambda f: (vr.SEVERITY_RANK[f["severity"]], vr.CONFIDENCE_RANK[f["confidence"]],
                           f["sink"]["path"], f["sink"]["span"]["start_byte"], f["id"]))
        if not capped and len(ordered) <= self.max_findings:
            return ordered, False
        proven = [f for f in ordered if f["id"] not in assumed_ids]
        assumed = [f for f in ordered if f["id"] in assumed_ids]
        kept = {f["id"] for f in (proven + assumed)[:self.max_findings]}
        self.limit("%s list truncated at max_findings=%d." % (name, self.max_findings))
        return [f for f in ordered if f["id"] in kept], True

    # -------------------------------------------------------------- candidates
    def container(self, ranges, path, start_byte):
        """The innermost function around a position, or the file."""
        inside = [(end - start, did) for start, end, did in ranges.get(path, ()) if start <= start_byte < end]
        return min(inside)[1] if inside else path

    def candidates(self, findings):
        """{finding id: ids of the functions whose review can change the finding}."""
        queue = list(self.reached)
        while queue:  # a parameter that is passed on carries the sources of its callers
            node = queue.pop()
            for target in self.forwards.get(node, ()):
                known = self.reached.setdefault(target, set())
                if not self.reached[node] <= known:
                    known |= self.reached[node]
                    queue.append(target)
        by_source = {}
        for (did, _), keys in self.reached.items():
            for key in keys:
                by_source.setdefault(key, set()).add(did)
        ranges = {}
        for d in self.decls:
            ranges.setdefault(d.path, []).append((d.node.start_byte, d.node.end_byte, d.id))
        conditions = {did: {self.container(ranges, *site) for site in sites}
                      for did, sites in self.condition_sites.items()}
        out = {}
        for finding in findings:
            source, sink = finding["source"], finding["sink"]
            key = source_key(source["kind"], source["label"], source["path"], source["span"]["start_byte"])
            sink_in = self.container(ranges, sink["path"], sink["span"]["start_byte"])
            spans = {(s["path"], s["span"]["start_byte"], s["span"]["end_byte"]) for s in finding["steps"]}
            inside = {self.container(ranges, path, start) for path, start, _ in spans} | {sink_in}
            found = {did for did in by_source.get(key, ()) if did != sink_in and (
                self.return_sites.get(did, NONE) & spans or conditions.get(did, NONE) & inside)}
            found = {function_id(self.decls[did].path, self.decls[did].node.start_byte) for did in found}
            found |= self.suppressed_by.get(finding["id"], NONE)
            if found:
                out[finding["id"]] = found
        return out

    def validators(self, findings):
        by_finding = self.candidates(findings)
        counts = {}
        for found in by_finding.values():
            for fid in found:
                counts[fid] = counts.get(fid, 0) + 1

        def order(fid):
            name = re.split(r"::|\\", self.by_fid[fid].display)[-1].lower()
            return not any(word in name for word in vr.VALIDATOR_NAME_WORDS), -counts[fid], fid

        ranked = sorted(counts, key=order)
        position = {fid: index for index, fid in enumerate(ranked)}
        applied = {review[0] for review in self.reviews.values()}
        return {
            "functions": [{**self.describe(self.by_fid[fid]), "findings": counts[fid]} for fid in ranked],
            "by_finding": {key: sorted(found, key=position.get) for key, found in sorted(by_finding.items())},
            "applied": sorted(applied),
            "ignored": sorted(self.ignored_reviews - applied),
        }

    def result(self):
        for finding in (*self.findings.values(), *self.suppressed.values()):
            if "stored" in finding:
                self.finish_stored(finding)
        ordered, cut = self.ordered(self.findings.values(), self.assumed_ids, self.capped, "Finding")
        truncated = self.truncated or cut
        extra = {}
        if self.recording:
            unlisted = self.unreviewed_ids | self.findings.keys()
            suppressed, cut = self.ordered(
                [f for fid, f in self.suppressed.items() if fid not in unlisted],
                self.suppressed_assumed, self.suppressed_capped, "Suppressed finding")
            truncated = truncated or cut
            for f in suppressed:
                decls = sorted((fid, self.by_fid[fid]) for fid in self.suppressed_by[f["id"]])
                f["suppressed_by"] = [{"function_id": fid, "name": d.display, "path": d.path,
                                       "span": span_dict(span_of(d.node))} for fid, d in decls]
            extra = {"suppressed": suppressed, "validators": self.validators(ordered + suppressed)}
        if self.ambiguous:
            self.diag("", "ambiguous_calls", "%d array_map callback(s) matched several project declarations "
                      "and were not followed" % len(self.ambiguous))
        if self.over_cap:
            self.diag("", "fork_cap_exceeded", "%d call(s) matched more than %d project declarations "
                      "and were not followed" % (len(self.over_cap), MAX_CANDIDATES))
        source_counts = {}
        for _, _, _, kind in self.sources_seen:
            source_counts[kind] = source_counts.get(kind, 0) + 1
        sink_counts = {}
        for _, _, cls in self.sinks_seen:
            sink_counts[cls] = sink_counts.get(cls, 0) + 1
        return {
            "schema": 1,
            "engine": "php-ast-taint",
            "engine_version": ENGINE_VERSION,
            "findings": ordered,
            **extra,
            "coverage": {
                "files": len(self.sources),
                "files_parsed": self.files_parsed,
                "files_with_syntax_errors": self.files_with_errors,
                "scopes": len(self.scope_ids),
                "sources_seen": dict(sorted(source_counts.items())),
                "sinks_seen": dict(sorted(sink_counts.items())),
                "unknown_calls": len(self.unknown),
                "project_calls_resolved": len(self.resolved),
                "forked_calls": len(self.forked),
                "property_flows": sum(1 for k, v in self.props.items() if v and not k[0].startswith(TABLE_KEY)),
            },
            "diagnostics": self.diagnostics[:MAX_DIAGNOSTICS],
            "limitations": list(self.limitations),
            "truncated": truncated,
        }


class Scope:
    """Abstract interpreter for one scope (file top level, function, method, closure)."""

    def __init__(self, eng, path, data, ns, imports, class_key, info, owner, summary, is_closure,
                 closure_seen=None):
        self.eng = eng
        self.path = path
        self.data = data
        self.ns = ns
        self.imports = imports
        self.class_key = class_key
        self.info = info
        self.owner = owner
        self.summary = summary
        self.is_closure = is_closure
        self.work = 0
        self.loop_depth = 0
        self.closure_seen = closure_seen if closure_seen is not None else {}  # signature -> result
        self.returned = ()            # facts that the `return` statements of a closure give
        self.types = {}               # variable -> classes from `new`; None after any other write
        self.texts = {}               # variable -> SQL text of its last plain assignment, sv.HOLE for unknown parts
        self.sql_prefix = ""          # the SQL text before the expression that is evaluated
        self.param_keys = {}          # parameter -> key symbol
        self.loop_keys = {}           # variable of a loop over a fixed list -> literal key in this round
        self.loop_rounds = 1          # product of the rounds of these loops
        self.validated = {}           # variable from filter_input() -> (superglobal, key path) that it validated
        self.compared = set()         # variables that a condition compares with a text or a pattern
        self.upload_compared = False  # a condition compares the name or extension of an uploaded file
        eng.scope_ids.add((path, info["span"]["start_byte"], info["kind"]))

    # ---------------------------------------------------------------- helpers
    def text(self, node):
        return self.data[node.start_byte:node.end_byte].decode("utf-8", "replace")

    def vname(self, node):
        return self.data[node.start_byte + 1:node.end_byte].decode("utf-8", "replace")

    def op_of(self, node):
        op = node.child_by_field_name("operator")
        return self.text(op).lower() if op is not None else ""

    def first_named(self, node):
        for c in node.named_children:
            if c.type != "comment":
                return c
        return None

    def lit(self, node, depth=0):
        """Literal string value when the node is a constant string, else None."""
        if node is None or depth > 12:
            return None
        ty = node.type
        if ty == "string":
            return self.data[node.start_byte + 1:node.end_byte - 1].decode("utf-8", "replace")
        if ty == "encapsed_string":
            for c in node.named_children:
                if c.type not in ("string_content", "escape_sequence"):
                    return None
            return self.data[node.start_byte + 1:node.end_byte - 1].decode("utf-8", "replace")
        if ty == "parenthesized_expression":
            return self.lit(self.first_named(node), depth + 1)
        if ty == "binary_expression" and self.op_of(node) == ".":
            a = self.lit(node.child_by_field_name("left"), depth + 1)
            b = self.lit(node.child_by_field_name("right"), depth + 1)
            return a + b if a is not None and b is not None else None
        return None

    def key_of(self, node):
        """Array key of an index expression: a literal, a symbol, or ANY (also for `[]`)."""
        key = literal_key(self.data, node)
        if key is not None:
            return key
        if node is None:
            return ANY
        if node.type == "class_constant_access_expression":
            key = self.class_constant(node, self.eng.constants)
            return ANY if key is None else key
        elif node.type == "name":     # "$a[key]" inside a string; elsewhere it is a global constant
            array = node.parent
            if array.parent is not None and array.parent.type in ("encapsed_string", "heredoc_body") and \
                    (array.prev_sibling is None or array.prev_sibling.type != "{"):
                return self.text(node)
        elif node.type == "variable_name":
            name = self.vname(node)
            if name in self.loop_keys:
                return self.loop_keys[name]
            if self.is_closure and name not in self.param_keys:
                return ANY
            writes = self.writes()[0].get(name, 0)
            if name in self.param_keys:
                return self.param_keys[name] if not writes else ANY
            return LOCAL_KEY + name if writes <= 1 else ANY
        return ANY

    def writes(self):
        root = self.owner.node if self.owner is not None else self.eng.files[self.path][1]
        return self.eng.scope_writes(self.path, root, self.data)

    def class_constant(self, node, table):
        """Entry of `self::X`, `static::X` or `Name::X` in a table of class constants, or None."""
        scope, name = node.named_children[0], self.text(node.named_children[-1])
        word = self.text(scope).lower()
        if scope.type == "relative_scope" and word in ("self", "static"):
            return self.eng.constant(table, self.class_key, name, word == "static")
        if scope.type in ("name", "qualified_name"):
            return self.eng.constant(table, self.eng.class_key(self.text(scope), self.ns, self.imports), name, False)
        return None

    def fixed_items(self, node):
        """``literal_items`` of a literal array, a class constant or a variable that always holds one, or None."""
        if node is None:
            return None
        if node.type == "class_constant_access_expression":
            return self.class_constant(node, self.eng.constant_items)
        if node.type == "variable_name":
            counts, assigned, _ = self.writes()
            write = assigned.get(self.vname(node))
            if write is None or counts[self.vname(node)] != 1 or counts.get(ANY) or not self.runs_before(write, node):
                return None
            node = write.child_by_field_name("right")
        return literal_items(node, lambda n: ANY if n.type == "variable_name" else self.key_of(n))

    @staticmethod
    def runs_before(write, node):
        """True when each path to ``node`` in the same function first runs the assignment ``write``."""
        block = write.parent.parent if write.parent.type == "expression_statement" else None
        if block is None or block.type not in BLOCKS or write.end_byte > node.start_byte:
            return False
        while node is not None and node != block:
            if node.type in CLOSURES:
                return False
            node = node.parent
        return node is not None

    def list_is_fixed(self, call):
        """False for `in_array()` with a list whose values are not all literals; True for every other call."""
        if self.text(call.child_by_field_name("function")).lstrip("\\").lower() != "in_array":
            return True
        args = self.args_of(call.child_by_field_name("arguments"))
        items = self.fixed_items(args[1].node) if len(args) > 1 else None
        return items is not None and all(is_literal(value) for _, value in items)

    def shown(self, node):
        return re.sub(r"\s+", " ", self.text(node))[:80]

    def sql_text(self, node):
        """Literal SQL text of a PHP string node with PHP escapes decoded, or None."""
        if node is None or node.type not in ("string", "encapsed_string"):
            return None
        if node.type == "encapsed_string" and any(
                c.type not in ("string_content", "escape_sequence") for c in node.named_children):
            return None
        raw = self.data[node.start_byte + 1:node.end_byte - 1].decode("utf-8", "replace")
        if node.type == "string":
            return raw.replace("\\'", "'").replace("\\\\", "\\")
        return self.decode_double(raw)

    @staticmethod
    def decode_double(raw):
        """Decode the PHP escapes of a double-quoted string that matter for SQL quoting."""
        out = []
        i = 0
        while i < len(raw):
            c = raw[i]
            if c == "\\" and i + 1 < len(raw):
                nxt = raw[i + 1]
                out.append(nxt if nxt in "\"\\$" else " ")
                i += 2
            else:
                out.append(c)
                i += 1
        return "".join(out)

    def lead_operand(self, node):
        """Leftmost operand of a concatenation (the node itself when it is no concatenation)."""
        n = node
        for _ in range(500):
            if n is None:
                return None
            ty = n.type
            if ty == "parenthesized_expression":
                n = self.first_named(n)
            elif ty == "binary_expression" and self.op_of(n) == ".":
                n = n.child_by_field_name("left")
            else:
                break
        return n

    def lead_lit(self, node):
        """Literal text at the start of a concatenation or interpolation."""
        n = self.lead_operand(node)
        if n is None:
            return ""
        if n.type == "string":
            return self.data[n.start_byte + 1:n.end_byte - 1].decode("utf-8", "replace")
        if n.type == "encapsed_string":
            kids = n.children
            if len(kids) > 1 and kids[1].type == "string_content":
                return self.text(kids[1])
        return ""

    def has_name(self, node, wanted):
        stack = [node]
        count = 0
        while stack and count < 500:
            n = stack.pop()
            count += 1
            if n.type in ("name", "qualified_name") and self.text(n).lstrip("\\").upper() == wanted:
                return True
            stack.extend(n.children)
        return False

    def const_name(self, node):
        if node is not None and node.type in ("name", "qualified_name"):
            return self.text(node).lstrip("\\").lower()
        return None

    def mk_sink(self, cls, name, node, argument, label, base_conf="high", rule=None, notes=()):
        return SinkInfo(rule or ("php.%s.%s" % (cls, name)), cls, self.path, span_of(node), name,
                        argument, label, base_conf, self.info, tuple(notes))

    def source(self, node, kind, label, conf="high", upload=False, neut=NONE):
        sp = span_of(node)
        self.eng.sources_seen.add((self.path, sp[0], sp[1], kind))
        shown = re.sub(r"\s+", " ", label)[:100]
        origin = Origin(self.path, sp, kind, shown, conf, None, upload)
        return (Fact(origin, ((self.path, sp, "source " + shown),), neut, NONE, (), False),)

    def seed_hook_params(self, node, hook, positions, st):
        """Mark the parameters a WordPress hook fills with visitor input as sources."""
        plist = node.child_by_field_name("parameters")
        index = 0
        for p in plist.named_children if plist is not None else ():
            if p.type not in ("simple_parameter", "variadic_parameter", "property_promotion_parameter"):
                continue
            nm = p.child_by_field_name("name")
            if nm is None:
                continue
            if index in positions:
                name = self.vname(nm)
                label = "$%s (%s hook argument %d)" % (name, hook, index + 1)
                fact = self.source(nm, "wp_hook_param", label, "medium")
                if positions[index]:
                    fact = t_sanitize(fact, positions[index], self.path, span_of(nm),
                                      *vr.SANITIZERS[positions[index]])
                st[name] = t_join(st.get(name, ()), fact)
            index += 1

    def register_hook(self, args, st):
        """add_action/add_filter: seed the callback's visitor-controlled parameters."""
        hook = self.lit(args[0].node)
        table = vr.WP_HOOK_SOURCE_PARAMS.get(hook) if hook else None
        callback = args[1].node
        while callback is not None and callback.type == "parenthesized_expression":
            callback = self.first_named(callback)
        if not table or callback is None:
            return
        # WordPress passes the callback only accepted_args arguments (default 1).
        accepted = 1
        given = next((a.node for a in args if a.name == "accepted_args"),
                     args[3].node if len(args) > 3 and not args[3].name else None)
        if given is not None:
            digits = self.text(given).replace("_", "").lower()
            if given.type != "integer" or not digits.isdigit():
                return  # not a plain decimal literal: the argument count is unknown
            accepted = int(digits)
        positions = {p: s for p, s in table.items() if p < accepted}
        if not positions:
            return
        if callback.type in ("anonymous_function", "arrow_function"):
            given = {}
            self.seed_hook_params(callback, hook, positions, given)
            self.run_closure(callback, st, given)
            return
        decls = self.callable_decls(callback)
        if len(decls) == 1:
            self.eng.add_hook_source(decls[0], hook, positions)

    def report(self, sink, taint):
        eng = self.eng
        eng.sinks_seen.add((sink.path, sink.span[0], sink.cls))
        for f in t_text(taint):
            if neutralized(sink.cls, f.neut) or is_marker(f):
                continue
            if f.origin.param is None and not depends_on_caller(f):
                eng.emit(f, sink)
            elif self.summary is not None:
                self.summary.add("hit", sink, f)

    def tick(self):
        eng = self.eng
        eng.tick += 1
        self.work += 1
        if not eng.tick & 1023 and time.monotonic() > eng.deadline:
            raise _Budget()
        if self.work > SCOPE_WORK_BUDGET:
            raise _ScopeBudget()

    # ------------------------------------------------------------------ reviews
    def rewrite(self, t):
        """Facts after a function changed the value: the reviews that they passed no longer hold."""
        return t_map(t, changed) if self.eng.reviews else t

    def unchecked(self, state):
        """The state on a path where the validators that marked it did not necessarily run."""
        if state is None or not self.eng.reviews:
            return state
        return {key: t_map(t, unreviewed) for key, t in state.items()}

    def changed_in_place(self, node, st):
        """A function or a reference can change the variable that ``node`` names or is part of."""
        base, _ = self.subscript_dims(node)
        if self.eng.reviews and base is not None and base.type == "variable_name":
            name = self.vname(base)
            self.set_facts(st, name, self.rewrite(self.facts(st, name)))

    def changes_arguments(self, name, args, st):
        if name in self.eng.byref_names or name in vr.VALUE_CHANGES:
            for a in args:
                self.changed_in_place(a.node, st)

    def in_condition(self, node):
        """True for a call that is a statement or decides a condition."""
        parent = node.parent
        while parent is not None and parent.type in (
                "parenthesized_expression", "unary_op_expression", "binary_expression",
                "error_suppression_expression"):
            if parent.type.endswith(("unary_op_expression", "binary_expression")) and \
                    self.op_of(parent) in ("!", "&&", "||", "and", "or"):
                return True
            node, parent = parent, parent.parent
        if parent is None:
            return False
        return parent.type == "expression_statement" or parent.type in (
            "if_statement", "else_if_clause", "while_statement", "do_statement", "conditional_expression") \
            and parent.child_by_field_name("condition") == node

    def shared(self, name):
        """True when code that does not name the variable can change it, so a review of its value does not last."""
        counts, _, shared = self.writes()
        return name in shared or ANY in counts or self.owner is None and name in self.eng.global_names()

    def record(self, decl, node, ptaint):
        """Note which sources reach the parameters of a function and where it is called: review candidates."""
        eng = self.eng
        for param, values in ptaint.items():
            for _, taint in values:
                for f in taint:
                    o = f.origin
                    if is_marker(f):
                        continue
                    if o.param is None:
                        key = source_key(o.kind, o.label, o.path, o.span[0])
                        eng.reached.setdefault((decl.id, param), set()).add(key)
                    elif self.owner is not None:
                        eng.forwards.setdefault((self.owner.id, o.param), set()).add((decl.id, param))
        if self.in_condition(node):
            eng.condition_sites.setdefault(decl.id, set()).add((self.path, node.start_byte))

    def reviewed_argument(self, decl, args):
        """The ``guarded`` value that a call passes in the reviewed parameter, or None."""
        a = self.argument(decl, args, self.eng.reviews[decl.id][2])
        return self.guarded(a.node) if a is not None and not a.spread else None

    def reviewed_value(self, targets, args):
        """The one value that every target checks at a call, or None."""
        values = {self.reviewed_argument(decl, args) for decl in targets}
        return values.pop() if len(values) == 1 else None

    def after_exits(self, call, st):
        """The state after a statement that calls a validator which stops the request for an unsafe value."""
        targets = self.check_targets(call)
        mark = self.eng.review_mark(targets, "exits_if_unsafe")
        if not mark:
            return st
        value = self.reviewed_value(targets, self.args_of(call.child_by_field_name("arguments")))
        return st if value is None else self.checked(st, [(*value, mark)])

    # ------------------------------------------------------------- statements
    def ex_seq(self, children, st):
        echo_next = False
        for c in children:
            if st is None:
                break
            if not c.is_named:
                continue
            ty = c.type
            if ty == "php_tag":
                echo_next = self.text(c) == "<?="
                continue
            if ty == "text_interpolation":
                kids = c.children
                echo_next = bool(kids) and kids[-1].type == "php_tag" and self.text(kids[-1]) == "<?="
                continue
            if echo_next and ty == "expression_statement":
                echo_next = False
                expr = self.first_named(c)
                if expr is not None:
                    t = self.ev(expr, st)
                    self.report(self.mk_sink("xss", "echo", c, None, "short echo output"), t)
                continue
            echo_next = False
            st = self.ex(c, st)
        return st

    def ex(self, node, st):
        if st is None or node is None:
            return st
        self.tick()
        h = _EX.get(node.type)
        if h is None:
            if node.type == "ERROR" or node.type == "comment":
                return st
            self.ev(node, st)
            return st
        eng = self.eng
        if eng.depth >= MAX_DEPTH:
            self.too_deep()
            return st
        eng.depth += 1
        try:
            out = h(self, node, st)
        finally:
            eng.depth -= 1
        if eng.reviews and node.type in LOOPS and any(n.type in SKIPS for n in own_nodes(node)):
            out = self.unchecked(out)
        return out

    def too_deep(self):
        self.eng.limit("Very deeply nested code was not fully analyzed.")
        self.eng.diag(self.path, "nesting_too_deep", "nesting deeper than %d levels was skipped" % MAX_DEPTH)

    def ex_compound(self, node, st):
        return self.ex_seq(node.children, st)

    def ex_expression_statement(self, node, st):
        child = self.first_named(node)
        if child is None:
            return st
        c = child
        while c is not None and c.type == "parenthesized_expression":
            c = self.first_named(c)
        if c is not None:
            if c.type == "function_call_expression":
                fn = c.child_by_field_name("function")
                if fn is not None and fn.type in ("name", "qualified_name") and \
                        self.text(fn).lstrip("\\").lower() in vr.TERMINATING_FUNCTIONS:
                    self.ev(child, st)
                    return None
            elif c.type == "throw_expression":
                self.ev(child, st)
                return None
        self.ev(child, st)
        if self.eng.reviews and c is not None and c.type in STATEMENT_CALLS:
            return self.after_exits(c, st)
        return st

    def echo_exprs(self, node):
        out = []
        for c in node.named_children:
            if c.type == "sequence_expression":
                out.extend(x for x in c.named_children if x.type != "comment")
            elif c.type != "comment":
                out.append(c)
        return out

    def ex_echo(self, node, st):
        for expr in self.echo_exprs(node):
            t = self.ev(expr, st)
            self.report(self.mk_sink("xss", "echo", node, None, "echo output"), t)
        return st

    def ex_exit(self, node, st):
        expr = self.first_named(node)
        if expr is not None:
            t = self.ev(expr, st)
            self.report(self.mk_sink("xss", "exit", node, 0, "exit() argument 1"), t)
        return None

    def ex_return(self, node, st):
        expr = self.first_named(node)
        t = self.ev(expr, st) if expr is not None else ()
        t = t_step(t, (self.path, span_of(node), "returned"))
        if self.is_closure:
            self.returned = t_join(self.returned, t)
        elif self.summary is not None:
            for f in t:
                self.summary.add("return", None, f)
        return None

    def ex_global(self, node, st):
        for c in node.named_children:
            if c.type == "variable_name" and not initial(self.vname(c)):
                st.pop(self.vname(c), None)
                self.types[self.vname(c)] = None
        return st

    def ex_unset(self, node, st):
        for c in node.named_children:
            if c.type == "variable_name":
                self.set_facts(st, self.vname(c), ())
            elif c.type == "subscript_expression":
                self.assign(c, (), st)
        return st

    def ex_static_decl(self, node, st):
        for c in node.named_children:
            if c.type == "static_variable_declaration":
                nm = c.child_by_field_name("name")
                val = c.child_by_field_name("value")
                if nm is not None:
                    t = self.ev(val, st) if val is not None else ()
                    self.assign(nm, t, st)
        return st

    def ex_namespace(self, node, st):
        body = node.child_by_field_name("body")
        if body is None:
            name = node.child_by_field_name("name")
            self.ns = self.text(name) if name is not None else ""
            self.imports = new_imports()
            return st
        saved = (self.ns, self.imports)
        name = node.child_by_field_name("name")
        self.ns = self.text(name) if name is not None else ""
        self.imports = new_imports()
        try:
            return self.ex_seq(body.children, st)
        finally:
            self.ns, self.imports = saved

    def ex_use(self, node, st):
        self.eng.parse_use(self.data, node, self.imports)
        return st

    def ex_noop(self, node, st):
        return st

    def ex_if(self, node, st):
        cond = node.child_by_field_name("condition")
        self.ev(cond, st)
        pos, neg = self.guard_sets(cond)
        outs = [self.ex(node.child_by_field_name("body"), self.checked(st, pos))]
        cur = self.checked(st, neg)
        has_else = False
        for index, c in enumerate(node.children):
            if node.field_name_for_child(index) != "alternative":
                continue
            if c.type == "else_if_clause":
                cc = c.child_by_field_name("condition")
                self.ev(cc, cur)
                p2, n2 = self.guard_sets(cc)
                outs.append(self.ex(c.child_by_field_name("body"), self.checked(cur, p2)))
                cur = self.checked(cur, n2)
            elif c.type == "else_clause":
                has_else = True
                outs.append(self.ex(c.child_by_field_name("body"), dict(cur)))
        if not has_else:
            outs.append(cur)
        return join_all(outs)

    def ex_switch(self, node, st):
        self.ev(node.child_by_field_name("condition"), st)
        block = node.child_by_field_name("body")
        outs = []
        has_default = False
        if block is not None:
            for c in block.named_children:
                if c.type in ("case_statement", "default_statement"):
                    if c.type == "default_statement":
                        has_default = True
                    body = [x for x in c.children if x.is_named and x.type != "comment"
                            and c.child_by_field_name("value") != x]
                    value = c.child_by_field_name("value")
                    cs = dict(st)
                    if value is not None:
                        self.ev(value, cs)
                    out = self.ex_seq(body, cs)
                    if self.eng.reviews and any(
                            n.type in SKIPS for s in body if s.type not in JUMPS for n in own_nodes(s)):
                        out = self.unchecked(out)
                    outs.append(out)
        if not has_default:
            outs.append(st)
        return join_all(outs) if outs else st

    def run_loop(self, st, body_fn):
        cur = st
        iterations = 3 if self.loop_depth <= 1 else 2
        for _ in range(iterations):
            types = dict(self.types)
            self.loop_depth += 1
            try:
                out = body_fn(dict(cur))
            finally:
                self.loop_depth -= 1
            nxt = state_join(cur, out)
            if state_sig(nxt) == state_sig(cur) and types == self.types:
                cur = nxt
                break
            cur = nxt
        return cur

    def ex_foreach(self, node, st):
        kids = [c for c in node.named_children if c.type != "comment"]
        body = node.child_by_field_name("body")
        parts = [c for c in kids if body is None or c.start_byte != body.start_byte]
        if len(parts) < 2:
            return st
        iterable, target = parts[0], parts[1]
        key, value = (target.named_children[0], target.named_children[-1]) if target.type == "pair" else (None, target)
        if value.type == "by_ref":
            self.changed_in_place(iterable, st)
        t = self.ev(iterable, st)
        rounds = self.fixed_rounds(iterable, key, value)
        if rounds:
            return self.run_rounds(rounds, key, value, t, body, st)

        def run(state):
            self.assign(key, self.rewrite(t_keys(t)), state)
            self.assign(value, t_map(t, select, ANY), state)
            return self.ex(body, state)
        return self.run_loop(st, run)

    def fixed_rounds(self, iterable, key, value):
        """[(item key, {loop variable: literal})] of a loop over a fixed list, or None if no variable is literal."""
        items = self.fixed_items(iterable)
        if not items or len(items) * self.loop_rounds > MAX_LOOP_ROUNDS:
            return None
        counts, *_ = self.writes()
        # The loop itself counts as 2 writes: the variable must have no other write.
        names = {self.vname(target): part for part, target in enumerate((key, value))
                 if target is not None and target.type == "variable_name" and counts.get(self.vname(target)) == 2
                 and not counts.get(ANY) and all(is_literal(item[part]) for item in items)}
        return [(item[0], {name: item[part] for name, part in names.items()}) for item in items] if names else None

    def run_rounds(self, rounds, key, value, t, body, st):
        """Run the loop body once for each item, with the literal of this item as the key."""
        jumps = body is not None and any(n.type in JUMPS for n in own_nodes(body))
        saved = self.loop_keys, self.loop_rounds
        self.loop_rounds *= len(rounds)
        self.loop_depth += 1
        try:
            for item, literals in rounds:
                self.loop_keys = {**saved[0], **literals}
                state = dict(st)
                self.assign(key, (), state)
                self.assign(value, t_map(t, select, item), state)
                out = self.ex(body, state)
                st = state_join(st, out) if jumps else out  # a jump can skip a write of this round
                if st is None:
                    break
        finally:
            self.loop_keys, self.loop_rounds = saved
            self.loop_depth -= 1
        return st

    def ex_for(self, node, st):
        init = node.child_by_field_name("initialize")
        if init is not None:
            self.ev(init, st)
        cond = node.child_by_field_name("condition")
        update = node.child_by_field_name("update")
        body = node.child_by_field_name("body")

        def run(state):
            if cond is not None:
                self.ev(cond, state)
            out = self.ex(body, state)
            if out is not None and update is not None:
                self.ev(update, out)
            return out
        return self.run_loop(st, run)

    def ex_while(self, node, st):
        cond = node.child_by_field_name("condition")
        body = node.child_by_field_name("body")

        def run(state):
            self.ev(cond, state)
            return self.ex(body, state)
        return self.run_loop(st, run)

    def ex_do(self, node, st):
        cond = node.child_by_field_name("condition")
        body = node.child_by_field_name("body")

        def run(state):
            out = self.ex(body, state)
            if out is not None:
                self.ev(cond, out)
            return out
        return self.run_loop(st, run)

    def ex_try(self, node, st):
        body = node.child_by_field_name("body")
        after_try = self.ex(body, dict(st))
        # An exception can skip a validator of the try block: the catch blocks keep only the marks from before it.
        partial = after_try
        if self.eng.reviews and after_try is not None:
            partial = {}
            for key, t in after_try.items():
                known = {(f.origin, f.reviewed) for f in st.get(key, ())}
                partial[key] = t_map(t, lambda f: f if (f.origin, f.reviewed) in known else unreviewed(f))
        catch_in = state_join(dict(st), partial)
        outs = [after_try]
        finally_body = None
        for c in node.named_children:
            if c.type == "catch_clause":
                cs = dict(catch_in)
                nm = c.child_by_field_name("name")
                if nm is not None:
                    cs.pop(self.vname(nm), None)
                    self.types[self.vname(nm)] = None
                outs.append(self.ex(c.child_by_field_name("body"), cs))
            elif c.type == "finally_clause":
                finally_body = c.child_by_field_name("body")
        joined = join_all(outs)
        if finally_body is not None:
            out = self.ex(finally_body, dict(joined) if joined is not None else dict(catch_in))
            return out if joined is not None else None
        return joined

    # ------------------------------------------------------------------ guards
    def guarded(self, node):
        """(variable, literal key path) of a value that a check can clean, or None."""
        base, dims = self.subscript_dims(node)
        if base is None or base.type != "variable_name":
            return None
        path = tuple(self.key_of(d) for d in dims)
        return (self.vname(base), path) if all(is_literal(k) for k in path) else None

    def checked(self, st, targets):
        """A copy of the state in which checks passed the targets.

        A target is (variable, key path, mark). Without a mark the engine understands the check, and the facts
        are dropped. A review mark keeps the facts and records the validator.
        """
        out = dict(st)
        for name, path, mark in targets:
            t = self.facts(out, name)
            if not mark and self.names_upload(name, path, t):
                self.upload_compared = self.upload_compared or name in self.compared
                out[UPLOAD_OPEN] = ()
                for key, facts in out.items():
                    if key != UPLOAD_OPEN and any(f.origin.upload for f in facts):
                        out[key] = t_map(facts, lambda f: f._replace(neut=f.neut | {"file_upload"})
                                         if f.origin.upload else f)
                t = self.facts(out, name)
            if not mark:
                t = t_map(t, without, path) if path else ()
            elif mark == HARMLESS_TEXT:
                t = self.marked(t, path, mark, harmless)
            else:
                t = self.marked(t, path, mark)
            self.set_facts(out, name, t)
        return out

    @staticmethod
    def names_upload(name, path, t):
        """True when the checked value is the client's file name or a part of it. The MIME type is no proof."""
        if name == "_FILES":
            return "name" in path
        if path[-1:] == ("type",):
            return False
        for key in path:
            t = t_map(t, select, key)
        return any(f.origin.upload and not re.search(r"""\[\s*['"]type['"]\s*\]""", f.origin.label) for f in t)

    @staticmethod
    def marked(t, path, mark, change=t_reviewed):
        """Mark exactly the facts at ``path``; a fact that covers more is split."""
        if not path:
            return change(t, mark)
        out = ()
        for f in t:
            if f.origin.kind == "unsure":
                out = t_join(out, (f,))
                continue
            rest = without(f, path)
            if rest is None:
                out = t_join(out, change((f,), mark))
                continue
            selected = (f,)
            for key in path:
                selected = t_map(selected, select, key)
            out = t_join(t_join(out, (rest,)), change(t_place(selected, path), mark))
        return out

    def guard_sets(self, node, depth=0):
        empty = (frozenset(), frozenset())
        if node is None or depth > 12:
            return empty
        ty = node.type
        if ty == "parenthesized_expression":
            return self.guard_sets(self.first_named(node), depth + 1)
        if ty == "unary_op_expression" and self.op_of(node) == "!":
            pos, neg = self.guard_sets(node.child_by_field_name("argument"), depth + 1)
            return neg, pos
        if ty == "binary_expression":
            op = self.op_of(node)
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if op in ("&&", "and"):
                p1, n1 = self.guard_sets(left, depth + 1)
                p2, n2 = self.guard_sets(right, depth + 1)
                return p1 | p2, n1 & n2
            if op in ("||", "or"):
                p1, n1 = self.guard_sets(left, depth + 1)
                p2, n2 = self.guard_sets(right, depth + 1)
                return p1 & p2, n1 | n2
            if op in ("==", "===", "!=", "!==") and left is not None and right is not None:
                for call, other in ((left, right), (right, left)):
                    word = self.text(other).lower()
                    known = word in ("false", "null") and self.validated_input(call) is not None \
                        or word == "false" and self.false_on_failure(call)
                    if known or word in ("0", "1") and self.pattern_check(call) is not None:
                        name, _ = self.guard_sets(call, depth + 1)
                        return (name, frozenset()) if (op in ("==", "===")) == (word == "1") else (frozenset(), name)
                var, other = self.guarded(left), right
                if var is None:
                    var, other = self.guarded(right), left
                if var is not None and (self.lit(other) is not None or other.type in ("integer", "float")):
                    name = frozenset({(*var, NONE)})
                    if self.lit(other):
                        self.compared.add(var[0])
                    return (name, frozenset()) if op in ("==", "===") else (frozenset(), name)
            return empty
        if ty == "variable_name":
            target = self.validated_input(node)
            return empty if target is None else (frozenset({(*target, NONE)}), frozenset())
        if ty == "function_call_expression":
            name = self.const_name(node.child_by_field_name("function")) or ""
            if name in ("preg_match", "isset", "array_key_exists"):
                target = self.pattern_check(node) if name == "preg_match" else self.fixed_key(name, node)
                mark = HARMLESS_TEXT if name == "preg_match" else NONE
                return empty if target is None else (frozenset({(*target, mark)}), frozenset())
            if name in vr.GUARD_FUNCTIONS or name.startswith("ctype_") or name == "filter_var":
                args = self.args_of(node.child_by_field_name("arguments"))
                target = self.guarded(args[0].node) if args else None
                if target is None or name == "filter_var" and (
                        len(args) < 2 or self.const_name(args[1].node) not in vr.GUARD_FILTERS):
                    return empty
                self.compared.add(target[0])
                return frozenset({(*target, NONE)}), frozenset()
        return self.project_check(node) if ty.endswith("call_expression") else empty

    def validated_input(self, node):
        """The request value that a variable proves to be valid when it is not empty, or None."""
        return self.validated.get(self.vname(node)) if node.type == "variable_name" else None

    def pattern_check(self, node):
        """The value that preg_match() accepts only if it has no harmful character, or None."""
        if node.type != "function_call_expression" or \
                self.const_name(node.child_by_field_name("function")) != "preg_match":
            return None
        args = self.args_of(node.child_by_field_name("arguments"))
        target = self.guarded(args[1].node) if len(args) > 1 else None
        if target is not None:
            self.compared.add(target[0])
            self.upload_compared = self.upload_compared or target[0] == "_FILES"
        return target if vr.matches_only_safe_text(self.lit(args[0].node) or "") else None

    def fixed_key(self, name, node):
        """The variable in isset($list[$key]) or array_key_exists($key, $list) with a list of literal keys."""
        args = self.args_of(node.child_by_field_name("arguments"))
        if name == "isset":
            base, dims = self.subscript_dims(args[0].node) if len(args) == 1 else (None, ())
            key, table = (dims[0], base) if len(dims) == 1 else (None, None)
        else:
            key, table = (args[0].node, args[1].node) if len(args) == 2 else (None, None)
        if key is None or table is None:
            return None
        items = self.fixed_items(table)
        return self.guarded(key) if items and all(is_literal(k) for k, _ in items) else None

    def false_on_failure(self, node):
        """True for a filter_var() call that returns false for each value that its filter rejects."""
        if node.type != "function_call_expression" or \
                self.const_name(node.child_by_field_name("function")) != "filter_var":
            return False
        args = self.args_of(node.child_by_field_name("arguments"))
        return len(args) == 2 or len(args) == 3 and vr.FILTER_FLAGS.match(self.text(args[2].node)) is not None

    def project_check(self, node):
        """``guard_sets`` of a project call: what the check in each possible target makes safe."""
        args = self.args_of(node.child_by_field_name("arguments"))
        targets = self.check_targets(node)
        sides = []
        for decl in targets:
            sides.append([set(), set()])
            for safe, side in zip(sides[-1], self.eng.check_of(decl)):
                for index, path, mark in side:
                    a = self.argument(decl, args, index)
                    target = self.guarded(a.node) if a is not None and not a.spread else None
                    if target is not None:
                        safe.add((target[0], target[1] + path, mark))
            if sides[-1] == [set(), set()]:
                break
        pos, neg = (frozenset.intersection(*map(frozenset, side)) for side in zip(*sides)) if sides else (NONE, NONE)
        if self.eng.reviews and not node.type.startswith("nullsafe"):  # `?->` can give null without the check
            reviewed = []
            for kind in BOOLEAN_KINDS:
                mark = self.eng.review_mark(targets, kind)
                value = self.reviewed_value(targets, args) if mark else None
                reviewed.append(NONE if value is None else frozenset({(*value, mark)}))
            pos, neg = pos | reviewed[0], neg | reviewed[1]
        return pos, neg

    def check_targets(self, node):
        """Every project declaration that a call can run, or nothing if one target is not in the project."""
        eng = self.eng
        if node.type == "function_call_expression":
            fn = node.child_by_field_name("function")
            return eng.function_candidates(self.text(fn), self.ns, self.imports) \
                if fn is not None and fn.type in ("name", "qualified_name", "relative_name") else []
        nm = node.child_by_field_name("name")
        receiver = node.child_by_field_name("object") or node.child_by_field_name("scope")
        if nm is None or nm.type != "name" or receiver is None:
            return []
        mname = self.text(nm).lower()
        word = self.text(receiver).lower()
        if word == "$this" or receiver.type in ("name", "qualified_name", "relative_scope", "relative_name"):
            key = self.class_key if word == "$this" else self.scope_class(receiver)
            found = [eng.find_method(key, mname)] if key else [None]
            if word in ("$this", "static"):  # a subclass can replace the method
                found += [d for d in eng.methods_by_name.get(mname, ()) if key in eng.class_chain(d.class_key)]
        else:
            classes = self.receiver_classes(receiver)
            found = eng.methods_by_name.get(mname, []) if classes is None else \
                [eng.find_method(key, mname) for key in sorted(classes)]
        return [] if None in found else found

    # -------------------------------------------------------------- assignment
    @staticmethod
    def facts(st, key):
        return st[key] if key in st else initial(key)

    def set_facts(self, st, key, t):
        if self.eng.reviews and t and self.shared(key):
            t = self.rewrite(t)
        if t or initial(key):
            st[key] = t
        else:
            st.pop(key, None)

    def write_keys(self, st, key, path, placed):
        """Store facts that ``t_place`` put under ``path``; a known value replaces a literal path."""
        old = self.facts(st, key)
        unsure = any(is_marker(f) for f in placed)
        if unsure:
            old = self.rewrite(old)   # an unknown function can give a changed copy of a reviewed value
        if all(is_literal(k) for k in path) and not unsure:
            old = t_map(old, without, path)
        self.set_facts(st, key, t_join(placed, old))

    def write_element(self, base, path, t, st, step_node, shown):
        """Write to one key path of a variable or property."""
        if base is None:
            return
        placed = t_place(t_step(t, (self.path, span_of(step_node), "stored into " + shown)), path)
        if base.type == "variable_name":
            self.write_keys(st, self.vname(base), path, placed)
        elif base.type in ("member_access_expression", "nullsafe_member_access_expression",
                           "scoped_property_access_expression"):
            ident = self.prop_ident(base)
            if ident is not None:
                self.store_prop(ident[1], ident[2], t_place(t, path), step_node, shown[len(self.shown(base)):])
            key = ident[0] if ident is not None else self.prop_key(base)
            if key:
                self.write_keys(st, key, path, placed)

    def prop_key(self, node):
        parts = []
        n = node
        while n is not None and n.type in ("member_access_expression", "nullsafe_member_access_expression"):
            nm = n.child_by_field_name("name")
            if nm is None or nm.type != "name":
                return None
            parts.append(self.text(nm))
            n = n.child_by_field_name("object")
        if n is None or n.type != "variable_name":
            return None
        parts.append(self.vname(n))
        return "->".join(reversed(parts))

    def list_items(self, target):
        """(key, target) of each entry of `list(...)` or `[...]` on the left side."""
        kids = [c for c in target.children if c.type != "comment"]
        position = 0
        for i, c in enumerate(kids):
            if c.type == ",":
                position += 1
            elif c.is_named and not (i + 1 < len(kids) and kids[i + 1].type == "=>"):
                yield self.key_of(kids[i - 2]) if kids[i - 1].type == "=>" else str(position), c

    def assign(self, target, t, st, step_node=None):
        if target is None:
            return
        ty = target.type
        if ty == "variable_name":
            name = self.vname(target)
            self.types[name] = None
            self.texts.pop(name, None)
            self.validated.pop(name, None)
            self.set_facts(st, name, t_step(
                t, (self.path, span_of(step_node or target), "assigned to $" + name)))
        elif ty == "list_literal":
            for key, item in self.list_items(target):
                self.assign(item, t_map(t, select, key), st, step_node)
        elif ty == "array_element_initializer":
            named = target.named_children
            if named:
                self.assign(named[-1], t, st, step_node)
        elif ty in ("by_ref", "parenthesized_expression"):
            self.assign(self.first_named(target), t, st, step_node)
        elif ty == "subscript_expression":
            base, dims = self.subscript_dims(target)
            self.write_element(base, tuple(self.key_of(d) for d in dims), t, st, step_node or target,
                               self.shown(target))
        elif ty in ("member_access_expression", "nullsafe_member_access_expression",
                    "scoped_property_access_expression"):
            self.assign_prop(target, t, st, step_node or target)

    def prop_ident(self, node):
        """(state key, class key, property) for $this->p and self::$p / static::$p / Class::$p."""
        ty = node.type
        if ty in ("member_access_expression", "nullsafe_member_access_expression"):
            obj = node.child_by_field_name("object")
            nm = node.child_by_field_name("name")
            if (self.class_key and obj is not None and obj.type == "variable_name"
                    and self.vname(obj) == "this" and nm is not None and nm.type == "name"):
                prop = self.text(nm)
                return ("this->" + prop, self.class_key, prop)
        elif ty == "scoped_property_access_expression":
            scope = node.child_by_field_name("scope")
            nm = node.child_by_field_name("name")
            if scope is None or nm is None or nm.type != "variable_name":
                return None
            ck = None
            if scope.type == "relative_scope":
                word = self.text(scope).lower()
                if word in ("self", "static"):
                    ck = self.class_key
                elif word == "parent":
                    info = self.eng.classes.get(self.class_key)
                    ck = info.parent if info is not None else None
            elif scope.type in ("name", "qualified_name"):
                ck = self.eng.class_key(self.text(scope), self.ns, self.imports)
            if ck:
                prop = "::" + self.vname(nm)
                return ("%s::%s" % (ck, prop), ck, prop)
        return None

    def prop_label(self, ck, prop):
        info = self.eng.classes.get(ck)
        return "%s::$%s" % (info.display if info is not None else ck, prop.lstrip(":"))

    def store_prop(self, ck, prop, t, node, keys=""):
        """Store facts in a property of the class; ``keys`` is the written index text for the step."""
        step = (self.path, span_of(node), "Stored in property " + self.prop_label(ck, prop) + keys)
        for f in t_step(t, step):
            self.put_prop(ck, prop, f)

    def put_prop(self, ck, prop, f):
        if is_marker(f):
            return
        f = export(f)
        if f.origin.param is None and not depends_on_caller(f):
            self.eng.add_prop_facts((ck, prop), (f,))
        elif self.summary is not None:
            self.summary.add("property", (ck, prop), f)

    def read_prop(self, node, ck, prop):
        eng = self.eng
        out = ()
        for c in eng.class_chain(ck):
            if self.owner is not None:
                eng.prop_readers.setdefault((c, prop), set()).add(self.owner.id)
            facts = eng.props.get((c, prop))
            if facts:
                step = (self.path, span_of(node), "Read from property %s in %s" % (
                    self.prop_label(c, prop), self.info["name"]))
                out = t_join(out, tuple(f._replace(steps=cap_steps(f.steps + (step,)), inter=True)
                                        for f in facts))
        return out

    def read_ident(self, node, ident, st):
        """Facts of a property: what this scope stored, and what the class stored elsewhere."""
        key, ck, prop = ident
        own = []
        outside = []
        for f in self.facts(st, key):
            (outside if f.origin == OUTSIDE[0].origin else own).append(f)
        out = tuple(own)
        for f in outside:
            facts = self.read_prop(node, ck, prop)
            for path in sorted(f.minus):
                facts = t_map(facts, without, path)
            out = t_join(out, facts)
        return out

    def ev_scoped_prop(self, node, st):
        ident = self.prop_ident(node)
        return self.read_ident(node, ident, st) if ident is not None else ()

    def assign_prop(self, target, t, st, step_node):
        ident = self.prop_ident(target)
        key = ident[0] if ident is not None else self.prop_key(target)
        if not key:
            return
        local = t_step(t, (self.path, span_of(step_node), "stored into $" + key))
        if ident is not None:
            self.store_prop(ident[1], ident[2], t, step_node)
            st[key] = local
        elif t:
            st[key] = t_join(st.get(key, ()), local)

    # -------------------------------------------------------------- expressions
    def ev(self, node, st):
        if node is None:
            return ()
        if self.sql_prefix and node.type not in TEXT_NODES:  # for example call arguments start a new text
            outer, self.sql_prefix = self.sql_prefix, ""
            try:
                return self.ev(node, st)
            finally:
                self.sql_prefix = outer
        self.tick()
        h = _EV.get(node.type)
        if h is None:
            return self.ev_default(node, st)
        eng = self.eng
        if eng.depth >= MAX_DEPTH:
            self.too_deep()
            return ()
        eng.depth += 1
        try:
            return h(self, node, st)
        finally:
            eng.depth -= 1

    def ev_default(self, node, st):
        if node.child_count == 0 or node.type in ("ERROR", "comment"):
            return ()
        for c in node.named_children:
            self.ev(c, st)
        return ()

    def ev_variable(self, node, st):
        name = self.vname(node)
        if initial(name):
            return self.read_request(node, name, [], st)
        return st.get(name, ())

    def read_request(self, node, name, dims, st):
        """A superglobal, or one key of it, with the keys that this scope checked or replaced."""
        t = self.facts(st, name)
        for d in dims:
            t = t_map(t, select, self.key_of(d))
        outside = [f for f in t if f.origin == OUTSIDE[0].origin]
        own = tuple(self.reread(f, node, name) for f in t if f.origin != OUTSIDE[0].origin)
        if not outside:
            return own
        keys = [self.lit(d) if d is not None else None for d in dims]
        neut, upload = NONE, name == "_FILES"
        if name == "_SERVER":
            if not keys or keys[0] is None or not vr.is_client_server_key(keys[0]):
                return own
            neut = vr.SERVER_KEY_NEUTRALIZED.get(keys[0], NONE)
        elif upload and len(keys) >= 2 and keys[1] in vr.FILES_SERVER_KEYS:
            return own
        groups = {}  # a reviewed part of the superglobal is a separate trace
        for f in outside:
            part = f.at, f.reviewed
            groups[part] = f.minus & groups.get(part, f.minus)
        if upload and not self.facts(st, UPLOAD_OPEN):
            neut = neut | {"file_upload"}
        source = self.source(node, "request_global", self.text(node), upload=upload, neut=neut)
        if upload and len(keys) == 1:  # the server chooses these parts of the one uploaded file
            groups = {part: minus | UPLOAD_SERVER_PATHS for part, minus in groups.items()}
        found = ()
        for (at, reviewed), minus in groups.items():
            found = t_join(found, tuple(f._replace(at=at, minus=minus, reviewed=reviewed) for f in source))
        return t_join(found, own)

    def reread(self, f, node, name):
        """A value that this scope took from the same superglobal, changed and stored in it again.

        This read is its source, as for an unchanged value, so the finding keeps its id.
        """
        if f.origin.kind != "request_global" or not f.origin.label.startswith("$" + name):
            return f
        source, = self.source(node, "request_global", self.text(node), upload=f.origin.upload)
        return f._replace(origin=source.origin, steps=source.steps)

    def subscript_dims(self, node):
        """(base node, index nodes from innermost to outermost; None for `[]`)."""
        dims = []
        n = node
        while n is not None and n.type == "subscript_expression":
            kids = n.children
            dims.append(kids[2] if len(kids) > 3 and kids[2].is_named else None)
            n = kids[0] if kids else None
        dims.reverse()
        return n, dims

    def ev_subscript(self, node, st):
        n, dims = self.subscript_dims(node)
        for d in dims:
            if d is not None and d.type not in ("string", "integer", "name", "encapsed_string"):
                self.ev(d, st)
        if n is not None and n.type == "variable_name" and initial(self.vname(n)):
            return self.read_request(node, self.vname(n), dims, st)
        t = self.ev(n, st)
        for d in dims:
            t = t_map(t, select, self.key_of(d))
        return t_step(t, (self.path, span_of(node), "read from " + self.shown(node)))

    def ev_member_access(self, node, st):
        ident = self.prop_ident(node)
        if ident is not None:
            return self.read_ident(node, ident, st)
        key = self.prop_key(node)
        if key is not None and key in st:
            return st[key]
        name = node.child_by_field_name("name")
        field = self.text(name) if name is not None and name.type == "name" else ANY
        return t_map(self.ev(node.child_by_field_name("object"), st), select, field)

    def ev_assignment(self, node, st):
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        t = self.ev(right, st)
        created = self.new_class(right) if left is not None and left.type == "variable_name" else None
        known = self.types.get(self.vname(left), NONE) if created else None
        text = self.holed(right) if self.eng.database is not None else None
        self.assign(left, t, st, node)
        if left is not None and left.type == "variable_name" and right.type == "function_call_expression" \
                and self.const_name(right.child_by_field_name("function")) == "filter_input":
            args = self.args_of(right.child_by_field_name("arguments"))
            place = {"input_get": "_GET", "input_post": "_POST", "input_cookie": "_COOKIE"}.get(
                self.const_name(args[0].node)) if args else None
            key = self.lit(args[1].node) if len(args) > 2 else None
            if place and key and self.const_name(args[2].node) in vr.GUARD_FILTERS:
                self.validated[self.vname(left)] = (place, (key,))
        if text is not None and left is not None and left.type == "variable_name":
            self.texts[self.vname(left)] = text
        if known is not None:
            self.types[self.vname(left)] = known | {created}
        return t

    def ev_ref_assignment(self, node, st):
        right = node.child_by_field_name("right")
        t = self.ev(right, st)
        self.assign(node.child_by_field_name("left"), t, st, node)
        if right is not None and right.type == "variable_name":
            self.types[self.vname(right)] = None  # writable through the new alias
        return t

    def ev_augmented(self, node, st):
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        op = self.op_of(node)
        name = before = None
        if op == ".=" and self.eng.database is not None and left is not None and left.type == "variable_name":
            name = self.vname(left)
            before = self.texts.get(name, sv.HOLE)
            self.sql_prefix = before
        t = self.ev(right, st)
        if name is not None:
            self.sql_prefix = ""
            t = self.mark_column(t, before)
        if op in (".=", "??="):
            new = t_join(self.ev(left, st), t)
            self.assign(left, new, st, node)
            if name is not None:
                self.texts[name] = self.capped_text(before + self.holed(right))
            return new
        if op != "+=" or left is None or left.type != "subscript_expression":  # `+=` can join two arrays
            self.assign(left, (), st)
        return ()

    def ev_binary(self, node, st):
        chain = []
        n = node
        while n is not None and n.type == "binary_expression":
            chain.append((self.op_of(n), n.child_by_field_name("right")))
            n = n.child_by_field_name("left")
        columns = self.eng.database is not None
        outer = self.sql_prefix
        acc = self.ev(n, st)
        sql_before = self.sql_text(n) or ""
        if columns:
            text = outer + self.holed(n)
            if chain[-1][0] == ".":
                acc = self.mark_column(acc, outer)
        for op, right in reversed(chain):
            if columns:
                self.sql_prefix = text if op == "." else ""
            value = self.ev(right, st)
            if op == ".":
                acc = t_text(acc)
                value = mark_sql_position(t_text(value), sql_before)
                sql_before += self.sql_text(right) or ""
                if columns:
                    value = self.mark_column(value, text)
                    text = self.capped_text(text + self.holed(right))
            else:
                sql_before = ""
                if columns:
                    text = sv.HOLE
            acc = t_join(acc, value) if op in KEEP_OPS else ()
        self.sql_prefix = outer
        return acc

    def ev_conditional(self, node, st):
        cond = node.child_by_field_name("condition")
        body = node.child_by_field_name("body")
        alt = node.child_by_field_name("alternative")
        tc = self.ev(cond, st)
        pos, neg = self.guard_sets(cond)
        then_st = self.checked(st, pos) if pos or neg else st
        else_st = self.checked(st, neg) if pos or neg else st
        tb = self.ev(body, then_st) if body is not None else tc
        ta = self.ev(alt, else_st)
        return t_join(tb, ta)

    def ev_unary(self, node, st):
        self.ev(node.child_by_field_name("argument"), st)
        return ()

    def ev_update(self, node, st):
        arg = node.child_by_field_name("argument")
        if arg is not None and arg.type == "variable_name":
            self.set_facts(st, self.vname(arg), ())
        elif arg is not None and arg.type == "subscript_expression":
            self.assign(arg, (), st)
        return ()

    def ev_cast(self, node, st):
        ty = node.child_by_field_name("type")
        t = self.ev(node.child_by_field_name("value"), st)
        kind = self.text(ty).lower() if ty is not None else ""
        if kind in vr.CAST_NEUTRALIZING or kind == "unset":
            return ()
        return t

    def ev_wrap(self, node, st):
        return self.ev(self.first_named(node), st)

    def ev_array(self, node, st):
        t = ()
        position = 0
        for item in node.named_children:
            kids = [c for c in item.named_children if c.type != "comment"]
            if item.type != "array_element_initializer" or not kids:
                continue
            value = self.ev(kids[-1], st)
            if kids[-1].type == "variadic_unpacking":
                t = t_join(t, t_map(value, renumber))
                position = None
                continue
            if len(kids) > 1:
                t = t_join(t, t_text(self.ev(kids[0], st)))  # an untrusted key
                key = self.key_of(kids[0])
            else:
                key = ANY if position is None else str(position)
            position = next_position(position, key)
            t = t_join(t, t_place(value, (key,)))
        return t

    def ev_sequence(self, node, st):
        t = ()
        for c in node.named_children:
            if c.type != "comment":
                t = self.ev(c, st)
        return t

    def ev_match(self, node, st):
        self.ev(node.child_by_field_name("condition"), st)
        t = ()
        body = node.child_by_field_name("body")
        if body is not None:
            for arm in body.named_children:
                for c in arm.named_children:
                    if c.type == "match_condition_list":
                        for x in c.named_children:
                            self.ev(x, st)
                t = t_join(t, self.ev(arm.child_by_field_name("return_expression"), st))
        return t

    def interpolated(self, node, st, sql_before=None, holed=None):
        t = ()
        if sql_before is None:
            sql_before = []
        columns = self.eng.database is not None
        if holed is None:
            holed = [self.sql_prefix] if columns else []
        for c in node.named_children:
            ty = c.type
            if ty == "string_content":
                sql_before.append(self.text(c))
                holed.append(sql_before[-1])
                continue
            if ty == "escape_sequence":
                sql_before.append(self.decode_double(self.text(c)))
                holed.append(sql_before[-1])
                continue
            if ty in ("comment", "heredoc_start", "heredoc_end"):
                continue
            if ty == "heredoc_body":
                t = t_join(t, self.interpolated(c, st, sql_before, holed))
            elif ty == "dynamic_variable_name":
                inner = self.first_named(c)
                if inner is not None and inner.type == "name":
                    t = t_join(t, t_text(st.get(self.text(inner), ())))
                holed.append(sv.HOLE)
            else:
                value = mark_sql_position(t_text(self.ev(c, st)), "".join(sql_before))
                if columns:
                    value = self.mark_column(value, self.capped_text("".join(holed)))
                    holed.append(self.holed(c))
                t = t_join(t, value)
        return t

    def ev_encapsed(self, node, st):
        return self.interpolated(node, st)

    def ev_shell(self, node, st):
        t = self.interpolated(node, st)
        self.report(self.mk_sink("cmdi", "backtick", node, None, "shell command expression",
                                 rule="php.cmdi.backtick"), t)
        return ()

    def ev_include(self, node, st):
        t = self.ev(self.first_named(node), st)
        name = node.type[:-len("_expression")]
        self.report(self.mk_sink("file_inclusion", name, node, None, "%s path" % name), t)
        return ()

    def ev_print(self, node, st):
        t = self.ev(self.first_named(node), st)
        self.report(self.mk_sink("xss", "print", node, None, "print output"), t)
        return ()

    def ev_throw(self, node, st):
        self.ev_default(node, st)
        return ()

    def ev_closure(self, node, st):
        self.run_closure(node, st, {})
        return ()

    def run_closure(self, node, st, given):
        """Evaluate a closure or an arrow function with the facts ``given`` for its parameters.

        Returns the facts of its result, or None if the engine did not analyze all of it.
        """
        body = node.child_by_field_name("body")
        if body is None:
            return None
        arrow = node.type == "arrow_function"
        params = {p.name for p in self.eng.params_of(self.data, node)}
        captured = set(st) | set(self.param_keys) | set(self.loop_keys) if arrow else set()
        for c in node.named_children:
            if c.type == "anonymous_function_use_clause":
                for v in c.named_children:
                    if v.type == "by_ref":
                        v = self.first_named(v)
                    if v is not None and v.type == "variable_name":
                        captured.add(self.vname(v))
        cst = {k: v for k, v in st.items() if (k in captured or initial(k)) and k not in params}
        cst.update((name, t) for name, t in given.items() if t)
        param_keys, loop_keys = ({n: k for n, k in keys.items() if n in captured - params}
                                 for keys in (self.param_keys, self.loop_keys))
        signature = (node.start_byte, frozenset(loop_keys.items()),
                     frozenset((k, frozenset(map(fact_key, v))) for k, v in cst.items()))
        if signature in self.closure_seen:
            return self.closure_seen[signature]
        info = {"path": self.path, "name": "{closure}", "kind": "closure",
                "span": span_dict(span_of(node))}
        child = Scope(self.eng, self.path, self.data, self.ns, self.imports, self.class_key, info,
                      self.owner, self.summary, True, self.closure_seen)
        child.loop_depth = self.loop_depth
        child.types = dict.fromkeys(params if arrow else params | captured)  # their value comes from outside
        child.param_keys, child.loop_keys, child.loop_rounds = param_keys, loop_keys, self.loop_rounds
        self.closure_seen[signature] = None
        try:
            if arrow:
                child.returned = child.ev(body, cst)
            else:
                child.ex_seq(body.children, cst)
            self.closure_seen[signature] = child.returned
        except _ScopeBudget:
            self.eng.scope_budget(self.path, "{closure}")
        return self.closure_seen[signature]

    # ------------------------------------------------------------------- calls
    def args_of(self, node):
        out = []
        if node is None:
            return out
        for c in node.named_children:
            if c.type == "argument":
                nm = c.child_by_field_name("name")
                vals = [x for x in c.named_children
                        if x.type != "comment" and (nm is None or x.start_byte != nm.start_byte)]
                v = vals[-1] if vals else None
                spread = False
                if v is not None and v.type == "variadic_unpacking":
                    spread = True
                    v = self.first_named(v)
                out.append(Arg(v, self.text(nm) if nm is not None else None, spread))
            elif c.type not in ("comment", "variadic_placeholder"):
                out.append(Arg(c, None, False))
        return out

    def ev_args(self, args, st):
        return [t_map(self.ev(a.node, st), select, ANY) if a.spread else self.ev(a.node, st) for a in args]

    def ev_function_call(self, node, st):
        fn = node.child_by_field_name("function")
        args = self.args_of(node.child_by_field_name("arguments"))
        ats = self.ev_args(args, st)
        if fn is None:
            return ()
        if fn.type in ("name", "qualified_name", "relative_name"):
            result = self.call_named(node, self.text(fn), args, ats, st)
            if self.eng.database is None:
                return result
            name = self.text(fn).rpartition("\\")[2].lower()
            return self.database_call(node, name, ats[0] if ats else (), args, ats, st, result)
        ft = tuple(f for f in self.ev(fn, st) if not is_marker(f))
        if ft:
            self.report(self.mk_sink("code_injection", "dynamic_call", node, None,
                                     "dynamic function call", "medium",
                                     notes=("The called function name is attacker-influenced.",)),
                        t_map(ft, collapse))
        return ()

    def call_named(self, node, raw, args, ats, st):
        low = raw.lower().strip()
        name = None
        if "\\" not in low:
            name = low
        elif low.startswith("\\") and "\\" not in low[1:]:
            name = low[1:]
        if name in vr.CALLBACK_ARGUMENTS:
            self.open_callbacks(name, args)
        self.changes_arguments(low.rsplit("\\", 1)[-1], args, st)
        if name is not None:
            result = self.catalog(name, node, args, ats, st)
            if result is not None:
                if self.eng.recording:  # for example a project `is_valid()`, which counts as a sanitizer
                    for decl in self.eng.function_candidates(raw, self.ns, self.imports):
                        self.record(decl, node, self.bind_args(decl, args, ats))
                return result[0]
        decls = self.eng.function_candidates(raw, self.ns, self.imports)
        if len(decls) == 1:
            return self.call_project(decls[0], node, args, ats)
        if decls:
            return self.fork(decls, node, args, ats)
        return self.unknown_call(node, ats)

    def unknown_call(self, node, ats):
        """A call that is not followed: its result is not reported, but it is not known to be clean."""
        self.eng.unknown.add((self.path, node.start_byte))
        return UNSURE if any(ats) else ()

    def catalog(self, name, node, args, ats, st):
        """Evaluate catalog behaviour; returns (taint,) or None when the name is unknown."""
        n = len(args)
        handled = False
        if name in vr.HEADER_SOURCE_FUNCTIONS:
            return (self.source(node, "header_function", self.text(node)),)
        if name in ("add_action", "add_filter") and n >= 2:
            self.register_hook(args, st)
            return ((),)
        if name in vr.WP_QUERY_VAR_FUNCTIONS:
            return (self.source(node, "wp_query_var", self.text(node), "medium"),)
        if name in vr.FILTER_INPUT_FUNCTIONS:
            flt = self.const_name(args[2].node) if n > 2 else (
                self.const_name(args[1].node) if name == "filter_input_array" and n > 1 else None)
            if flt is None or flt in vr.RAW_FILTERS:
                return (self.source(node, "filter_input", self.text(node)),)
            return ((),)
        if name == "file_get_contents" and n and (self.lit(args[0].node) or "").lower() == vr.INPUT_STREAM:
            return (self.source(node, "input_stream", "php://input"),)

        if name in ("file_get_contents", "file") and n:
            content = self.uploaded_content(args[0].node, st)
            if content:
                return (content,)

        sinks = vr.FUNCTION_SINKS.get(name)
        if sinks:
            handled = True
            skip = False
            if n and name == "file_get_contents":
                skip = self.lead_lit(args[0].node).lower().startswith(vr.PHP_STREAM_PREFIX)
            elif n and name == "wp_redirect":
                skip = self.redirect_confined(self.lead_lit(args[0].node).strip())
            conf, notes = "high", ()
            if name.startswith("call_user_func") and n and args[0].node is not None \
                    and args[0].node.type == "array_creation_expression":
                conf = "medium"
                notes = ("Callable array: only methods reachable on the named object can be selected.",)
                # array($statement, 'bind_param'): the object is a prepared statement and the method is fixed.
                skip = re.search(r",\s*['\"]bind_(?:param|result)['\"]\s*,?\s*[\])]$", self.text(args[0].node)) is not None
            for cls, pos in sinks:
                if skip:
                    break
                for i in vr.sink_positions(pos, n):
                    lead = self.lead_lit(args[i].node)
                    kind = cls
                    if cls == "path_traversal":
                        if vr.FIXED_REMOTE_URL.match(lead):
                            continue
                        if lead.lower().startswith(("http://", "https://")):
                            kind = "ssrf"  # the attacker chooses the host of a remote URL
                    taint, rule = t_map(ats[i], collapse) if name in vr.ARRAY_SINKS else ats[i], None
                    if kind == "file_upload":
                        rule = "php.upload." + name
                        if self.upload_compared:
                            taint = tuple(f._replace(weak=f.weak | {kind}) for f in taint)
                    self.report(self.mk_sink(kind, name, node, i, "%s() argument %d" % (name, i + 1),
                                             conf, rule, notes), taint)
            if n and name == "file_get_contents":
                # An attacker-chosen scheme or host also controls the returned content.
                lead = self.lead_operand(args[0].node)
                if lead is not None and lead.type in (
                        "variable_name", "subscript_expression", "member_access_expression"):
                    return (self.ev(lead, st),)
        if name in ("print_r", "var_export"):
            if n >= 2 and args[1].node is not None and args[1].node.type == "boolean" \
                    and self.text(args[1].node).lower() == "true":
                return (t_map(ats[0], collapse),)
            if n:
                self.report(self.mk_sink("xss", name, node, 0, "%s() argument 1" % name),
                            t_map(ats[0], collapse))
            return ((),)
        if name == "preg_replace":
            pattern = self.lit(args[0].node) if n else None
            if pattern and self.has_e_modifier(pattern):
                for i in (1, 2):
                    if i < n:
                        self.report(self.mk_sink("code_injection", "preg_replace", node, i,
                                                 "preg_replace() argument %d with /e modifier" % (i + 1)), ats[i])
            elif pattern and n > 2 and self.lit(args[1].node) is not None:
                safe = vr.kept_classes(pattern, self.lit(args[1].node))
                if safe:
                    return (t_sanitize(self.rewrite(ats[2]), name, self.path, span_of(node), safe, NONE),)
        elif name == "pathinfo" and n > 1 and self.const_name(args[1].node) in (
                "pathinfo_extension", "pathinfo_basename", "pathinfo_filename"):
            return (t_sanitize(self.rewrite(ats[0]), name, self.path, span_of(node),
                               frozenset({"path_traversal"}), NONE),)
        elif name == "curl_setopt":
            handled = True
            if n >= 3 and self.const_name(args[1].node) == "curlopt_url":
                self.report(self.mk_sink("ssrf", "curl_setopt", node, 2, "curl_setopt() CURLOPT_URL value"), ats[2])
        elif name == "header":
            handled = True
            if n:
                self.header_sink(node, args, ats)
        elif name in vr.XXE_FUNCTIONS:
            handled = True
            if n and any(self.has_name(a.node, "LIBXML_NOENT") for a in args[1:] if a.node is not None):
                self.report(self.mk_sink("xxe", name, node, 0, "%s() argument 1 with LIBXML_NOENT" % name), ats[0])

        if name == "filter_var":
            if not n:
                return ((),)
            flt = self.const_name(args[1].node) if n > 1 else None
            if flt in vr.FILTER_VALIDATE_ALL:
                return ((),)
            if flt in vr.FILTER_SANITIZE_XSS:
                return (t_sanitize(ats[0], "filter_var", self.path, span_of(node),
                                   frozenset({"xss"}), NONE),)
            if n == 1 or flt is not None and flt.startswith("filter_validate_"):
                return (ats[0],)
            return (self.rewrite(ats[0]),)
        san = vr.sanitizer_for(name)
        if san is not None:
            t = ()
            for x in ats:
                t = t_join(t, x)
            if name in vr.REVIEW_ENDING:
                t = self.rewrite(t)
            return (t_sanitize(t, name, self.path, span_of(node), san[0], san[1]),)
        if name in vr.ARRAY_REINDEX and n and any(f.at or f.minus for f in ats[0]):
            self.assign(args[0].node, t_map(ats[0], any_key), st, node)
        if name == "array_map" and n >= 2:
            result = self.map_elements(node, args, ats, st)
            if result is not None:
                return (result,)
        if name in vr.PASSTHROUGH:
            spec = vr.PASSTHROUGH[name]
            t = ()
            for i, x in enumerate(ats):
                if spec is None or (isinstance(spec[0], str) and i >= spec[1]) or \
                        (not isinstance(spec[0], str) and i in spec):
                    t = t_join(t, x)
            t = self.moved_keys(name, args, t)
            keeps = vr.fold(self.lit(args[0].node) or "") if name == "array_map" and n else name
            return (t if keeps in vr.REVIEW_KEEPING else self.rewrite(t),)
        if name in vr.OUT_PARAMS:
            tgt, srcp = vr.OUT_PARAMS[name]
            if n > max(tgt, srcp) and args[tgt].node is not None:
                self.assign(args[tgt].node, self.rewrite(t_text(ats[srcp])), st, node)
            return ((),)
        if name in vr.ARRAY_APPEND and n >= 2 and args[0].node is not None:
            extra = ()
            for x in ats[1:]:
                extra = t_join(extra, x)
            base, dims = self.subscript_dims(args[0].node)
            self.write_element(base, tuple(self.key_of(d) for d in dims) + (ANY,), extra, st, node,
                               self.shown(args[0].node))
            return ((),)
        if handled:
            return ((),)
        return None

    def map_elements(self, node, args, ats, st):
        """Result of array_map() with a callback that the engine knows, else None.

        The callback changes the values. With exactly one array, the result has the keys of that array.
        """
        callback = args[0].node
        if callback is None or any(a.spread or a.name for a in args):
            return None
        keys = t_place(self.rewrite(t_keys(ats[1])), (KEYS,)) if len(args) == 2 else ()
        elements = [t_map(t, select, ANY) for t in ats[1:]]
        decl = self.callable_decl(callback)
        if decl is not None:
            self.eng.resolved.add((self.path, node.start_byte))
            if self.owner is not None:
                self.eng.deps.setdefault(decl.id, set()).add(self.owner.id)
            ptaint = {p: [(p + 1, t)] for p, t in self.element_params(decl.params, elements).items()}
            if self.eng.recording:
                self.record(decl, node, ptaint)
            result = self.apply_summary(decl, self.eng.summaries[decl.id], node, ptaint, lambda index: ANY,
                                        targets=[decl] if decl.kind == "function" else [])
        elif callback.type in CLOSURES:
            params = self.eng.params_of(self.data, callback)
            result = self.run_closure(callback, st, {
                params[p].name: t_step(t, (self.path, span_of(callback), "element passed to the callback"))
                for p, t in self.element_params(params, elements).items()})
            if result is None or "func_get_arg" in self.text(callback):
                return None
            if any(is_marker(f) for f in result):   # an unknown function gives the result
                for t in elements:
                    result = t_join(result, self.rewrite(t))
        else:
            name = vr.fold(self.lit(callback) or "")
            sanitizer = vr.sanitizer_for(name) if name.isidentifier() and not self.callable_decls(callback) else None
            if sanitizer is None:
                return None
            t = ats[1]
            for other in ats[2:]:
                t = t_join(t, other)
            if len(args) > 2:
                t = t_map(t, any_key)
            if name in vr.REVIEW_ENDING:
                t = self.rewrite(t)
            return t_join(t_sanitize(t, name, self.path, span_of(node), *sanitizer), keys)
        return t_join(t_place(result, (ANY,)), keys)

    @staticmethod
    def element_params(params, elements):
        """{parameter index: facts} of a callback that gets one element of each array."""
        out = {}
        for i, t in enumerate(elements):
            if i < len(params) and not params[i].variadic:
                out[i] = t
            elif params and params[-1].variadic:
                last = len(params) - 1
                out[last] = t_join(out.get(last, ()), t_place(t, (str(i - last),)))
        return out

    def moved_keys(self, name, args, t):
        """Taint of a passthrough function: the result has the keys that the function gives it."""
        if name in vr.ANY_KEY_FUNCTIONS:
            return t_map(t, any_key)
        if name in vr.RENUMBER_FUNCTIONS:
            return t_map(t, renumber)
        if name in vr.ELEMENT_FUNCTIONS:
            return t_map(t, select, ANY)
        if name in vr.COLLAPSE_FUNCTIONS:
            return t_map(t, collapse)
        if name == "array_keys":
            return t_keys(t)
        if name == "array_column":
            column = args[1].node if len(args) > 1 else None
            row = t_map(t, select, ANY)
            if column is not None and column.type != "null":
                row = t_map(row, select, self.key_of(column))
            return t_place(row, (ANY,))
        return t

    @staticmethod
    def has_e_modifier(pattern):
        pattern = pattern.strip()
        if len(pattern) < 2:
            return False
        opener = pattern[0]
        closer = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(opener, opener)
        end = pattern.rfind(closer)
        return end > 0 and "e" in pattern[end + 1:]

    @staticmethod
    def redirect_confined(rest):
        """True when the literal prefix already fixes the redirect host."""
        if rest.startswith("/") and not rest.startswith(("//", "/\\")):
            return True
        return re.match(r"https?://[^/?#\s]+[/?#]", rest, re.I) is not None

    def header_sink(self, node, args, ats):
        lead = self.lead_lit(args[0].node).strip()
        lowered = lead.lower()
        if lowered.startswith("location:"):
            rest = lead[9:].strip()
            if not self.redirect_confined(rest):
                self.report(self.mk_sink("open_redirect", "header", node, 0,
                                         "header() Location value"), ats[0])
                return
        self.report(self.mk_sink("header_injection", "header", node, 0, "header() argument 1"), ats[0])

    # ----------------------------------------------------------- stored values
    def capped_text(self, text):
        return text if len(text) <= MAX_SQL_TEXT else sv.HOLE

    def holed(self, node, depth=0):
        """The SQL text of an expression, with sv.HOLE for each part that is not constant."""
        while node is not None and node.type == "parenthesized_expression":
            node = self.first_named(node)
        if node is None or depth > 12:
            return sv.HOLE
        ty = node.type
        if ty == "string":
            return self.capped_text(self.sql_text(node))
        if ty == "variable_name":
            return self.texts.get(self.vname(node), sv.HOLE)
        parts = []
        if ty in ("encapsed_string", "heredoc", "heredoc_body"):
            for c in node.named_children:
                if c.type == "string_content":
                    parts.append(self.text(c))
                elif c.type == "escape_sequence":
                    parts.append(self.decode_double(self.text(c)))
                elif c.type not in ("comment", "heredoc_start", "heredoc_end"):
                    parts.append(self.holed(c, depth + 1))
        elif ty == "binary_expression" and self.op_of(node) == ".":
            while node.type == "binary_expression" and self.op_of(node) == ".":
                parts.append(self.holed(node.child_by_field_name("right"), depth + 1))
                node = node.child_by_field_name("left")
            parts.append(self.holed(node, depth + 1))
            parts.reverse()
        else:
            return sv.HOLE
        return self.capped_text("".join(parts))

    def mark_column(self, t, sql_before):
        """Record the column of each value that stands in quotes (or that is quoted) in the text of a write."""
        if not t or not sql_before:
            return t
        quoted = open_quote(sql_before) is not None
        wanted = [not f.column and not is_marker(f) and (quoted or "sqli" in f.neut) for f in t]
        column = sv.written_column(sql_before, self.eng.database.tables) if any(wanted) else None
        if column is None:
            return t
        return tuple(f._replace(column=column) if mark else f for f, mark in zip(t, wanted))

    def write_column(self, column, t, path, span):
        """Keep the values that the database call at ``path`` and ``span`` writes to a column."""
        table, name = column
        low = name.lower()
        for f in t:
            # An escaped value is safe. A value from the database is not written again: no chains.
            if is_marker(f) or f.stored or "xss" in f.neut:
                continue
            self.eng.written.setdefault(table, {}).setdefault(low, name)
            step = (path, span, "written to %s.%s" % (table, name))
            self.put_prop(TABLE_KEY + table, low, f._replace(
                at=(), minus=NONE, column=(), stored=Stored(table, name, path, span, self.info, None, None),
                steps=cap_steps(f.steps + (step,))))

    def select_rows(self, node, selected):
        """The result set of a SELECT: rows at any key, with the written values of each column under its row keys."""
        eng = self.eng
        out = []
        for item in selected:
            tables = item.tables
            if item.column is not None:
                low = item.column.lower()
                tables = [t for t in tables if low in eng.declared.get(t, ())] or tables
            for table in tables:
                key = TABLE_KEY + table, "*" if item.column is None else low
                if self.owner is not None:
                    eng.prop_readers.setdefault(key, set()).add(self.owner.id)
                else:
                    eng.main_reads.add(key)
                for column in sorted(eng.written.get(table, ())) if item.column is None else (low,):
                    for f in eng.props.get((key[0], column), ()):
                        name = eng.column_name(table, column)
                        neut = f.neut | OTHER_CLASSES
                        if neut >= ALL:
                            continue
                        step = (self.path, span_of(node), "read from %s.%s" % (table, name))
                        f = f._replace(neut=neut, inter=True, steps=cap_steps(f.steps + (step,)),
                                       stored=f.stored._replace(read_path=self.path, read_span=span_of(node)))
                        out.extend(f._replace(at=(ANY, row_key))
                                   for row_key in ((name,) if item.column is None else item.keys))
        return bounded(out)

    def database_call(self, node, name, receiver, args, ats, st, result):
        """What a call does with the database, in addition to ``result``.

        ``receiver``: facts of the object of a method call, or of the first argument of a function call.
        """
        sql = self.eng.sql_of(self.path, node)
        if sql is None:
            return self.use_statement(node, name, receiver, args, ats, st, result)
        texts, selected = sql
        tables = self.eng.database.tables
        for t in ats:
            for f in t:
                if f.column:
                    self.write_column(f.column, (f,), self.path, span_of(node))
        if name in ("mysqli_execute_query", "execute_query"):
            position = 2 if name == "mysqli_execute_query" else 1
            if len(ats) > position:
                for text in texts:
                    self.write_values(sv.placeholder_columns(text, tables), ats[position], self.path, span_of(node))
        if name in ("prepare", "mysqli_prepare"):
            for text in texts:
                positions, names = sv.placeholder_columns(text, tables)
                if any(positions) or any(names.values()):  # only a write has columns for its placeholders
                    origin = Origin(self.path, span_of(node), "statement", text, "high", None, False)
                    result = t_join(result, (Fact(origin, (), NONE, NONE, (), False),))
        return t_join(result, self.select_rows(node, selected)) if selected else result

    def write_values(self, placeholders, values, path, span):
        """Write the elements of the array that fills the placeholders of a statement."""
        positions, names = placeholders
        for index, column in enumerate(positions):
            if column:
                self.write_column(column, t_map(values, select, str(index)), path, span)
        for name, columns in names.items():
            value = t_join(t_map(values, select, name), t_map(values, select, ":" + name))
            for column in filter(None, columns):
                self.write_column(column, value, path, span)

    def use_statement(self, node, name, receiver, args, ats, st, result):
        """Values that are bound to a prepared write, and rows that are fetched from a result."""
        function = node.type == "function_call_expression"
        if function and not name.startswith("mysqli_"):
            return result
        first = 1 if function else 0  # position of the first argument after the statement
        for f in receiver:
            if f.origin.kind == "statement":
                self.bind_values(f.origin, name, first, args, ats)
        if not any(f.stored for f in receiver):
            return result
        row = t_map(receiver, select, ANY)
        given = args[first].node if len(args) > first else None
        if name in vr.ROW_FETCHES:
            return row
        if name in vr.ALL_ROW_FETCHES:
            if given is not None and self.text(given).lower().endswith("fetch_column"):
                return t_place(t_map(row, select, "0"), (ANY,))
            return receiver
        if name in vr.COLUMN_FETCHES:
            key = "0" if given is None else literal_key(self.data, given)
            return t_map(row, select, ANY if key is None else key)
        if name in vr.RESULT_BINDS:
            for index, a in enumerate(args[first:]):
                self.assign(a.node, t_map(row, select, str(index)), st, node)
        return result

    def bind_values(self, statement, name, first, args, ats):
        """``bind_param``, ``execute``, ``bindValue`` or ``bindParam`` of a prepared write."""
        placeholders = sv.placeholder_columns(statement.label, self.eng.database.tables)
        positions, names = placeholders
        path, span = statement.path, statement.span  # the call with the SQL text
        if name in ("bind_param", "mysqli_stmt_bind_param") and len(args) > first:
            types = self.lit(args[first].node) or ""
            for index, column in enumerate(positions[:len(args) - first - 1]):
                if column and types[index:index + 1] not in ("i", "d"):  # the database gets a number
                    self.write_column(column, ats[first + 1 + index], path, span)
        elif name in ("execute", "mysqli_stmt_execute") and len(args) > first:
            self.write_values(placeholders, ats[first], path, span)
        elif name in ("bindvalue", "bindparam") and len(args) > 1:
            key = literal_key(self.data, args[0].node)
            if key is None:
                return
            if INT_KEY.match(key):
                columns = positions[int(key) - 1:int(key)] if int(key) > 0 else []
            else:
                columns = names.get(key.lstrip(":"), [])
            for column in filter(None, columns):
                self.write_column(column, ats[1], path, span)

    # ---------------------------------------------------------- project calls
    def fork(self, decls, node, args, ats):
        """Follow every candidate of an ambiguous call and mark the results as assumed."""
        eng = self.eng
        site = (self.path, node.start_byte)
        if len(decls) > MAX_CANDIDATES:
            eng.over_cap.add(site)
            eng.open_calls.update(decl.id for decl in decls)
            return self.unknown_call(node, ats)
        eng.forked.add(site)
        result = ()
        for decl in decls:
            result = t_join(result, self.call_project(decl, node, args, ats, frozenset({decl.display})))
        return result

    def call_project(self, decl, node, args, ats, assumed=NONE):
        eng = self.eng
        if not assumed:
            eng.resolved.add((self.path, node.start_byte))
        if self.owner is not None:
            eng.deps.setdefault(decl.id, set()).add(self.owner.id)
        ptaint = self.bind_args(decl, args, ats)
        if eng.recording:
            self.record(decl, node, ptaint)
        summ = eng.summaries.get(decl.id)
        if summ is None or not summ.effects:
            self.mark_called(decl)
            return ()
        keys = {}

        def bind(index):
            if index not in keys:
                keys[index] = self.argument_key(decl, args, index)
            return keys[index]
        return self.apply_summary(decl, summ, node, ptaint, bind, assumed)

    @staticmethod
    def bind_args(decl, args, ats):
        """{parameter index: [(argument index, facts)]} of the tainted arguments of a call."""
        np = len(decl.params)
        ptaint = {}
        for ai, a in enumerate(args):
            if not ats[ai]:
                continue
            if a.spread:
                targets = range(ai, np)
            elif a.name:
                targets = [decl.pindex[a.name]] if a.name in decl.pindex else []
            elif ai < np:
                targets = [ai]
            elif decl.variadic_last:
                targets = [np - 1]
            else:
                targets = []
            for p in targets:
                t = ats[ai]
                if decl.params[p].variadic:   # the parameter is an array of the arguments
                    t = t_place(t, (ANY if a.spread or a.name else str(ai - p),))
                ptaint.setdefault(p, []).append((ai, t))
        return ptaint

    def mark_called(self, decl):
        if self.owner is None or self.owner.id != decl.id:
            self.eng.called.add(decl.id)

    def argument_key(self, decl, args, index):
        """The array key that a call passes in one parameter."""
        a = self.argument(decl, args, index)
        if a is None:
            return decl.params[index].default
        return ANY if a.spread else self.key_of(a.node)

    @staticmethod
    def argument(decl, args, index):
        """The Arg of a call that fills one parameter (a spread can fill it), or None if the call has none."""
        return next((a for position, a in enumerate(args) if a.spread or a.name == decl.params[index].name
                     or a.name is None and position == index), None)

    def open_callbacks(self, name, args):
        """WordPress can call a registered callback with any argument."""
        node = next((a.node for position, a in enumerate(args)
                     if a.name == "callback" or a.name is None and position == vr.CALLBACK_ARGUMENTS[name]), None)
        nodes = [node]
        if name == "register_rest_route":
            nodes = []
            stack = [node]
            while stack:
                n = stack.pop()
                if n is None or n.type != "array_creation_expression":
                    continue
                for item in n.named_children:
                    kids = [c for c in item.named_children if c.type != "comment"]
                    if len(kids) > 1 and self.lit(kids[0]) in vr.CALLBACK_KEYS:
                        nodes.append(kids[-1])
                    elif kids:
                        stack.append(kids[-1])
        for n in nodes:
            self.eng.open_calls.update(decl.id for decl in self.callable_decls(n))

    def callable_decl(self, node):
        """The one project declaration that a callable names, or None."""
        decls = self.callable_decls(node)
        if len(decls) > 1:
            self.eng.ambiguous.add((self.path, node.start_byte))
        return decls[0] if len(decls) == 1 else None

    def callable_decls(self, node):
        """Resolve array($this, 'name'), 'Class::name' and 'function_name' callables to project code."""
        if node is None:
            return []
        if node.type in ("string", "encapsed_string"):
            literal = self.lit(node) or ""
            cls, _, method = literal.rpartition("::")
            if cls:
                decl = self.eng.find_method(vr.fold(cls), method.lower())
                return [decl] if decl is not None else []
            return self.eng.function_candidates(literal, self.ns, self.imports) if literal else []
        if node.type != "array_creation_expression":
            return []
        items = [c for c in node.named_children if c.type == "array_element_initializer"]
        if len(items) != 2:
            return []
        first = items[0].named_children[-1] if items[0].named_children else None
        second = items[1].named_children[-1] if items[1].named_children else None
        method = self.lit(second)
        if first is not None and first.type == "by_ref":
            first = self.first_named(first)
        if first is None or not method:
            return []
        key = None
        if first.type == "variable_name" and self.vname(first) == "this" or self.text(first) == "__CLASS__":
            key = self.class_key
        elif first.type == "string" and self.lit(first):
            key = self.eng.class_key(self.lit(first), self.ns, self.imports)
        elif first.type == "class_constant_access_expression":
            parts = first.named_children
            if parts and self.text(parts[-1]).lower() == "class":
                word = self.text(parts[0]).lower()
                key = self.class_key if word in ("self", "static") else self.eng.class_key(
                    self.text(parts[0]), self.ns, self.imports)
        decl = self.eng.find_method(key, method.lower()) if key else None
        return [decl] if decl is not None else []

    def apply_summary(self, decl, summ, node, ptaint, bind, assumed=NONE, targets=None):
        """Apply the callee summary at one call.

        ``ptaint``: parameter -> [(argument index, facts)]. ``bind`` gives the key that the call passes in
        a parameter. ``assumed`` marks every result when the target is a guess. ``targets``: every function
        that the call can run, if the node does not name them.
        """
        self.mark_called(decl)
        mark = NONE
        if decl.id in self.eng.reviews:
            mark = self.eng.review_mark(self.check_targets(node) if targets is None else targets, "returns_clean")
        call_span = span_of(node)
        result = []
        for kind, param, effect in summ.items():
            used = effect.fact
            if param is None:
                f = bind_fact(used, bind)
                if f is None:
                    continue
                f = f._replace(assumed=f.assumed | assumed)
                if kind == "return":
                    step = (self.path, call_span, "returned by %s()" % decl.display)
                    f = f._replace(steps=cap_steps(f.steps + (step,)), inter=True)
                self.deliver(kind, effect.target, f, result)
                continue
            for ai, taint in ptaint.get(param, ()):
                step = (self.path, call_span, "argument %d passed to %s()" % (ai + 1, decl.display))
                for f in taint:
                    neut = f.neut | used.neut
                    if neut >= ALL or kind == "hit" and neutralized(effect.target.cls, neut):
                        continue
                    if kind == "property" and effect.target[0].startswith(TABLE_KEY) and (f.stored or "xss" in neut):
                        continue  # no chain of writes, and an escaped value is safe
                    path = follow(f, used, bind)
                    if path is None:
                        continue
                    steps = f.steps + (step,) + (() if kind == "return" else used.steps)
                    base = NONE if used.rewritten or KEYS in used.read else f.reviewed
                    new = Fact(
                        f.origin, cap_steps(steps), neut, f.weak | used.weak, (f.sans + used.sans)[:MAX_SANITIZERS],
                        True, f.assumed | used.assumed | assumed, **path, reviewed=base | used.reviewed,
                        rewritten=f.origin.param is not None and (f.rewritten or used.rewritten),
                        column=used.column or f.column, stored=used.stored or f.stored)
                    if kind == "return":
                        if mark and param == self.eng.reviews[decl.id][2]:
                            new, = t_reviewed((new,), mark)
                        if self.eng.recording:
                            self.eng.return_sites.setdefault(decl.id, set()).add((self.path, *call_span[:2]))
                    self.deliver(kind, effect.target, new, result)
        return t_join(tuple(result[:1]), tuple(result[1:])) if len(result) > 1 else tuple(result)

    def deliver(self, kind, target, f, result):
        """Send one effect of a callee to its sink, its property or the call result."""
        if kind == "hit":
            self.report(target, (f,))
        elif kind == "property":
            self.put_prop(target[0], target[1], f)
        else:
            result.append(f)

    def ev_member_call(self, node, st):
        obj = node.child_by_field_name("object")
        nm = node.child_by_field_name("name")
        args = self.args_of(node.child_by_field_name("arguments"))
        receiver = self.ev(obj, st)
        ats = self.ev_args(args, st)
        if nm is None or nm.type != "name":
            return ()
        mname = self.text(nm).lower()
        self.changes_arguments(mname, args, st)
        result = self.member_call(node, obj, nm, mname, args, ats)
        if self.eng.database is None:
            return result
        return self.database_call(node, mname, receiver, args, ats, st, result)

    def member_call(self, node, obj, nm, mname, args, ats):
        n = len(args)
        if mname in vr.WP_REQUEST_METHODS:
            return self.source(node, "wp_request_param", self.text(node), "medium")
        if self.eng.codeigniter:
            source = self.codeigniter_call(node, obj, mname, args, ats)
            if source is not None:
                return source
        kind = self.receiver_kind(obj)
        if mname in vr.DB_METHOD_SINKS and kind is not None:
            conf = "high" if kind == "wpdb" else "medium"
            recv = re.sub(r"\s+", "", self.text(obj))[:40]
            shown = "%s->%s" % (recv, self.text(nm))
            rule = "php.sqli.%s_%s" % ("wpdb" if kind == "wpdb" else "db", mname)
            notes = () if kind == "wpdb" else ("Receiver %s was matched as a database handle by name." % recv,)
            for i in vr.sink_positions(vr.DB_METHOD_SINKS[mname], n):
                self.report(self.mk_sink("sqli", shown, node, i, "%s argument %d" % (shown, i + 1),
                                         conf, rule, notes), ats[i])
            if mname == "prepare":
                rest = ()
                for x in ats[1:]:
                    rest = t_join(rest, x)
                rest = t_sanitize(rest, "%s->prepare" % recv, self.path, span_of(node),
                                  frozenset({"sqli"}), NONE)
                # Format-string taint was reported at this prepare() call; do not
                # report the same flow again at the outer query sink.
                fmt = tuple(f._replace(neut=f.neut | {"sqli"}) for f in t_text(ats[0] if ats else ()))
                return t_join(fmt, t_map(rest, collapse))
            return ()
        sanitizer = vr.SANITIZER_METHODS.get(mname)
        if sanitizer is not None:
            t = ()
            for x in ats:
                t = t_join(t, x)
            return t_sanitize(t, "->" + self.text(nm), self.path, span_of(node), sanitizer[0], sanitizer[1])
        if mname in vr.XXE_METHODS and n and any(
                self.has_name(a.node, "LIBXML_NOENT") for a in args[1:] if a.node is not None):
            self.report(self.mk_sink("xxe", "->" + self.text(nm), node, 0,
                                     "%s() argument 1 with LIBXML_NOENT" % self.text(nm),
                                     rule="php.xxe.loadxml"), ats[0])
            return ()
        if obj is not None and obj.type == "variable_name" and self.vname(obj) == "this":
            decl = self.eng.find_method(self.class_key, mname)
            if decl is not None:
                return self.call_project(decl, node, args, ats)
            return self.unknown_method(node, ats)
        return self.call_receiver(obj, mname, node, args, ats)

    def uploaded_content(self, path, st):
        """Facts of the content that the client uploaded, when the path is the ``tmp_name`` of a file."""
        base, dims = self.subscript_dims(path)
        if base is None or not dims or self.key_of(dims[-1]) != "tmp_name":
            return ()
        t = t_map(self.ev(path.children[0], st), lambda f: f._replace(at=(), minus=NONE) if f.origin.upload else None)
        return t_step(t, (self.path, span_of(path), "content of the uploaded file"))

    def codeigniter_call(self, node, obj, mname, args, ats):
        """The value of a CodeIgniter request method, () after a raw query builder condition, or None."""
        if mname in vr.CODEIGNITER_RAW_SQL and len(args) == 1 and args[0].node is not None \
                and args[0].node.type in ("binary_expression", "encapsed_string"):
            self.report(self.mk_sink("sqli", "->" + mname, node, 0, "%s() with one text argument" % mname, "medium",
                                     "php.sqli.query_builder_" + mname,
                                     ("The query builder uses a single text argument as SQL.",)), ats[0])
            return ()
        name = obj.child_by_field_name("name") if obj is not None and obj.type == "member_access_expression" else \
            obj.child_by_field_name("function") if obj is not None and obj.type == "function_call_expression" else obj
        receiver = self.text(name).lstrip("$").lower() if name is not None else ""
        if mname not in vr.CODEIGNITER_SOURCES.get(receiver, ()):
            return None
        cleaned = receiver == "input" and len(args) > 1 and self.text(args[1].node).lower() == "true"
        return self.source(node, "framework_request", self.text(node), neut=frozenset({"xss"}) if cleaned else NONE)

    def unknown_method(self, node, ats):
        self.eng.unresolved_methods += 1
        return self.unknown_call(node, ats)

    def receiver_classes(self, obj):
        """Classes that `new` gives the receiver, or None when its class is unknown."""
        while obj is not None and obj.type == "parenthesized_expression":
            obj = self.first_named(obj)
        if obj is not None and obj.type == "variable_name":
            return self.types.get(self.vname(obj))
        created = self.new_class(obj)
        return frozenset({created}) if created else None

    def call_receiver(self, obj, mname, node, args, ats):
        """Follow a method call on a receiver other than $this, self, static, parent or a class name."""
        classes = self.receiver_classes(obj)
        if classes is None:
            decls = self.eng.methods_by_name.get(mname)
            return self.fork(decls, node, args, ats) if decls else self.unknown_method(node, ats)
        found = {decl.id: decl for decl in (self.eng.find_method(key, mname) for key in classes)
                 if decl is not None}
        if not found:
            return self.unknown_method(node, ats)
        result = ()
        for did in sorted(found):
            result = t_join(result, self.call_project(found[did], node, args, ats))
        return result

    def receiver_kind(self, obj):
        if obj is None:
            return None
        ty = obj.type
        if ty == "variable_name":
            return vr.receiver_kind(self.vname(obj))
        if ty in ("member_access_expression", "nullsafe_member_access_expression"):
            nm = obj.child_by_field_name("name")
            return vr.receiver_kind(self.text(nm)) if nm is not None and nm.type == "name" else None
        if ty == "subscript_expression":
            kids = obj.children
            if kids and kids[0].type == "variable_name" and self.vname(kids[0]) == "GLOBALS" and len(kids) > 2:
                return vr.receiver_kind(self.lit(kids[2]) or "")
        if ty == "scoped_property_access_expression":
            nm = obj.child_by_field_name("name")
            return vr.receiver_kind(self.vname(nm)) if nm is not None and nm.type == "variable_name" else None
        return None

    def ev_scoped_call(self, node, st):
        scope = node.child_by_field_name("scope")
        nm = node.child_by_field_name("name")
        args = self.args_of(node.child_by_field_name("arguments"))
        if scope is not None and scope.type not in ("name", "qualified_name", "relative_scope"):
            self.ev(scope, st)
        ats = self.ev_args(args, st)
        if nm is None or nm.type != "name" or scope is None:
            return ()
        mname = self.text(nm).lower()
        self.changes_arguments(mname, args, st)
        if scope.type not in ("name", "qualified_name", "relative_scope", "relative_name"):
            return self.call_receiver(scope, mname, node, args, ats)
        class_key = self.scope_class(scope)
        decl = self.eng.find_method(class_key, mname) if class_key else None
        result = self.call_project(decl, node, args, ats) if decl is not None else self.unknown_method(node, ats)
        if self.eng.database is None:
            return result
        return self.database_call(node, mname, (), args, ats, st, result)

    def scope_class(self, scope):
        """Class key of `self`, `static`, `parent` or a class name before `::`, or None."""
        word = self.text(scope).lower()
        if scope.type in ("name", "qualified_name"):
            return self.eng.class_key(self.text(scope), self.ns, self.imports)
        if word in ("self", "static"):
            return self.class_key
        info = self.eng.classes.get(self.class_key) if word == "parent" else None
        return info.parent if info is not None else None

    def new_class(self, node):
        """Class key of a `new Name(...)` expression, or None for other expressions and dynamic classes."""
        if node is None or node.type != "object_creation_expression":
            return None
        cls = next((c for c in node.named_children
                    if c.type in ("name", "qualified_name", "relative_scope")), None)
        if cls is None:
            return None
        word = self.text(cls).lower()
        if word in ("self", "static"):
            return self.class_key
        if word == "parent":
            info = self.eng.classes.get(self.class_key)
            return info.parent if info is not None else None
        return self.eng.class_key(self.text(cls), self.ns, self.imports)

    def ev_new(self, node, st):
        args = None
        for c in node.named_children:
            if c.type == "arguments":
                args = self.args_of(c)
            elif c.type == "anonymous_class":
                inner = [x for x in c.named_children if x.type == "arguments"]
                if inner:
                    args = self.args_of(inner[0])
            elif c.type not in ("comment", "name", "qualified_name", "relative_scope"):
                self.ev(c, st)
        args = args or []
        ats = self.ev_args(args, st)
        key = self.new_class(node)
        decl = self.eng.find_method(key, "__construct") if key else None
        if decl is not None:
            self.call_project(decl, node, args, ats)
        return ()


_EV = {
    "variable_name": Scope.ev_variable,
    "subscript_expression": Scope.ev_subscript,
    "member_access_expression": Scope.ev_member_access,
    "nullsafe_member_access_expression": Scope.ev_member_access,
    "assignment_expression": Scope.ev_assignment,
    "reference_assignment_expression": Scope.ev_ref_assignment,
    "augmented_assignment_expression": Scope.ev_augmented,
    "binary_expression": Scope.ev_binary,
    "conditional_expression": Scope.ev_conditional,
    "unary_op_expression": Scope.ev_unary,
    "update_expression": Scope.ev_update,
    "cast_expression": Scope.ev_cast,
    "parenthesized_expression": Scope.ev_wrap,
    "error_suppression_expression": Scope.ev_wrap,
    "by_ref": Scope.ev_wrap,
    "variadic_unpacking": Scope.ev_wrap,
    "clone_expression": Scope.ev_wrap,
    "array_creation_expression": Scope.ev_array,
    "sequence_expression": Scope.ev_sequence,
    "match_expression": Scope.ev_match,
    "encapsed_string": Scope.ev_encapsed,
    "heredoc": Scope.ev_encapsed,
    "shell_command_expression": Scope.ev_shell,
    "include_expression": Scope.ev_include,
    "include_once_expression": Scope.ev_include,
    "require_expression": Scope.ev_include,
    "require_once_expression": Scope.ev_include,
    "print_intrinsic": Scope.ev_print,
    "throw_expression": Scope.ev_throw,
    "anonymous_function": Scope.ev_closure,
    "arrow_function": Scope.ev_closure,
    "function_call_expression": Scope.ev_function_call,
    "member_call_expression": Scope.ev_member_call,
    "nullsafe_member_call_expression": Scope.ev_member_call,
    "scoped_call_expression": Scope.ev_scoped_call,
    "object_creation_expression": Scope.ev_new,
    "dynamic_variable_name": lambda self, node, st: (),
    "scoped_property_access_expression": Scope.ev_scoped_prop,
    "class_constant_access_expression": lambda self, node, st: (),
}

_EX = {
    "compound_statement": Scope.ex_compound,
    "colon_block": Scope.ex_compound,
    "expression_statement": Scope.ex_expression_statement,
    "echo_statement": Scope.ex_echo,
    "exit_statement": Scope.ex_exit,
    "return_statement": Scope.ex_return,
    "global_declaration": Scope.ex_global,
    "unset_statement": Scope.ex_unset,
    "function_static_declaration": Scope.ex_static_decl,
    "namespace_definition": Scope.ex_namespace,
    "namespace_use_declaration": Scope.ex_use,
    "if_statement": Scope.ex_if,
    "switch_statement": Scope.ex_switch,
    "foreach_statement": Scope.ex_foreach,
    "for_statement": Scope.ex_for,
    "while_statement": Scope.ex_while,
    "do_statement": Scope.ex_do,
    "try_statement": Scope.ex_try,
    "function_definition": Scope.ex_noop,
    "class_declaration": Scope.ex_noop,
    "interface_declaration": Scope.ex_noop,
    "trait_declaration": Scope.ex_noop,
    "enum_declaration": Scope.ex_noop,
    "const_declaration": Scope.ex_noop,
    "text_interpolation": Scope.ex_noop,
    "php_tag": Scope.ex_noop,
    "empty_statement": Scope.ex_noop,
    "break_statement": Scope.ex_noop,
    "continue_statement": Scope.ex_noop,
}


def scan_project(sources, *, max_findings=2000, reviews=None, database=None):
    """Scan (path, bytes) PHP sources and return the taint report. ``database``: see the module text."""
    return Engine(list(sources), max_findings, reviews, database).run()


def describe_functions(sources, ids):
    """{function id: its description} for the ids that exist in the sources."""
    eng = Engine(list(sources), 0)
    eng.parse_all()
    eng.index_functions()
    return {fid: eng.describe(eng.by_fid[fid]) for fid in ids if fid in eng.by_fid}
