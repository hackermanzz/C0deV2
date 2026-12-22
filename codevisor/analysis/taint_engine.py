"""Source-level taint engine over the PHP tree-sitter AST.

Pure static analysis: bytes are parsed and walked, nothing is executed.  The
vulnerability catalog lives in ``vuln_rules``.  Public entry point:
``scan_project(sources, max_findings=2000)``.
"""

import hashlib
import re
import sys
import time
from collections import deque, namedtuple

from tree_sitter import Parser

from codevisor.analysis import vuln_rules as vr
from codevisor.analysis.php_symbols import PHP

ENGINE_VERSION = 3
TIME_BUDGET_SECONDS = 60.0
NODE_BUDGET = 400_000
SCOPE_WORK_BUDGET = 1_500_000
MAX_DEPTH = 260
MAX_STEPS = 24
MAX_FACTS = 12
MAX_SANITIZERS = 8
MAX_HITS_PER_PARAM = 16
MAX_ANALYSES = 6
MAX_CANDIDATES = 3  # an ambiguous call with more candidates is not followed
MAX_DIAGNOSTICS = 200
RECURSION_LIMIT = 9000

Origin = namedtuple("Origin", "path span kind label conf param upload")
# ``assumed`` names the call targets that a flow takes for granted (empty: the flow is proven).
Fact = namedtuple("Fact", "origin steps neut weak sans inter assumed", defaults=(frozenset(),))
SinkInfo = namedtuple("SinkInfo", "rule cls path span name argument label base_conf scope notes")
Hit = namedtuple("Hit", "sink neut weak steps sans assumed")
RetVariant = namedtuple("RetVariant", "neut weak steps sans assumed")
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


def fact_key(f):
    o = f.origin
    return (o.path, o.span[0], o.span[1], o.param, f.neut, f.weak, bool(f.assumed))


def covers(f, g):
    """True when f makes g redundant: at least as dangerous and not less certain."""
    return f.neut <= g.neut and f.weak <= g.weak and (not f.assumed or bool(g.assumed))


def proven_first(items, limit):
    """Apply a size cap that drops assumed entries before proven entries."""
    if len(items) <= limit:
        return items
    return sorted(items, key=lambda item: bool(item.assumed))[:limit]


def t_join(a, b):
    if not b or a is b:
        return a
    if not a:
        return b
    result = list(a)
    for f in b:
        skip = False
        for index, g in enumerate(result):
            if g.origin != f.origin:
                continue
            if covers(g, f):
                skip = True
                break
            if covers(f, g):
                result[index] = None
        if not skip:
            result.append(f)
        result = [g for g in result if g is not None]
    return tuple(proven_first(result, MAX_FACTS))


def t_step(t, step):
    if not t:
        return t
    return tuple(f._replace(steps=cap_steps(f.steps + (step,))) for f in t)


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


def state_join(a, b):
    if a is None:
        return b
    if b is None:
        return a
    out = dict(a)
    for key, value in b.items():
        out[key] = t_join(out[key], value) if key in out else value
    return out


def state_sig(st):
    return {k: frozenset(fact_key(f) for f in v) for k, v in st.items()}


def join_all(states):
    result = None
    for s in states:
        result = state_join(result, s)
    return result


def put(bucket, key, item, limit):
    """Add an item to a bounded dict; assumed items never replace or crowd out proven items."""
    old = bucket.get(key)
    if old is not None:
        if item.assumed or not old.assumed:
            return
    elif len(bucket) >= limit:
        spare = [k for k, v in bucket.items() if v.assumed]
        if item.assumed or not spare:
            return
        del bucket[spare[-1]]
    bucket[key] = item


def mark_sig(item):
    return (tuple(sorted(item.neut)), tuple(sorted(item.weak)), bool(item.assumed))


class Summary:
    """Effects of one function. Every bucket maps an identity to its best (proven first) item."""

    def __init__(self):
        self.hits = {}                # param -> {identity: Hit}
        self.ret_params = {}          # param -> {identity: RetVariant}
        self.ret_sources = {}         # identity -> Fact
        self.prop_writes = {}         # param -> {(class_key, prop, neut, weak): RetVariant}

    def add_prop_write(self, param, class_key, name, variant):
        put(self.prop_writes.setdefault(param, {}), (class_key, name, variant.neut, variant.weak), variant, 8)

    def add_hit(self, param, hit):
        sink = hit.sink
        put(self.hits.setdefault(param, {}),
            (sink.rule, sink.path, sink.span[0], sink.argument, hit.neut, hit.weak), hit, MAX_HITS_PER_PARAM)

    def add_return(self, t):
        for f in t:
            if f.origin.param is not None:
                put(self.ret_params.setdefault(f.origin.param, {}), (f.neut, f.weak),
                    RetVariant(f.neut, f.weak, f.steps, f.sans, f.assumed), 4)
            else:
                put(self.ret_sources, fact_key(f)[:6], f, 8)

    def sig(self):
        hits = sorted(
            (p, tuple(sorted((h.sink.rule, h.sink.path, h.sink.span[0],
                              -1 if h.sink.argument is None else h.sink.argument, mark_sig(h))
                             for h in hs.values())))
            for p, hs in self.hits.items())
        rets = sorted((p, tuple(sorted(mark_sig(v) for v in vs.values()))) for p, vs in self.ret_params.items())
        srcs = tuple(sorted((fact_key(f)[:4], mark_sig(f)) for f in self.ret_sources.values()))
        props = sorted((p, tuple(sorted((key[0], key[1], mark_sig(v)) for key, v in ws.items())))
                       for p, ws in self.prop_writes.items())
        return (tuple(hits), tuple(rets), srcs, tuple(props))

    def empty(self):
        return not (self.hits or self.ret_params or self.ret_sources or self.prop_writes)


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
        self.params = params          # [(name, variadic)]
        self.pindex = {n: i for i, (n, _) in enumerate(params)}
        self.variadic_last = bool(params and params[-1][1])


class ClassInfo:
    def __init__(self, key, display, parent):
        self.key = key
        self.display = display
        self.parent = parent
        self.traits = []


def new_imports():
    return {"class": {}, "function": {}}


class Engine:
    def __init__(self, sources, max_findings):
        self.sources = sources
        self.max_findings = max_findings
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
        self.queue = deque()
        self.queued = set()
        self.counts = {}

    def enqueue(self, did):
        if did not in self.queued:
            self.queue.append(did)
            self.queued.add(did)

    def add_prop_facts(self, key, facts):
        old = self.props.get(key, ())
        new = t_join(old, facts)
        if {fact_key(f) for f in new} != {fact_key(f) for f in old}:
            self.props[key] = new
            for rid in sorted(self.prop_readers.get(key, ())):
                self.enqueue(rid)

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
                    params.append((self.src(data, nm).lstrip("$"), p.type == "variadic_parameter"))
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

    # --------------------------------------------------------------- analysis
    def analyze(self):
        for d in sorted(self.decls, key=lambda d: (d.path, d.node.start_byte)):
            self.enqueue(d.id)
        for _ in range(3):
            self.drain()
            self.analyze_mains()
            if not self.queue:
                break
        self.drain()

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
            if self.counts.get(did, 0) >= MAX_ANALYSES:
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

    def analyze_decl(self, decl, summary):
        data, _ = self.files[decl.path]
        info = {"path": decl.path, "name": decl.display,
                "kind": "function" if decl.kind == "function" else "method",
                "span": span_dict(span_of(decl.node))}
        scope = Scope(self, decl.path, data, decl.ns, decl.imports, decl.class_key, info, decl, summary, False)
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
                index += 1
        body = decl.node.child_by_field_name("body")
        if body is not None:
            scope.ex_seq(body.children, st)

    # --------------------------------------------------------------- findings
    def emit(self, f, sink):
        cls = sink.cls
        o = f.origin
        conf = sink.base_conf
        if vr.CONFIDENCE_RANK[o.conf] > vr.CONFIDENCE_RANK[conf]:
            conf = o.conf
        if cls in f.weak or cls == "header_injection":
            conf = "low"
        if f.inter:
            conf = CONF_NAMES[min(2, CONF_NAMES.index(conf) + 1)]
        assumed = bool(f.assumed)
        if assumed:
            conf = "low"
        rule = sink.rule
        if sink.name == "move_uploaded_file" and o.upload:
            rule = "php.upload.move_uploaded_file"
        fid = "F" + hashlib.sha256(("%s|%s|%d|%s|%d" % (
            rule, sink.path, sink.span[0], o.path, o.span[0])).encode("utf-8")).hexdigest()[:16]
        existing = self.findings.get(fid)
        if existing is not None:
            was_assumed = fid in self.assumed_ids
            if assumed and not was_assumed:
                return
            if assumed == was_assumed and \
                    vr.CONFIDENCE_RANK[existing["confidence"]] <= vr.CONFIDENCE_RANK[conf]:
                return
        elif len(self.findings) >= self.max_findings * 3:
            self.capped = True
            if assumed or not self.assumed_ids:
                return
            dropped = max(self.assumed_ids)  # a proven finding takes the place of an assumed one
            self.assumed_ids.remove(dropped)
            del self.findings[dropped]
        if assumed:
            self.assumed_ids.add(fid)
        else:
            self.assumed_ids.discard(fid)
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
        if f.inter:
            limitations.append("Flow crosses a function boundary through call summaries; "
                               "reachability of the call site is not evaluated.")
        if assumed:
            limitations.append(assumption_text(f.assumed))
        if o.conf != "high":
            limitations.append("Source recognised by accessor name only.")
        for s in sanitizers:
            if s["effect"] == "weak":
                limitations.append("%s only weakly neutralizes %s." % (s["name"], cls))
        info = vr.CLASS_INFO[cls]
        self.findings[fid] = {
            "id": fid,
            "rule": rule,
            "class": cls,
            "cwe": info["cwe"],
            "title": "%s: %s reaches %s" % (info["title"], o.label, sink.name),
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

    # ------------------------------------------------------------------- run
    def run(self):
        old_limit = sys.getrecursionlimit()
        sys.setrecursionlimit(max(old_limit, RECURSION_LIMIT))
        try:
            try:
                self.parse_all()
                self.analyze()
            except _Budget:
                self.truncated = True
                self.limit("Time budget exhausted; results are partial.")
                self.diag("", "time_budget_exceeded", "analysis stopped after %.0f seconds" % TIME_BUDGET_SECONDS)
        finally:
            sys.setrecursionlimit(old_limit)
        return self.result()

    def result(self):
        ordered = sorted(
            self.findings.values(),
            key=lambda f: (vr.SEVERITY_RANK[f["severity"]], vr.CONFIDENCE_RANK[f["confidence"]],
                           f["sink"]["path"], f["sink"]["span"]["start_byte"], f["id"]))
        truncated = self.truncated
        if self.capped or len(ordered) > self.max_findings:
            proven = [f for f in ordered if f["id"] not in self.assumed_ids]
            assumed = [f for f in ordered if f["id"] in self.assumed_ids]
            kept = {f["id"] for f in (proven + assumed)[:self.max_findings]}
            ordered = [f for f in ordered if f["id"] in kept]
            truncated = True
            self.limit("Finding list truncated at max_findings=%d." % self.max_findings)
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
                "property_flows": sum(1 for v in self.props.values() if v),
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
        self.closure_seen = closure_seen if closure_seen is not None else set()
        self.types = {}               # variable -> classes from `new`; None after any other write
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

    def report(self, sink, taint):
        eng = self.eng
        eng.sinks_seen.add((sink.path, sink.span[0], sink.cls))
        for f in taint:
            if neutralized(sink.cls, f.neut):
                continue
            if f.origin.param is not None:
                if self.summary is not None:
                    self.summary.add_hit(f.origin.param, Hit(sink, f.neut, f.weak, cap_steps(
                        f.steps + ((sink.path, sink.span, "reaches " + sink.label),)), f.sans, f.assumed))
            else:
                eng.emit(f, sink)

    def tick(self):
        eng = self.eng
        eng.tick += 1
        self.work += 1
        if not eng.tick & 1023 and time.monotonic() > eng.deadline:
            raise _Budget()
        if self.work > SCOPE_WORK_BUDGET:
            raise _ScopeBudget()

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
            return h(self, node, st)
        finally:
            eng.depth -= 1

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
        if not self.is_closure and self.summary is not None and t:
            self.summary.add_return(t_step(t, (self.path, span_of(node), "returned")))
        return None

    def ex_global(self, node, st):
        for c in node.named_children:
            if c.type == "variable_name":
                st.pop(self.vname(c), None)
                self.types[self.vname(c)] = None
        return st

    def ex_unset(self, node, st):
        for c in node.named_children:
            if c.type == "variable_name":
                st.pop(self.vname(c), None)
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
        then_in = dict(st)
        for v in pos:
            then_in.pop(v, None)
        outs = [self.ex(node.child_by_field_name("body"), then_in)]
        cur = dict(st)
        for v in neg:
            cur.pop(v, None)
        has_else = False
        for index, c in enumerate(node.children):
            if node.field_name_for_child(index) != "alternative":
                continue
            if c.type == "else_if_clause":
                cc = c.child_by_field_name("condition")
                self.ev(cc, cur)
                p2, n2 = self.guard_sets(cc)
                branch = dict(cur)
                for v in p2:
                    branch.pop(v, None)
                outs.append(self.ex(c.child_by_field_name("body"), branch))
                cur = dict(cur)
                for v in n2:
                    cur.pop(v, None)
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
                    outs.append(self.ex_seq(body, cs))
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
        t = self.ev(iterable, st)

        def run(state):
            if target.type == "pair":
                names = [x for x in target.named_children]
                for x in names:
                    self.assign(x, t, state)
            else:
                self.assign(target, t, state)
            return self.ex(body, state)
        return self.run_loop(st, run)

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
        catch_in = state_join(dict(st), after_try)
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
                var = other = None
                if left.type == "variable_name":
                    var, other = left, right
                elif right.type == "variable_name":
                    var, other = right, left
                if var is not None and self.lit(other) is not None or (
                        var is not None and other.type in ("integer", "float")):
                    name = frozenset({self.vname(var)})
                    return (name, frozenset()) if op in ("==", "===") else (frozenset(), name)
            return empty
        if ty == "function_call_expression":
            fn = node.child_by_field_name("function")
            if fn is None or fn.type not in ("name", "qualified_name"):
                return empty
            name = self.text(fn).lstrip("\\").lower()
            args = self.args_of(node.child_by_field_name("arguments"))
            if not args or args[0].node is None or args[0].node.type != "variable_name":
                return empty
            var = frozenset({self.vname(args[0].node)})
            if name in vr.GUARD_FUNCTIONS or name.startswith("ctype_"):
                return var, frozenset()
            if name == "filter_var" and len(args) > 1:
                const = self.const_name(args[1].node)
                if const in vr.GUARD_FILTERS:
                    return var, frozenset()
        return empty

    # -------------------------------------------------------------- assignment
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

    def assign(self, target, t, st, step_node=None):
        if target is None:
            return
        ty = target.type
        if ty == "variable_name":
            name = self.vname(target)
            self.types[name] = None
            if t:
                st[name] = t_step(t, (self.path, span_of(step_node or target), "assigned to $" + name))
            else:
                st.pop(name, None)
        elif ty == "list_literal":
            kids = target.children
            key_idx = {i - 1 for i, c in enumerate(kids) if c.type == "=>"}
            for i, c in enumerate(kids):
                if c.is_named and i not in key_idx and c.type != "comment":
                    self.assign(c, t, st, step_node)
        elif ty == "array_element_initializer":
            named = target.named_children
            if named:
                self.assign(named[-1], t, st, step_node)
        elif ty in ("by_ref", "parenthesized_expression"):
            self.assign(self.first_named(target), t, st, step_node)
        elif ty == "subscript_expression":
            base, dims = self.subscript_dims(target)
            if base is not None and base.type == "variable_name":
                name = self.vname(base)
                key = self.globals_key(name, dims)
                if key is not None:
                    step = t_step(t, (self.path, span_of(step_node or target), "stored into $" + key)) if t else ()
                    if len(dims) == 1:
                        if step:
                            st[key] = step
                        else:
                            st.pop(key, None)
                    elif step:
                        st[key] = t_join(st.get(key, ()), step)
                elif t:
                    st[name] = t_join(st.get(name, ()), t_step(
                        t, (self.path, span_of(step_node or target), "stored into $" + name)))
            elif base is not None and base.type in ("member_access_expression",
                                                    "nullsafe_member_access_expression"):
                self.assign_prop(base, t, st, step_node or target, False)
            elif base is not None and base.type == "scoped_property_access_expression":
                self.assign_prop(base, t, st, step_node or target, False)
        elif ty in ("member_access_expression", "nullsafe_member_access_expression",
                    "scoped_property_access_expression"):
            self.assign_prop(target, t, st, step_node or target, True)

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

    def store_prop(self, ck, prop, t, node):
        step = (self.path, span_of(node), "Stored in property " + self.prop_label(ck, prop))
        for f in t:
            f2 = f._replace(steps=cap_steps(f.steps + (step,)))
            if f.origin.param is not None:
                if self.summary is not None:
                    self.summary.add_prop_write(f.origin.param, ck, prop,
                                                RetVariant(f2.neut, f2.weak, f2.steps, f2.sans, f2.assumed))
            else:
                self.eng.add_prop_facts((ck, prop), (f2,))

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

    def ev_scoped_prop(self, node, st):
        ident = self.prop_ident(node)
        if ident is None:
            return ()
        key, ck, prop = ident
        if key in st:
            return st[key]
        return self.read_prop(node, ck, prop)

    def assign_prop(self, target, t, st, step_node, strong=False):
        ident = self.prop_ident(target)
        if ident is not None:
            key, ck, prop = ident
            if t:
                self.store_prop(ck, prop, t, step_node)
            local = t_step(t, (self.path, span_of(step_node), "stored into $" + key)) if t else ()
            if strong:
                st[key] = local
            elif t:
                st[key] = t_join(st.get(key, ()), local)
            return
        key = self.prop_key(target)
        if key and t:
            st[key] = t_join(st.get(key, ()), t_step(
                t, (self.path, span_of(step_node), "stored into $" + key)))

    # -------------------------------------------------------------- expressions
    def ev(self, node, st):
        if node is None:
            return ()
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
        if name in vr.SUPERGLOBAL_SOURCES:
            return self.source(node, "request_global", "$" + name)
        if name == "GLOBALS":
            return self.read_globals(None, st)
        return st.get(name, ())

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

    def globals_key(self, name, dims):
        """State key of `$GLOBALS['lit']...`; quotes keep it apart from variable names."""
        if name == "GLOBALS" and dims and dims[0] is not None:
            lit = self.lit(dims[0])
            if lit is not None:
                return "GLOBALS['%s']" % lit
        return None

    def read_globals(self, key, st):
        """Taint of one $GLOBALS key, or of every key when the key is not a literal."""
        out = st.get("GLOBALS", ())
        for k, v in st.items():
            if key is None and k.startswith("GLOBALS['") or k == key:
                out = t_join(out, v)
        return out

    def ev_subscript(self, node, st):
        n, dims = self.subscript_dims(node)
        if n is not None and n.type == "variable_name":
            name = self.vname(n)
            if name == "GLOBALS":
                for d in dims:
                    if d is not None and d.type not in ("string", "integer", "name", "encapsed_string"):
                        self.ev(d, st)
                return self.read_globals(self.globals_key(name, dims), st)
            if name in vr.SUPERGLOBAL_SOURCES or name == "_SERVER":
                keys = [self.lit(d) if d is not None else None for d in dims]
                if name == "_SERVER":
                    if keys and keys[0] is not None and vr.is_client_server_key(keys[0]):
                        return self.source(node, "request_global", self.text(node),
                                           neut=vr.SERVER_KEY_NEUTRALIZED.get(keys[0], NONE))
                    return ()
                upload = False
                if name == "_FILES":
                    if len(keys) >= 2 and keys[1] in vr.FILES_SERVER_KEYS:
                        return ()
                    upload = True
                for d in dims:
                    if d is not None and d.type not in ("string", "integer", "name"):
                        self.ev(d, st)
                return self.source(node, "request_global", self.text(node), upload=upload)
        base = self.ev(n, st)
        for d in dims:
            if d is not None and d.type not in ("string", "integer", "name", "encapsed_string"):
                self.ev(d, st)
        return base

    def ev_member_access(self, node, st):
        ident = self.prop_ident(node)
        if ident is not None:
            if ident[0] in st:
                return st[ident[0]]
            return self.read_prop(node, ident[1], ident[2])
        key = self.prop_key(node)
        if key is not None and key in st:
            return st[key]
        return self.ev(node.child_by_field_name("object"), st)

    def ev_assignment(self, node, st):
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        t = self.ev(right, st)
        created = self.new_class(right) if left is not None and left.type == "variable_name" else None
        known = self.types.get(self.vname(left), NONE) if created else None
        self.assign(left, t, st, node)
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
        t = self.ev(node.child_by_field_name("right"), st)
        op = self.op_of(node)
        if op in (".=", "??="):
            new = t_join(self.ev(left, st), t)
            self.assign(left, new, st, node)
            return new
        self.assign(left, (), st)
        return ()

    def ev_binary(self, node, st):
        chain = []
        n = node
        while n is not None and n.type == "binary_expression":
            chain.append((self.op_of(n), n.child_by_field_name("right")))
            n = n.child_by_field_name("left")
        acc = self.ev(n, st)
        sql_before = self.sql_text(n) or ""
        for op, right in reversed(chain):
            value = self.ev(right, st)
            if op == ".":
                value = mark_sql_position(value, sql_before)
                sql_before += self.sql_text(right) or ""
            else:
                sql_before = ""
            acc = t_join(acc, value) if op in KEEP_OPS else ()
        return acc

    def ev_conditional(self, node, st):
        cond = node.child_by_field_name("condition")
        body = node.child_by_field_name("body")
        alt = node.child_by_field_name("alternative")
        tc = self.ev(cond, st)
        pos, neg = self.guard_sets(cond)
        if pos or neg:
            then_st = dict(st)
            for v in pos:
                then_st.pop(v, None)
            else_st = dict(st)
            for v in neg:
                else_st.pop(v, None)
        else:
            then_st = else_st = st
        tb = self.ev(body, then_st) if body is not None else tc
        ta = self.ev(alt, else_st)
        return t_join(tb, ta)

    def ev_unary(self, node, st):
        self.ev(node.child_by_field_name("argument"), st)
        return ()

    def ev_update(self, node, st):
        arg = node.child_by_field_name("argument")
        if arg is not None and arg.type == "variable_name":
            st.pop(self.vname(arg), None)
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

    def ev_union(self, node, st):
        t = ()
        for c in node.named_children:
            if c.type != "comment":
                t = t_join(t, self.ev(c, st))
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

    def interpolated(self, node, st, sql_before=None):
        t = ()
        if sql_before is None:
            sql_before = []
        for c in node.named_children:
            ty = c.type
            if ty == "string_content":
                sql_before.append(self.text(c))
                continue
            if ty == "escape_sequence":
                sql_before.append(self.decode_double(self.text(c)))
                continue
            if ty in ("comment", "heredoc_start", "heredoc_end"):
                continue
            if ty == "heredoc_body":
                t = t_join(t, self.interpolated(c, st, sql_before))
            elif ty == "dynamic_variable_name":
                inner = self.first_named(c)
                if inner is not None and inner.type == "name":
                    t = t_join(t, st.get(self.text(inner), ()))
            else:
                t = t_join(t, mark_sql_position(self.ev(c, st), "".join(sql_before)))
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
        body = node.child_by_field_name("body")
        if body is None:
            return ()
        params = {n for n, _ in self.eng.params_of(self.data, node)}
        outer = set(params)
        cst = {}
        for c in node.named_children:
            if c.type == "anonymous_function_use_clause":
                for v in c.named_children:
                    if v.type == "by_ref":
                        v = self.first_named(v)
                    if v is not None and v.type == "variable_name":
                        name = self.vname(v)
                        outer.add(name)
                        if name in st:
                            cst[name] = st[name]
        for k, v in st.items():
            if k.startswith("this->"):
                cst[k] = v
        for p in params:
            cst.pop(p, None)
        self.run_child(node, cst, outer, lambda child, state: child.ex_seq(body.children, state))
        return ()

    def ev_arrow(self, node, st):
        body = node.child_by_field_name("body")
        if body is None:
            return ()
        cst = dict(st)
        params = {n for n, _ in self.eng.params_of(self.data, node)}
        for p in params:
            cst.pop(p, None)
        self.run_child(node, cst, params, lambda child, state: child.ev(body, state))
        return ()

    def run_child(self, node, cst, outer, fn):
        """Evaluate a closure body; ``outer`` names the variables whose value comes from outside it."""
        signature = (node.start_byte, tuple(sorted((k, tuple(sorted(map(repr, fact_sigs(v)))))
                                                   for k, v in cst.items())))
        if signature in self.closure_seen:
            return
        self.closure_seen.add(signature)
        info = {"path": self.path, "name": "{closure}", "kind": "closure",
                "span": span_dict(span_of(node))}
        child = Scope(self.eng, self.path, self.data, self.ns, self.imports, self.class_key, info,
                      self.owner, self.summary, True, self.closure_seen)
        child.loop_depth = self.loop_depth
        child.types = dict.fromkeys(outer)
        try:
            fn(child, cst)
        except _ScopeBudget:
            self.eng.scope_budget(self.path, "{closure}")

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
        return [self.ev(a.node, st) for a in args]

    def ev_function_call(self, node, st):
        fn = node.child_by_field_name("function")
        args = self.args_of(node.child_by_field_name("arguments"))
        ats = self.ev_args(args, st)
        if fn is None:
            return ()
        if fn.type in ("name", "qualified_name", "relative_name"):
            return self.call_named(node, self.text(fn), args, ats, st)
        ft = self.ev(fn, st)
        if ft:
            self.report(self.mk_sink("code_injection", "dynamic_call", node, None,
                                     "dynamic function call", "medium",
                                     notes=("The called function name is attacker-influenced.",)), ft)
        return ()

    def call_named(self, node, raw, args, ats, st):
        low = raw.lower().strip()
        name = None
        if "\\" not in low:
            name = low
        elif low.startswith("\\") and "\\" not in low[1:]:
            name = low[1:]
        if name is not None:
            result = self.catalog(name, node, args, ats, st)
            if result is not None:
                return result[0]
        decls = self.eng.function_candidates(raw, self.ns, self.imports)
        if len(decls) == 1:
            return self.call_project(decls[0], node, args, ats)
        if decls:
            return self.fork(decls, node, args, ats)
        self.eng.unknown.add((self.path, node.start_byte))
        return ()

    def catalog(self, name, node, args, ats, st):
        """Evaluate catalog behaviour; returns (taint,) or None when the name is unknown."""
        n = len(args)
        handled = False
        if name in vr.HEADER_SOURCE_FUNCTIONS:
            return (self.source(node, "header_function", self.text(node)),)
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
                    self.report(self.mk_sink(kind, name, node, i, "%s() argument %d" % (name, i + 1),
                                             conf, None, notes), ats[i])
            if n and name == "file_get_contents":
                # An attacker-chosen scheme or host also controls the returned content.
                lead = self.lead_operand(args[0].node)
                if lead is not None and lead.type in (
                        "variable_name", "subscript_expression", "member_access_expression"):
                    return (self.ev(lead, st),)
        if name in ("print_r", "var_export"):
            if n >= 2 and args[1].node is not None and args[1].node.type == "boolean" \
                    and self.text(args[1].node).lower() == "true":
                return (ats[0],)
            if n:
                self.report(self.mk_sink("xss", name, node, 0, "%s() argument 1" % name), ats[0])
            return ((),)
        if name == "preg_replace":
            pattern = self.lit(args[0].node) if n else None
            if pattern and self.has_e_modifier(pattern):
                for i in (1, 2):
                    if i < n:
                        self.report(self.mk_sink("code_injection", "preg_replace", node, i,
                                                 "preg_replace() argument %d with /e modifier" % (i + 1)), ats[i])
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
            return (ats[0],)
        san = vr.sanitizer_for(name)
        if san is not None:
            t = ()
            for x in ats:
                t = t_join(t, x)
            return (t_sanitize(t, name, self.path, span_of(node), san[0], san[1]),)
        if name == "array_map" and n >= 2:
            decl = self.callable_decl(args[0].node)
            summ = self.eng.summaries.get(decl.id) if decl is not None else None
            if summ is not None:
                self.eng.resolved.add((self.path, node.start_byte))
                if self.owner is not None:
                    self.eng.deps.setdefault(decl.id, set()).add(self.owner.id)
                taint = ()
                for x in ats[1:]:
                    taint = t_join(taint, x)
                if not taint:
                    return ((),)
                return (self.apply_summary(decl, summ, node, {0: [(1, taint)]}),)
        if name in vr.PASSTHROUGH:
            spec = vr.PASSTHROUGH[name]
            t = ()
            for i, x in enumerate(ats):
                if spec is None or (isinstance(spec[0], str) and i >= spec[1]) or \
                        (not isinstance(spec[0], str) and i in spec):
                    t = t_join(t, x)
            return (t,)
        if name in vr.OUT_PARAMS:
            tgt, srcp = vr.OUT_PARAMS[name]
            if n > max(tgt, srcp) and args[tgt].node is not None:
                self.assign(args[tgt].node, ats[srcp], st, node)
            return ((),)
        if name in vr.ARRAY_APPEND and n >= 2 and args[0].node is not None:
            extra = ()
            for x in ats[1:]:
                extra = t_join(extra, x)
            self.assign(args[0].node, extra, st, node)
            return ((),)
        if handled:
            return ((),)
        return None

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

    # ---------------------------------------------------------- project calls
    def fork(self, decls, node, args, ats):
        """Follow every candidate of an ambiguous call and mark the results as assumed."""
        eng = self.eng
        site = (self.path, node.start_byte)
        if len(decls) > MAX_CANDIDATES:
            eng.over_cap.add(site)
            eng.unknown.add(site)
            return ()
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
        summ = eng.summaries.get(decl.id)
        if summ is None or summ.empty():
            return ()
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
                ptaint.setdefault(p, []).append((ai, ats[ai]))
        return self.apply_summary(decl, summ, node, ptaint, assumed)

    def callable_decl(self, node):
        """Resolve array($this, 'name') / 'function_name' callables to project code."""
        if node is None:
            return None
        if node.type == "string":
            literal = self.lit(node)
            decls = self.eng.function_candidates(literal, self.ns, self.imports) if literal else []
            if len(decls) > 1:
                self.eng.ambiguous.add((self.path, node.start_byte))
            return decls[0] if len(decls) == 1 else None
        if node.type != "array_creation_expression":
            return None
        items = [c for c in node.named_children if c.type == "array_element_initializer"]
        if len(items) != 2:
            return None
        first = items[0].named_children[-1] if items[0].named_children else None
        second = items[1].named_children[-1] if items[1].named_children else None
        method = self.lit(second)
        if first is None or not method:
            return None
        key = None
        if first.type == "variable_name" and self.vname(first) == "this":
            key = self.class_key
        elif first.type == "string" and self.lit(first):
            key = self.eng.class_key(self.lit(first), self.ns, self.imports)
        elif first.type == "class_constant_access_expression":
            parts = first.named_children
            if parts and self.text(parts[-1]).lower() == "class":
                word = self.text(parts[0]).lower()
                key = self.class_key if word in ("self", "static") else self.eng.class_key(
                    self.text(parts[0]), self.ns, self.imports)
        return self.eng.find_method(key, method.lower()) if key else None

    def apply_summary(self, decl, summ, node, ptaint, assumed=NONE):
        """Apply the callee summary; ``assumed`` marks every result when the target is a guess."""
        eng = self.eng
        call_span = span_of(node)
        result = ()
        for p, entries in ptaint.items():
            hits = summ.hits.get(p, {}).values()
            variants = summ.ret_params.get(p, {}).values()
            for ai, taint in entries:
                call_step = (self.path, call_span, "argument %d passed to %s()" % (ai + 1, decl.display))
                for f in taint:
                    base = f.assumed | assumed
                    for h in hits:
                        if neutralized(h.sink.cls, f.neut | h.neut):
                            continue
                        merged = Fact(f.origin, cap_steps(f.steps + (call_step,) + h.steps[:-1]),
                                      f.neut | h.neut, f.weak | h.weak,
                                      (f.sans + h.sans)[:MAX_SANITIZERS], True, base | h.assumed)
                        self.report(h.sink, (merged,))
                    for (pc, pname, _, _), pv in summ.prop_writes.get(p, {}).items():
                        pneut = f.neut | pv.neut
                        if pneut >= ALL:
                            continue
                        nf = Fact(f.origin, cap_steps(f.steps + (call_step,) + pv.steps), pneut,
                                  f.weak | pv.weak, (f.sans + pv.sans)[:MAX_SANITIZERS], True,
                                  base | pv.assumed)
                        if nf.origin.param is not None:
                            if self.summary is not None:
                                self.summary.add_prop_write(
                                    nf.origin.param, pc, pname,
                                    RetVariant(nf.neut, nf.weak, nf.steps, nf.sans, nf.assumed))
                        else:
                            eng.add_prop_facts((pc, pname), (nf,))
                    for v in variants:
                        neut = f.neut | v.neut
                        if neut >= ALL:
                            continue
                        result = t_join(result, (Fact(
                            f.origin, cap_steps(f.steps + (call_step,)), neut, f.weak | v.weak,
                            (f.sans + v.sans)[:MAX_SANITIZERS], True, base | v.assumed),))
        for f in summ.ret_sources.values():
            step = (self.path, call_span, "returned by %s()" % decl.display)
            result = t_join(result, (f._replace(steps=cap_steps(f.steps + (step,)), inter=True,
                                                assumed=f.assumed | assumed),))
        return result

    def ev_member_call(self, node, st):
        obj = node.child_by_field_name("object")
        nm = node.child_by_field_name("name")
        args = self.args_of(node.child_by_field_name("arguments"))
        self.ev(obj, st)
        ats = self.ev_args(args, st)
        if nm is None or nm.type != "name":
            return ()
        mname = self.text(nm).lower()
        n = len(args)
        if mname in vr.WP_REQUEST_METHODS:
            return self.source(node, "wp_request_param", self.text(node), "medium")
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
                fmt = tuple(f._replace(neut=f.neut | {"sqli"}) for f in (ats[0] if ats else ()))
                return t_join(fmt, rest)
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
            return self.unknown_method(node)
        return self.call_receiver(obj, mname, node, args, ats)

    def unknown_method(self, node):
        self.eng.unresolved_methods += 1
        self.eng.unknown.add((self.path, node.start_byte))
        return ()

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
            return self.fork(decls, node, args, ats) if decls else self.unknown_method(node)
        found = {decl.id: decl for decl in (self.eng.find_method(key, mname) for key in classes)
                 if decl is not None}
        if not found:
            return self.unknown_method(node)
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
        if scope.type not in ("name", "qualified_name", "relative_scope", "relative_name"):
            return self.call_receiver(scope, mname, node, args, ats)
        class_key = None
        if scope.type == "relative_scope":
            word = self.text(scope).lower()
            if word in ("self", "static"):
                class_key = self.class_key
            elif word == "parent":
                info = self.eng.classes.get(self.class_key)
                class_key = info.parent if info is not None else None
        elif scope.type in ("name", "qualified_name"):
            class_key = self.eng.class_key(self.text(scope), self.ns, self.imports)
        decl = self.eng.find_method(class_key, mname) if class_key else None
        if decl is not None:
            return self.call_project(decl, node, args, ats)
        return self.unknown_method(node)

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


def fact_sigs(t):
    return [fact_key(f)[:4] + mark_sig(f) for f in t]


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
    "array_creation_expression": Scope.ev_union,
    "array_element_initializer": Scope.ev_union,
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
    "arrow_function": Scope.ev_arrow,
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


def scan_project(sources, *, max_findings=2000):
    """Scan (path, bytes) PHP sources and return the taint report."""
    return Engine(list(sources), max_findings).run()
