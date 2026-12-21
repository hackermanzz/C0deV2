"""Worker projection of exact PHP occurrences for source navigation."""

from collections import defaultdict, deque

from codevisor.analysis.input_inventory import _argument, _control, _values, call_result
from codevisor.analysis.php_symbols import CALL_TYPES, DECLARATION_TYPES, php_fold


MAX_OCCURRENCES = 100_000
MAX_LINKS = 250_000
MAX_STEPS = 48
MAX_CALL_DEPTH = 6
MAX_FILES = 12
COPY = "Right-hand expression assigned to this local"
READ = "Same local name before another assignment"
PHP_CONTROLS = {
    "filter_input", "filter_input_array", "filter_var", "filter_var_array",
    "htmlspecialchars", "htmlentities", "rawurlencode", "urlencode", "ctype_digit", "is_numeric",
}
ORIGINS = {"builtin": "PHP built-in", "custom": "Project wrapper", "framework": "Framework name",
           "unknown": "Unresolved origin"}


def _variable(node):
    while node and node.type == "subscript_expression":
        node = node.named_child(0)
    return node if node and node.type == "variable_name" else None


def _arguments(call):
    args = call.child_by_field_name("arguments")
    if not args:
        return None
    result = []
    for arg in _values(args):
        value = next(_values(arg), None)
        if (arg.type != "argument" or arg.child_by_field_name("name") or not value
                or value.type == "variadic_unpacking"):
            return None
        result.append(value)
    return result


def _walk(root):
    """Skip nested declarations. Evaluate the right side before a plain local write."""
    pending = [root]
    while pending:
        node = pending.pop()
        if node != root and node.type in DECLARATION_TYPES:
            continue
        yield node
        if node.type == "assignment_expression":
            pending.extend([node.child_by_field_name("left"), node.child_by_field_name("right")])
        elif node.type != "comment":
            pending.extend(reversed(node.named_children))


class ReferenceBuilder:
    def __init__(self, model):
        self.by_path = defaultdict(dict)
        keys = {}
        for scope in model["scopes"]:
            keys[scope["key"]] = scope
            if scope["span"]:
                self.by_path[scope["path"]][scope["kind"], scope["span"]["start_byte"]] = scope
        self.targets = {}
        self.sites = {}
        self.instances = defaultdict(list)
        self.receivers = {}
        self.class_counts = defaultdict(int)
        self.known_arguments = []
        self.call_results = {}
        self.named_controls = {}
        self.shadowed = set()
        for call in model["calls"]:
            key = keys[call["caller_key"]]["path"], call["span"]["start_byte"]
            self.sites[key] = call
            if call["status"] == "resolved" and len(call["targets"]) == 1:
                self.targets[key] = keys[call["targets"][0]]["id"]
            if call["status"] != "unresolved" or "No uploaded declaration" not in call["reason"]:
                self.shadowed.add(key)
        self.rows = {}
        self.edges = []
        self.params = {}
        self.returns = defaultdict(list)
        self.calls = []
        self.wrappers = {}
        self.limited = False

    def scan(self, path, root):
        scopes = self.by_path[path]
        global_names = not any(n.type in {"namespace_definition", "namespace_use_declaration"}
                               for n in root.named_children)
        if global_names:
            for node in root.named_children:
                if node.type == "class_declaration":
                    self.class_counts[php_fold(node.child_by_field_name("name").text.decode("utf-8", "replace"))] += 1
        pending = [root]
        while pending:
            node = pending.pop()
            kind = "file" if node == root else DECLARATION_TYPES.get(node.type)
            if kind:
                scope = scopes.get((kind, 0 if node == root else node.start_byte))
                if scope and not self.limited:
                    if (global_names and kind == "method" and node.parent.parent.parent == root
                            and not any(n.type == "static_modifier" or
                                        (n.type == "visibility_modifier" and n.text.lower() != b"public")
                                        for n in node.named_children)):
                        self.instances[php_fold(scope["name"])].append(scope["id"])
                    self._scope(path, scope, node, global_names)
            pending.extend(reversed(node.named_children))

    def _scope(self, path, scope, root, global_names):
        sid = scope["id"]
        ids, definitions = {}, {}
        params = root.child_by_field_name("parameters")
        parameters = list(_values(params)) if params else []
        simple = (not scope.get("reference_bindings") and all(
            p.type == "simple_parameter" and p.child_by_field_name("name") for p in parameters))
        body = root.child_by_field_name("body") or root
        statements = list(_values(body))
        if simple and len(parameters) == 1 and len(statements) == 1 and statements[0].type == "return_statement":
            value = next(_values(statements[0]), None)
            control = _control(value)
            arg = _argument(value) if control else None
            if (arg and arg.type == "variable_name" and arg.text == parameters[0].child_by_field_name("name").text
                    and control["kind"] in {"validation", "sanitization", "encoding"}
                    and (path, value.start_byte) not in self.shadowed):
                self.wrappers[sid] = dict(name=scope["name"], path=path, kind=control["kind"],
                                          line=control["span"]["start_line"], inner=control["name"])
        calls, assignments, returns = [], [], []
        constructed = {}
        # Only connect reads in the same straight-line sequence. Branches break that sequence.
        for statement in [*parameters, *statements]:
            if statement.type in DECLARATION_TYPES or statement.type in {"class_declaration", "interface_declaration"}:
                continue
            supported = simple and statement.type in {
                "simple_parameter", "expression_statement", "return_statement", "echo_statement",
            }
            nodes = list(_walk(statement))
            if any(n.type in {"reference_assignment_expression", "augmented_assignment_expression",
                              "update_expression", "conditional_expression", "by_ref", "dynamic_variable_name"}
                   or n.type == "assignment_expression" and n.child_by_field_name("left").type != "variable_name"
                   for n in nodes):
                supported = False
            if not supported and statement.type != "php_tag":
                definitions.clear()
                constructed.clear()
            for node in nodes:
                if node.type != "variable_name":
                    continue
                if len(self.rows) >= MAX_OCCURRENCES:
                    self.limited = True
                    return
                ident = len(self.rows) + 1
                ids[node.start_byte] = ident
                name = node.text.decode("utf-8", "replace")
                parent = node.parent
                write = parent.type == "assignment_expression" and parent.child_by_field_name("left") == node
                param = parent.type == "simple_parameter" and parent.child_by_field_name("name") == node
                role = "Parameter" if param else "Assignment" if write else "Read"
                issue = "" if supported else "Control flow, reference binding or statement shape needs manual inspection."
                self.rows[ident] = [ident, sid, node.start_byte, node.end_byte, node.start_point.row + 1, name, role, issue]
                if not supported:
                    continue
                if param or write:
                    definitions[name] = ident
                    constructed.pop(name, None)
                    if global_names and write:
                        right = parent.child_by_field_name("right")
                        if right.type == "object_creation_expression" and right.named_child(0).type == "name":
                            constructed[name] = right.named_child(0).text.decode("utf-8", "replace")
                elif name in definitions:
                    self.edges.append((definitions[name], ident, READ, 0))
                    if (name in constructed and parent.type == "member_call_expression"
                            and parent.child_by_field_name("object") == node
                            and parent.child_by_field_name("name").type == "name"):
                        method = parent.child_by_field_name("name").text.decode("utf-8", "replace")
                        self.receivers[path, parent.start_byte] = php_fold(f"{constructed[name]}::{method}")
            if not supported:
                continue
            for node in nodes:
                if node.type in CALL_TYPES:
                    calls.append(node)
                elif node.type == "assignment_expression":
                    assignments.append(node)
                elif node.type == "return_statement":
                    returns.append(node)
                    definitions.clear()
                    constructed.clear()

        def occurrence(node):
            variable = _variable(node)
            return ids.get(variable.start_byte) if variable else None

        if simple:
            self.params[sid] = [occurrence(p.child_by_field_name("name")) for p in parameters]
        results = {}
        for assignment in assignments:
            left = assignment.child_by_field_name("left")
            if left.type != "variable_name":
                continue
            dest = occurrence(left)
            right = assignment.child_by_field_name("right")
            if right.type in CALL_TYPES:
                results[right.start_byte] = dest
            elif source := occurrence(right):
                self.edges.append((source, dest, COPY, 0))
        for statement in returns:
            value = next(_values(statement), None)
            source = occurrence(value)
            if not source and _control(value) and (path, value.start_byte) not in self.shadowed:
                source = occurrence(_argument(value))
            if source:
                self.rows[source][6] = "Return expression"
                self.returns[sid].append(source)
        for call in calls:
            args = _arguments(call)
            target = self.targets.get((path, call.start_byte))
            result = results.get(call.start_byte)
            control = _control(call)
            if args is not None and (target or (path, call.start_byte) in self.receivers):
                key = path, call.start_byte
                if control:
                    self.named_controls[key] = control["name"].lower().lstrip("\\")
                self.call_results[key] = control["result"] if control else call_result(call)
                self.calls.append((path, call.start_byte, sid, target, [occurrence(arg) for arg in args], result))
            elif args and control and (path, call.start_byte) not in self.shadowed:
                arg = occurrence(args[0])
                if arg and not control["name"].lower().lstrip("\\").startswith("filter_input"):
                    self.known_arguments.append((path, call.start_byte, arg))
                    if result:
                        self.edges.append((arg, result, "Assigned result of the displayed function call", 0))
            else:
                for node in _walk(call.child_by_field_name("arguments") or call):
                    if node.type == "variable_name" and (ident := occurrence(node)):
                        self.rows[ident][7] = "No unique supported positional call target."

    def catalog(self, inventory, sources, maximum):
        controls = inventory["controls"]
        digests = {source["path"]: source["sha256"] for source in sources}
        for i, (path, offset, sid, target, args, result) in enumerate(self.calls):
            if not target:
                receiver = self.receivers[path, offset]
                choices = self.instances[receiver]
                if len(choices) == 1 and self.class_counts[receiver.partition("::")[0]] == 1:
                    self.calls[i] = path, offset, sid, choices[0], args, result
        for item in controls["items"]:
            key = item["path"], item["span"]["start_byte"]
            name = item["name"].lower().lstrip("\\")
            item["origin"] = "builtin" if name in PHP_CONTROLS else "framework"
            if key in self.shadowed:
                item.update(origin="unknown", kind="unknown_filter")

        by_site = {(c["path"], c["span"]["start_byte"]): c for c in controls["items"]}
        # Version 8 allocated a second ID for a wrapper already counted by short name.
        # Keep that sequence for later links, even if the duplicate no longer needs a row.
        ordinal = controls["total"]
        for path, offset, _, target, args, _ in self.calls:
            wrapper = self.wrappers.get(target)
            key = path, offset
            if not wrapper or len(args) != 1 or key not in self.sites:
                continue
            ordinal += 1
            controls["counts"][php_fold(wrapper["name"])] += 1
            if key in self.named_controls:
                # Counts include sites beyond the link cap. Replace their name match too.
                name = self.named_controls[key]
                controls["counts"][name] -= 1
                if not controls["counts"][name]:
                    del controls["counts"][name]
                item = by_site.get(key)
                if item is None:
                    continue
                if ordinal <= maximum:
                    item["previous_id"] = ordinal
            else:
                controls["total"] += 1
                if len(controls["items"]) >= maximum:
                    continue
                site = self.sites[key]
                item = dict(id=ordinal, path=path, sha256=digests[path], span=site["span"],
                            name=site["spelling"], result=self.call_results[key])
                controls["items"].append(item)
                by_site[key] = item
            item.update(kind=wrapper["kind"], origin="custom", declaration=target, wrapper=wrapper)

        inputs = {(m["path"], m["span"]["start_byte"]): m for m in inventory["items"]}
        for marker in inputs.values():
            handling = marker["handling"]
            if "span" in handling:
                item = by_site.get((marker["path"], handling["span"]["start_byte"]))
                if item:
                    handling.update(control=item["id"], origin=item["origin"], kind=item["kind"], result=item["result"])
                elif (marker["path"], handling["span"]["start_byte"]) in self.shadowed:
                    marker["handling"] = {"kind": "unknown_filter"}

        # Bind only exact input occurrences and simple local copies to recorded calls.
        bindings = {}
        for scope_map in self.by_path.values():
            for scope in scope_map.values():
                bindings[scope["id"]] = scope["path"]
        values = {i: inputs[bindings[row[1]], row[2]] for i, row in self.rows.items()
                  if (bindings[row[1]], row[2]) in inputs}
        for src, dest, why, _ in sorted(self.edges, key=lambda edge: edge[1]):
            if src in values and why in {COPY, READ}:
                values[dest] = values[src]
        candidates = [(path, offset, args[0]) for path, offset, _, _, args, _ in self.calls if len(args) == 1]
        for path, offset, arg in self.known_arguments + candidates:
            item = by_site.get((path, offset))
            if item and arg:
                item["argument_start"] = self.rows[arg][2]
            marker = values.get(arg)
            if item and marker and marker["handling"]["kind"] == "unseen":
                marker["handling"] = dict(control=item["id"], origin=item["origin"], kind=item["kind"],
                                          name=item["name"], span=item["span"], result=item["result"],
                                          relation="local reference passed to a recorded call")

    def write(self, db):
        db.executescript("""
            CREATE TABLE variables (id INTEGER PRIMARY KEY, scope_id INTEGER, start INTEGER, end INTEGER,
                line INTEGER, name TEXT, role TEXT, issue TEXT);
            CREATE INDEX variables_scope ON variables(scope_id, line);
            CREATE TABLE reference_links (src INTEGER, dest INTEGER, reason TEXT, frame INTEGER);
            CREATE INDEX reference_links_src ON reference_links(src);
        """)
        for frame, (path, offset, _, target, args, result) in enumerate(self.calls, 1):
            if len(self.edges) + len(args) + len(self.returns[target]) > MAX_LINKS:
                self.limited = True
                break
            params = self.params.get(target)
            if params is None or len(args) != len(params):
                for arg in filter(None, args):
                    self.rows[arg][7] = "Method, parameter count or binding could not be verified."
                continue
            for position, (arg, param) in enumerate(zip(args, params), 1):
                if arg and param:
                    why = f"Argument {position} maps to this declared parameter"
                    if (path, offset) in self.receivers:
                        why += " via a local new expression and a unique public method"
                    self.edges.append((arg, param, why, frame))
            if result:
                for returned in self.returns[target]:
                    self.edges.append((returned, result, "Return expression at the corresponding call site", -frame))
        db.executemany("INSERT INTO variables VALUES (?,?,?,?,?,?,?,?)", self.rows.values())
        db.executemany("INSERT INTO reference_links VALUES (?,?,?,?)", self.edges)
        db.execute("INSERT INTO meta VALUES ('variable_limit',?)", (str(int(self.limited)),))


def variable_anchor(db, ident):
    row = db.execute("""SELECT v.scope_id,s.path,s.name,f.sha256,v.start,v.end,v.line,v.name,v.role,v.issue
        FROM variables v JOIN scopes s ON s.id=v.scope_id JOIN files f ON s.path=f.path WHERE v.id=?""", (ident,)).fetchone()
    if row:
        return dict(id=ident, scope_id=row[0], path=row[1], scope_name=row[2], sha256=row[3],
                    span=dict(start_byte=row[4], end_byte=row[5], start_line=row[6], end_line=row[6]),
                    name=row[7], role=row[8], issue=row[9])


def reference_graph(db, root, read):
    """Expand a bounded tree of references, keeping sibling calls' return positions distinct."""
    pending = deque([(root, (), None, "Selected occurrence", 0)])
    seen, files, steps = set(), {}, []
    limited = False
    while pending and len(steps) < MAX_STEPS:
        node, stack, parent, reason, depth = pending.popleft()
        if (node, stack) in seen:
            continue
        seen.add((node, stack))
        anchor = variable_anchor(db, node)
        path, span = anchor["path"], anchor["span"]
        if path not in files:
            if len(files) == MAX_FILES:
                limited = True
                break
            files[path] = read(path, anchor["sha256"])
        data = files[path]
        start, end = span["start_byte"], span["end_byte"]
        left = data.rfind(b"\n", max(0, start - 140), start) + 1
        right = data.find(b"\n", end, end + 180)
        steps.append(dict(anchor, parent=parent, reason=reason, depth=depth, number=len(steps)+1, children=[],
                          prefix=data[max(left, start-140):start].decode("utf-8", "replace").lstrip(),
                          suffix=data[end:right if right >= 0 else end+180].decode("utf-8", "replace").rstrip()))
        if parent:
            steps[parent-1]["children"].append(steps[-1])
        for dest, why, frame in db.execute("""
                SELECT dest,reason,frame FROM reference_links WHERE src=? AND (?=0 OR frame>=0 OR frame=?)
                ORDER BY rowid LIMIT ?""", (node, len(stack), -stack[-1] if stack else 0, MAX_STEPS+1)):
            following = stack
            if frame > 0:
                if frame in stack or len(stack) >= MAX_CALL_DEPTH:
                    limited = True
                    continue
                following = (*stack, frame)
            if frame < 0:
                following = stack[:-1]
                if not stack:
                    why = "Possible caller of this return expression"
            if len(pending) >= MAX_STEPS:
                limited = True
                break
            pending.append((dest, following, len(steps), why, depth+1))
    return {"steps": steps, "limited": limited or bool(pending)}
