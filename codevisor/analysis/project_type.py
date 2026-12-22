"""Detect how an uploaded application starts: WordPress plugin, standalone PHP application or unsupported.

Pure static analysis over the archive members. Nothing is executed. Every value comes from an untrusted
archive; reason and evidence texts never contain a database password.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass

from tree_sitter import Parser

from codevisor.analysis.entry_points import REQUEST_READ, _File, _Project, _script_entry
from codevisor.analysis.hook_values import Evaluator, Frame, Unknown
from codevisor.analysis.php_symbols import PHP
from codevisor.sandbox.confirm_plugin import HEADER_BYTES, parse_headers
from codevisor.sandbox.confirm_protocol import PHP_CHOICES, URL_PATH, database_problem

# Third-party code by folder name. `lib`, `libs` and `includes` often hold the application's own configuration.
LIBRARY_FOLDERS = frozenset({
    "vendor", "node_modules", "bower_components", "plugins", "third_party", "thirdparty", "third-party",
    "libraries", "ckeditor", "ckfinder", "fckeditor", "kcfinder", "tinymce", "tiny_mce", "phpmailer", "tcpdf",
    "fpdf", "dompdf", "mpdf", "phpexcel", "phpspreadsheet"})
PUBLIC_FOLDERS = frozenset({"public", "public_html", "web", "www", "htdocs", "webroot"})
WORDPRESS_FUNCTIONS = frozenset({
    "add_action", "add_filter", "add_shortcode", "add_menu_page", "register_activation_hook",
    "register_deactivation_hook", "register_rest_route", "wp_enqueue_script", "wp_enqueue_style"})
API_PREFIXES = (("mysqli_", "mysqli"), ("mysql_", "mysql"), ("pg_", "pgsql"), ("sqlite_", "sqlite"),
                ("sqlsrv_", "sqlsrv"), ("mssql_", "sqlsrv"), ("oci_", "oracle"))
API_CLASSES = {"mysqli": "mysqli", "sqlite3": "sqlite"}
PDO_DRIVERS = {"mysql": "pdo_mysql", "pgsql": "pgsql", "sqlite": "sqlite", "sqlsrv": "sqlsrv",
               "dblib": "sqlsrv", "oci": "oracle"}
SUPPORTED_APIS = ("mysqli", "pdo_mysql")
UNSUPPORTED_APIS = {
    "mysql": "The application uses the old mysql_* functions. They need PHP 5.6, which the sandbox does not have.",
    "pgsql": "The application uses PostgreSQL. The sandbox has only MariaDB.",
    "sqlite": "The application uses SQLite. The sandbox has only MariaDB.",
    "sqlsrv": "The application uses SQL Server. The sandbox has only MariaDB.",
    "oracle": "The application uses Oracle. The sandbox has only MariaDB."}
# Argument position of each connection setting. `dsn` is the PDO data source.
CONNECT_CALLS = {
    "mysqli_connect": ("host", "user", "password", "name", "port"),
    "mysqli_real_connect": (None, "host", "user", "password", "name", "port"),
    "mysqli_select_db": (None, "name"),
    "mysql_connect": ("host", "user", "password"),
    "mysql_select_db": ("name",)}
CONNECT_METHODS = {"real_connect": ("host", "user", "password", "name", "port"), "select_db": ("name",)}
CONNECT_CLASSES = {"mysqli": ("host", "user", "password", "name", "port"), "pdo": ("dsn", "user", "password")}
FIELDS = ("host", "port", "user", "password", "name")
CALL_NODES = ("function_call_expression", "member_call_expression", "object_creation_expression")

SHIM = re.compile(rb"function\s+&?\s*(?:(?:mysqli?|pg|sqlite|sqlsrv|mssql|oci)_\w+|"
                  + "|".join(sorted(WORDPRESS_FUNCTIONS)).encode() + rb")\s*\(", re.I)
# An unclosed comment or string runs to the end of the text, so a hostile file cannot make the search quadratic.
SQL_COMMENT_OR_STRING = re.compile(
    r"(`[^`]*`)|--(?=\s)[^\n]*|#[^\n]*|/\*.*?(?:\*/|\Z)"
    r"|'[^'\\]*(?:(?:\\.|\\\Z|'')[^'\\]*)*(?:'|\Z)"
    r"|\"[^\"\\]*(?:(?:\\.|\\\Z|\"\")[^\"\\]*)*(?:\"|\Z)", re.S)
CREATE_TABLE = re.compile(
    r"\bCREATE\s+(?:OR\s+REPLACE\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?:(?:`[^`]+`|[\w$]+)\s*\.\s*)?(`[^`]+`|[\w$]+)", re.I)
WORD = re.compile(r"[A-Za-z0-9_$]+")


def in_library(path: str) -> bool:
    """True when a folder of the path holds third-party code."""
    return any(part.lower() in LIBRARY_FOLDERS for part in path.split("/"))


def default_sql_mode(server: str | None) -> str | None:
    """The sql_mode a database server of this version has by default, or None when the version is unknown."""
    text = (server or "").removeprefix("5.5.5-")  # MariaDB 10 and later add this prefix for old clients
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not match:
        return None
    version = (int(match[1]), int(match[2]), int(match[3] or 0))
    if "mariadb" in text.lower() or version[0] >= 10:
        if version >= (10, 2, 4):
            return "STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION"
        return "NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION" if version >= (10, 1, 0) else ""
    strict = "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,"
    if version >= (8, 0, 0):
        return strict + "NO_ENGINE_SUBSTITUTION"
    if version >= (5, 7, 0):
        return strict + "NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION"
    return "NO_ENGINE_SUBSTITUTION" if version >= (5, 6, 0) else ""


def nearest_php(version: str | None) -> str | None:
    """The PHP choice nearest to a version such as "8.2.12", or None when there is no version."""
    match = re.match(r"\s*(\d+)\.(\d+)", version or "")
    if not match:
        return None
    wanted = int(match[1]) * 10 + int(match[2])
    return min(PHP_CHOICES, key=lambda choice: abs(int(choice.replace(".", "")) - wanted))


def detect_project(members: dict, name: str, standalone: bool = False) -> dict:
    """Type of an upload and, for a standalone application, the facts needed to start it.

    ``members`` maps archive paths to bytes, or to None for a file that was not read. With ``standalone``
    the owner chose "Standalone app", so the application facts are always filled.
    """
    members = {path: data for path, data in members.items()
               if not path.startswith("__MACOSX/") and not posixpath.basename(path).startswith("._")}
    plugins = _plugin_roots(members)
    site = _wordpress_site(members)
    theme = None if plugins else _theme(members)
    early = None
    if site:
        early = _result("unsupported", "The upload is a full WordPress site. Upload one plugin.", [site])
    elif len(plugins) == 1:
        path, headers = plugins[0]
        early = _result("wordpress_plugin", "The upload has one plugin header.",
                        [_evidence(path, None, "Plugin Name header")],
                        plugin={"name": headers["name"], "version": headers.get("version", "")})
    elif plugins:
        early = _result("unsupported", "The upload has several plugins. Upload one plugin.",
                        [_evidence(path, None, "Plugin Name header") for path, _ in plugins])
    elif theme:
        early = _result("unsupported", "The upload is a WordPress theme. The sandbox does not start themes.", [theme])
    if early and not standalone:
        return early

    code = _Code(members)
    pages = code.request_pages()
    web_root = _web_root(members, pages)
    api, api_evidence = code.database_api()
    if early is None:
        framework = _framework(members, web_root)
        wordpress = None if code.connects else code.wordpress_call()
        if framework:
            early = _result("unsupported", "The application is a framework project. It needs Composer or a build step.",
                            [framework])
        elif wordpress:
            early = _result("unsupported", "The upload has WordPress code without a plugin header.", [wordpress])
    if early and not standalone:
        return early

    app = _app(members, code, web_root, api)
    if early:
        return {**early, "app": app}
    if app["unsupported"]:
        return _result("unsupported", app["unsupported"], api_evidence, app=app)
    if not pages:
        return _result("unsupported", "The upload has no page that a browser can open with input.",
                       api_evidence, app=app if standalone else None)
    evidence = [_evidence(path, line, "Page that reads the request") for path, line in sorted(pages.items())[:5]]
    reason = "PHP pages read the request, and the database is MySQL or MariaDB." if api else \
        "PHP pages read the request. " + ("The database driver of the PDO call could not be read." if code.unread
                                           else "No database use was found.")
    return _result("standalone", reason, api_evidence + evidence, app=app)


def _evidence(path, line, text):
    return {"path": path, "line": line, "text": text}


def _result(kind, reason, evidence, *, plugin=None, app=None):
    return {"type": kind, "reason": reason, "evidence": evidence[:12], "plugin": plugin, "app": app}


# -- WordPress and framework layouts -----------------------------------------
def _plugin_roots(members: dict) -> list:
    """(main file, headers) for each plugin folder, by the root rules of ``inspect_upload``."""
    roots = {}
    for path in sorted(members):
        parts = path.split("/")
        if len(parts) > 2 or not path.lower().endswith(".php"):
            continue
        headers = parse_headers((members[path] or b"")[:HEADER_BYTES].decode("utf-8", "replace"))
        if not headers.get("name"):
            continue
        folder = parts[0] if len(parts) == 2 else ""
        if folder not in roots or (folder and parts[-1][:-4] == folder):
            roots[folder] = (path, headers)
    return [roots[folder] for folder in sorted(roots)]


def _wordpress_site(members: dict):
    for path in sorted(members):
        folder, base = posixpath.split(path)
        if path == "wp-includes/version.php" or path.endswith("/wp-includes/version.php") or (
                base == "wp-settings.php" and posixpath.join(folder, "wp-load.php") in members):
            return _evidence(path, None, "WordPress core file")
    return None


def _theme(members: dict):
    for path in sorted(members):
        if len(path.split("/")) <= 2 and posixpath.basename(path) == "style.css" and re.search(
                rb"^[ \t/*#@]*Theme Name:", (members[path] or b"")[:HEADER_BYTES].replace(b"\r", b"\n"), re.I | re.M):
            return _evidence(path, None, "Theme Name header")
    return None


def _framework(members: dict, web_root: str | None):
    for path in sorted(members):
        parts = path.split("/")
        if not in_library(path) and (parts[-1] in {"artisan", "symfony.lock"} or parts[-2:] == ["bin", "console"]):
            return _evidence(path, None, "Framework file")
    if any(path == "vendor/autoload.php" or path.endswith("/vendor/autoload.php") for path in members):
        return None
    parts = web_root.split("/") if web_root else []
    for folder in ["/".join(parts[:count]) for count in range(len(parts) + 1)]:
        path = posixpath.join(folder, "composer.json")
        try:
            required = json.loads(members.get(path) or b"{}").get("require") or {}
            packages = sorted(name for name in required if "/" in name)  # platform requirements have no "/"
        except (ValueError, AttributeError, TypeError, RecursionError):
            continue
        if packages:
            return _evidence(path, None, "Composer packages are required and vendor/ is missing")
    return None


# -- parsed code ------------------------------------------------------------
def _nodes(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.named_children))


def _text(node) -> str:
    return node.text.decode("utf-8", "replace")


def _arguments(node):
    arguments = node.child_by_field_name("arguments") or next(
        (child for child in node.named_children if child.type == "arguments"), None)
    found = []
    for argument in arguments.named_children if arguments is not None else []:
        children = [child for child in argument.named_children if child.type != "comment"]
        if argument.type == "argument" and children:
            found.append(children[-1])
    return found


def _call_target(node):
    """("function" | "method" | "class", lower-case name) of a call or ``new``, or (None, "")."""
    if node.type == "function_call_expression":
        kind, target = "function", node.child_by_field_name("function")
    elif node.type == "member_call_expression":
        kind, target = "method", node.child_by_field_name("name")
    else:
        kind = "class"
        target = next((child for child in node.named_children if child.type in {"name", "qualified_name"}), None)
    if target is None or target.type not in {"name", "qualified_name"}:
        return None, ""
    name = _text(target).lstrip("\\").lower()
    return (None, "") if "\\" in name else (kind, name)


def _connect_fields(node, declared=frozenset()):
    """(call name, settings by argument position) for a database connection call, or None."""
    kind, name = _call_target(node)
    if kind == "function" and name not in declared:
        fields = CONNECT_CALLS.get(name)
    elif kind == "method":
        fields = CONNECT_METHODS.get(name)
    elif kind == "class":
        fields = CONNECT_CLASSES.get(name)
    else:
        fields = None
    return (name, fields) if fields and _arguments(node) else None


class _Code:
    """What the application's own PHP files (library folders excluded) declare and call."""

    def __init__(self, members: dict):
        self.parser = Parser(PHP)
        self.sources = {path: data for path, data in members.items()
                        if path.lower().endswith(".php") and data is not None and not in_library(path)}
        trees = {path: self.parser.parse(data).root_node for path, data in sorted(self.sources.items())}
        self.declared = set()  # own functions that would look like a database or WordPress function
        for path, data in members.items():
            if path.lower().endswith(".php") and data is not None and SHIM.search(data):
                for node in _nodes(trees.get(path) or self.parser.parse(data).root_node):
                    name = node.child_by_field_name("name") if node.type == "function_definition" else None
                    if name is not None:
                        self.declared.add(_text(name).lower())
        self.strings = defaultdict(list)  # path -> literal text in PHP strings
        self.html = defaultdict(list)     # path -> text outside PHP
        self.uses = []       # (api, path, line, call name)
        self.wordpress = []  # (path, line, call name)
        self.connects = []   # (path, line, start byte) of each connection call
        self.unread = []     # PDO calls whose driver cannot be read
        self._constants = defaultdict(list)
        self._assigned = defaultdict(list)
        pdo = []
        for path, root in trees.items():
            for node in _nodes(root):
                if node.type in {"string_content", "nowdoc_string"}:
                    self.strings[path].append(_text(node))
                elif node.type == "text":
                    self.html[path].append(_text(node))
                elif node.type == "assignment_expression":
                    left = node.child_by_field_name("left")
                    if left is not None and left.type == "variable_name":
                        self._assigned[_text(left)].append(node.child_by_field_name("right"))
                elif node.type == "function_call_expression" and _call_target(node)[1] == "define":
                    arguments = _arguments(node)
                    if len(arguments) > 1:
                        self._constants[_text(arguments[0])[1:-1]].append(arguments[1])
                if node.type in CALL_NODES:
                    self._call(path, node, pdo)
        for path, node in pdo:
            line = node.start_point.row + 1
            arguments = _arguments(node)
            driver = self._leading(arguments[0]).partition(":")[0].lower() if arguments else ""
            if arguments and (driver == "mysql" or driver not in PDO_DRIVERS):  # other drivers have other settings
                self.connects.append((path, line, node.start_byte))
            if driver in PDO_DRIVERS:
                self.uses.append((PDO_DRIVERS[driver], path, line, "PDO"))
            else:
                self.unread.append((path, line))

    def _call(self, path, node, pdo):
        kind, name = _call_target(node)
        line = node.start_point.row + 1
        if kind == "function" and name not in self.declared:
            for prefix, api in API_PREFIXES:
                if name.startswith(prefix):
                    self.uses.append((api, path, line, name))
            if name in WORDPRESS_FUNCTIONS:
                self.wordpress.append((path, line, name))
        elif kind == "class" and name in API_CLASSES:
            self.uses.append((API_CLASSES[name], path, line, "new " + name))
        elif kind == "class" and name == "pdo":
            pdo.append((path, node))
        connect = _connect_fields(node, self.declared) if name != "pdo" else None  # PDO: after the driver is known
        # real_connect and select_db are common method names; they count only for mysqli.
        if connect and (kind != "method" or any(use[0] == "mysqli" for use in self.uses)):
            self.connects.append((path, line, node.start_byte))

    def _leading(self, node, depth=0) -> str:
        """First literal text of a string expression, followed through variables and constants."""
        if node is None or depth > 4:
            return ""
        if node.type in {"string", "encapsed_string"}:
            first = node.named_children[0] if node.named_children else None
            if first is None:
                return ""
            return _text(first) if first.type == "string_content" else self._leading(first, depth + 1)
        while node.type == "binary_expression":
            node = node.child_by_field_name("left")
        if node.type in {"string", "encapsed_string"}:
            return self._leading(node, depth)
        if node.type == "parenthesized_expression":
            return self._leading(node.named_children[0], depth + 1)
        table = self._assigned if node.type == "variable_name" else \
            self._constants if node.type == "name" else {}
        for value in table.get(_text(node), []):
            found = self._leading(value, depth + 1)
            if found:
                return found
        return ""

    def request_pages(self) -> dict:
        """path -> line of the first request read, for each page a browser can open with input."""
        pages = {}
        for path, data in sorted(self.sources.items()):
            if REQUEST_READ.search(data):
                read = _script_entry(_File(path, data, self.parser))
                if read is not None:
                    pages[path] = read.start_point.row + 1
        return pages

    def wordpress_call(self):
        if not self.wordpress:
            return None
        path, line, name = self.wordpress[0]
        return _evidence(path, line, f"{name}() is a WordPress function")

    def database_api(self):
        """(api or None, evidence). A supported API wins when several occur."""
        counts = defaultdict(int)
        for use in self.uses:
            counts[use[0]] += 1
        if not counts:
            return None, []
        api = max(counts, key=lambda item: (item in SUPPORTED_APIS, counts[item], item))
        _, path, line, name = next(use for use in self.uses if use[0] == api)
        evidence = [_evidence(path, line, f"{name} ({api})")]
        others = sorted(set(counts) - {api})
        if others:
            _, path, line, name = next(use for use in self.uses if use[0] == others[0])
            evidence.append(_evidence(path, line, f"Also uses {', '.join(others)}. The sandbox uses {api}."))
        return api, evidence


# -- web root ---------------------------------------------------------------
def _below(path: str, folder: str) -> bool:
    return not folder or path.startswith(folder + "/")


def _web_root(members: dict, pages: dict) -> str | None:
    folders = [posixpath.dirname(path) for path in members
               if posixpath.basename(path).lower() == "index.php" and not in_library(path)]
    folders = folders or [posixpath.dirname(path) for path in pages]
    if not folders:
        return None
    return min(folders, key=lambda folder: (folder.count("/") + bool(folder),
                                            -sum(_below(page, folder) for page in pages), folder))


def _url_path(members: dict, code: _Code, web_root: str) -> str:
    folder = posixpath.basename(web_root)
    if not URL_PATH.fullmatch(folder):
        return ""
    name = re.escape(folder)
    local = re.compile(rf"localhost(?::\d+)?/{name}(?![\w.-])", re.I)
    absolute = re.compile(rf"(?:^|[\"'=(]\s*)/{name}/", re.I)
    for texts in (*code.strings.values(), *code.html.values()):
        if any(local.search(text) or absolute.search(text) for text in texts):
            return folder
    for path, data in members.items():
        base = posixpath.basename(path).lower()
        if data is not None and not in_library(path) and base.endswith((".txt", ".md")) \
                and re.search(r"read|guide|install|how|setup", base) and local.search(data.decode("utf-8", "replace")):
            return folder
    return ""


def _siblings(members: dict, code: _Code, web_root: str) -> bool:
    """True when a public web root has code that reads files next to it."""
    if posixpath.basename(web_root).lower() not in PUBLIC_FOLDERS:
        return False
    parent = posixpath.dirname(web_root)
    if not any(_below(path, parent) and not _below(path, web_root) for path in members):
        return False
    for path, data in code.sources.items():
        if not _below(path, web_root):
            continue
        depth = path[len(web_root) + 1:].count("/")
        if depth == 0 and re.search(rb"dirname\s*\(\s*(?:__DIR__|dirname\s*\(\s*__FILE__)", data):
            return True
        if any(match[0].count("..") > depth for match in
               (re.match(r"/?(?:\.\./)+", text) for text in code.strings.get(path, ())) if match):
            return True
    return False


# -- connection settings ------------------------------------------------------
@dataclass(frozen=True)
class _Env:
    """A value the application reads with ``getenv``."""
    name: str


class _Values(Evaluator):
    """The hook evaluator, extended for configuration: ``getenv``, per-file constants and shared variables."""

    def __init__(self, project):
        super().__init__(project)
        self.shared = defaultdict(list)  # variable -> top-level assignments in any file
        for f in project.files.values():
            for statement in f.root.named_children:
                node = statement.named_children[0] if statement.type == "expression_statement" else None
                if node is not None and node.type == "assignment_expression":
                    left = node.child_by_field_name("left")
                    if left.type == "variable_name":
                        self.shared[f.text(left).lstrip("$")].append((f, node.child_by_field_name("right")))

    def eval(self, f, node, frame, scope, depth):
        # `getenv('X') ?: 'fallback'` and `??`: the sandbox does not need to set X, so use the fallback.
        if node is not None and depth <= 8:
            test = fallback = None
            if node.type == "conditional_expression":
                test = node.child_by_field_name("condition")
                fallback = node.child_by_field_name("alternative")
            elif node.type == "binary_expression" and f.text(node.child_by_field_name("operator")) == "??":
                test = node.child_by_field_name("left")
                fallback = node.child_by_field_name("right")
            if test is not None:
                try:
                    values = self.eval(f, test, frame, scope, depth + 1)
                except Unknown:
                    values = ()
                if values and all(isinstance(value, _Env) for value in values):
                    return self.eval(f, fallback, frame, scope, depth + 1)
        return super().eval(f, node, frame, scope, depth)

    def _call(self, f, node, frame, scope, depth):
        if node.type == "function_call_expression" and _call_target(node)[1] == "getenv":
            arguments = _arguments(node)
            name = self.project.string_value(f, arguments[0]) if arguments else None
            if name:
                return (_Env(name),)
        return super()._call(f, node, frame, scope, depth)

    def _constant(self, f, node, depth):
        name = f.text(node).lstrip("\\")
        own = [(df, value) for df, value in self.defines().get(name, []) if df is f]
        if not own:
            return super()._constant(f, node, depth)
        return self._guarded(("define", f.path, name), lambda: tuple(dict.fromkeys(
            value for df, right in own for value in self.eval(df, right, Frame(), None, depth + 1))))

    def _variable(self, f, node, frame, scope, depth):
        try:
            return super()._variable(f, node, frame, scope, depth)
        except Unknown:
            name = f.text(node).lstrip("$")
            parameter = scope is not None and any(item[0] == name for item in self._parameters(scope))
            if parameter or any(self._assignments_of(f, scope, name)) or name not in self.shared:
                raise
            # Assignments that disagree give several values, which `settings` does not accept.
            return self._guarded(("shared", name), lambda: tuple(dict.fromkeys(
                value for df, right in self.shared[name]
                for value in self.eval(df, right, Frame(), None, depth + 1))))

    def settings(self, f, node, call) -> tuple:
        """("value", v), ("env", names), ("many", None) or ("unknown", None) for one argument."""
        unit, scope = self.unit_of(f, node)
        try:
            found = {value for frame in self.frames(f, call, unit, scope, 0)
                     for value in self.eval(f, node, frame, scope, 0)}
        except (Unknown, RecursionError):
            return "unknown", None
        plain = [value for value in found if not isinstance(value, _Env)]
        if len(plain) == 1 and (plain[0] is None or isinstance(plain[0], (str, int))):
            return "value", plain[0]
        if plain:
            return "many" if len(plain) > 1 else "unknown", None
        return ("env", [value.name for value in found]) if found else ("unknown", None)

    def data_source(self, f, node, call, depth=0) -> list:
        """A PDO data source as text pieces; an unread piece is a ("env", names) or ("unknown", None) pair."""
        if node.type == "parenthesized_expression":
            return self.data_source(f, node.named_children[0], call, depth)
        if node.type == "encapsed_string":
            return [piece for child in node.named_children
                    for piece in ([f.text(child)] if child.type in {"string_content", "escape_sequence"}
                                  else self.data_source(f, child, call, depth))]
        if node.type == "binary_expression" and f.text(node.child_by_field_name("operator")) == ".":
            return self.data_source(f, node.child_by_field_name("left"), call, depth) + \
                self.data_source(f, node.child_by_field_name("right"), call, depth)
        kind, value = self.settings(f, node, call)
        if kind == "value" and value is not None:
            return [str(value)]
        if node.type == "variable_name" and depth < 3:
            _, scope = self.unit_of(f, node)
            assignments = self._assignments_of(f, scope, f.text(node).lstrip("$"))[0]
            before = [item for item in assignments if item.end_byte <= call.start_byte]
            if before:
                return self.data_source(f, before[-1].child_by_field_name("right"), call, depth + 1)
        return [(kind, value)]


def _call_settings(values: _Values, f, node, name: str, fields: tuple) -> dict:
    """setting -> ("value" | "env" | "many" | "unknown", value) for one connection call."""
    arguments = _arguments(node)
    found = {}
    for index, field in enumerate(fields):
        if field is None or index >= len(arguments):
            continue
        if field != "dsn":
            found[field] = values.settings(f, arguments[index], node)
            continue
        pieces = values.data_source(f, arguments[index], node)
        unread = [piece for piece in pieces if not isinstance(piece, str)]
        text = "".join(piece if isinstance(piece, str) else "\0%d\0" % unread.index(piece) for piece in pieces)
        source = dict(part.split("=", 1) for part in text.partition(":")[2].split(";") if "=" in part)
        for key, field_name in (("host", "host"), ("port", "port"), ("dbname", "name")):
            value = source.get(key)
            if value is None:
                continue
            marker = re.fullmatch(r"\0(\d+)\0", value)
            found[field_name] = unread[int(marker[1])] if marker else \
                ("unknown", None) if "\0" in value else ("value", value)
        if "name" not in found and unread:
            found["name"] = ("unknown", None)
    # Defaults that PHP applies to an omitted argument.
    if name in ("mysqli_connect", "mysqli_real_connect", "mysql_connect", "mysqli", "real_connect", "pdo"):
        for field, default in (("host", "localhost"), ("port", 3306), ("password", "")):
            if found.get(field, ("value", None))[1] is None and found.get(field, ("value",))[0] == "value":
                found[field] = ("value", default)
    host = found.get("host")
    if host and host[0] == "value" and isinstance(host[1], str):
        text = host[1].removeprefix("p:")  # persistent connection
        split = re.fullmatch(r"([^:]*):(\d+)", text)
        found["host"] = ("value", split[1] if split else text)
        if split:
            found["port"] = ("value", int(split[2]))
    port = found.get("port")
    if port and port[0] == "value":
        found["port"] = ("value", int(port[1])) if str(port[1]).isdigit() else ("unknown", None)
        if found["port"] == ("value", 0):
            found["port"] = ("value", 3306)
    return found


def _connection(code: _Code, api: str | None) -> dict:
    result = {"state": "none", "values": {}, "env": {}, "reason": "", "locations": []}
    if not code.connects:
        if api or code.unread:
            result.update(state="ask", reason="No database connection call was found in the application's code.")
        return result
    paths = {path for path, _, _ in code.connects}
    variables = {name for path in paths for name in re.findall(rb"\$(\w+)", code.sources[path])}
    needed = re.compile(rb"\bdefine\s*\(|\bconst\s|\$(?:" + b"|".join(sorted(variables) or [b"\\0"])
                        + rb")\b\s*(?:\[[^\]\n]*\]\s*)*=(?!=)", re.I)
    # Callers fill the parameters of a function that connects.
    functions = {name for path in paths for name in re.findall(rb"function\s+&?\s*(\w+)", code.sources[path])}
    called = re.compile(rb"\b(?:" + b"|".join(sorted(functions) or [b"\\0"]) + rb")\s*\(", re.I)
    project = _Project([(path, data) for path, data in code.sources.items()
                        if path in paths or needed.search(data) or called.search(data)])
    values = _Values(project)
    seen = defaultdict(list)  # setting -> (kind, value, "path:line")
    locations = []
    for path in sorted(paths):
        f = project.files[path]
        for node in _nodes(f.root):
            if node.type not in CALL_NODES:
                continue
            connect = _connect_fields(node, code.declared)
            line = node.start_point.row + 1
            if not connect or (path, line, node.start_byte) not in code.connects:
                continue
            locations.append({"path": path, "line": line})
            for field, (kind, value) in _call_settings(values, f, node, *connect).items():
                seen[field].append((kind, value, f"{path}:{line}"))
    result["locations"] = locations[:8]
    problems = []
    complete = dict.fromkeys(FIELDS)
    for field in FIELDS:
        items = seen.get(field, [])
        for kind, value, _ in items:
            if kind == "env":
                result["env"].update({env: field for env in value})
        literals = {value for kind, value, _ in items if kind == "value" and value is not None}
        unread = [where for kind, value, where in items
                  if kind in ("unknown", "many") or (kind == "value" and value is None)]
        if len(literals) > 1:
            places = [where for kind, value, where in items if kind == "value"]
            problems.append(f"The application uses different database {field} values ({', '.join(places[:4])}).")
        elif unread:
            problems.append(f"The database {field} at {unread[0]} could not be read from the code.")
        elif not items:
            problems.append(f"No database {field} was found at {code.connects[0][0]}:{code.connects[0][1]}.")
        if len(literals) == 1:
            complete[field] = result["values"][field] = literals.pop()
        elif items and all(kind == "env" for kind, _, _ in items):
            complete[field] = {"host": "localhost", "port": 3306, "password": ""}.get(field, "app")
    if not problems:
        complete = {key: str(value) if key != "port" and value is not None else value
                    for key, value in complete.items()}
        problem = database_problem(complete)
        if problem:
            problems.append(f"{problem} See {code.connects[0][0]}:{code.connects[0][1]}.")
    result.update(state="ask" if problems else "resolved", reason=" ".join(problems[:3]))
    return result


# -- SQL file ---------------------------------------------------------------
def _sql_header(data: bytes):
    """(server version, PHP choice) from the comments of a phpMyAdmin or mysqldump file."""
    text = data[:4096].decode("utf-8", "replace")
    server = re.search(r"^-- Server version:?[ \t]+(\S[^\r\n]*)", text, re.M)
    server = server[1].strip() if server else None
    if not server:
        dump = re.search(r"^-- (MySQL|MariaDB) dump .*?Distrib ([\w.-]+)", text, re.M)
        if dump:
            server = dump[2] + ("-MariaDB" if dump[1] == "MariaDB" and "mariadb" not in dump[2].lower() else "")
    php = re.search(r"^-- PHP Version:[ \t]*([\d.]+)", text, re.M)
    return (server[:80] if server and server.isprintable() else None), nearest_php(php[1] if php else None)


def _sql(members: dict, code: _Code) -> dict:
    words = {word.lower() for texts in code.strings.values() for text in texts for word in WORD.findall(text)}
    candidates = []
    for path, data in sorted(members.items()):
        if data is None or not path.lower().endswith(".sql") or in_library(path):
            continue
        text = SQL_COMMENT_OR_STRING.sub(lambda match: match[1] or " ", data.decode("utf-8", "replace"))
        tables = {name.strip("`").lower() for name in CREATE_TABLE.findall(text)}
        server, php = _sql_header(data)
        candidates.append({"path": path, "tables": len(tables), "matched": len(tables & words), "bytes": len(data),
                           "server": server, "php": php, "sql_mode": default_sql_mode(server)})
    candidates.sort(key=lambda item: (-item["matched"], not item["tables"], -item["tables"], item["path"]))
    creating = [item for item in candidates if item["tables"]]
    result = {"state": "none", "file": None, "reason": "", "candidates": candidates[:10]}
    if not creating:
        result["reason"] = "No SQL file in the application creates tables." if candidates else \
            "The upload has no SQL file outside library folders."
    elif len(creating) == 1 or creating[0]["matched"] > creating[1]["matched"]:
        result.update(state="found", file=creating[0]["path"])
    else:
        result.update(state="ask", reason="Several SQL files fit the code equally well. Choose one.")
    return result


def _app(members: dict, code: _Code, web_root: str | None, api: str | None) -> dict:
    return {"unsupported": UNSUPPORTED_APIS.get(api), "api": api, "web_root": web_root,
            "url_path": _url_path(members, code, web_root) if web_root else "",
            "siblings": bool(web_root) and _siblings(members, code, web_root),
            "connection": _connection(code, api), "sql": _sql(members, code)}
