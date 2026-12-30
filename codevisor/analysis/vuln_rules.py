"""Declarative vulnerability catalog for the PHP source-level taint engine.

Everything here is plain data plus tiny lookup helpers.  Function names are
case-folded and stripped of a leading backslash (see ``fold``).  The engine
decides how to evaluate special cases (literal flags, header prefixes, ...);
this module only says which names matter and which classes they affect.
"""

import re

CLASSES = (
    "sqli", "xss", "cmdi", "code_injection", "file_inclusion", "path_traversal",
    "ssrf", "deserialization", "open_redirect", "header_injection", "xxe", "file_upload",
)
ALL = frozenset(CLASSES)
NONE = frozenset()

CLASS_INFO = {
    "sqli": {"cwe": "CWE-89", "severity": "high", "title": "SQL injection"},
    "xss": {"cwe": "CWE-79", "severity": "medium", "title": "Cross-site scripting"},
    "cmdi": {"cwe": "CWE-78", "severity": "high", "title": "OS command injection"},
    "code_injection": {"cwe": "CWE-94", "severity": "high", "title": "Code injection"},
    "file_inclusion": {"cwe": "CWE-98", "severity": "high", "title": "File inclusion"},
    "path_traversal": {"cwe": "CWE-22", "severity": "medium", "title": "Path traversal"},
    "ssrf": {"cwe": "CWE-918", "severity": "medium", "title": "Server-side request forgery"},
    "deserialization": {"cwe": "CWE-502", "severity": "high", "title": "Unsafe deserialization"},
    "open_redirect": {"cwe": "CWE-601", "severity": "low", "title": "Open redirect"},
    "header_injection": {"cwe": "CWE-113", "severity": "low", "title": "HTTP header injection"},
    "xxe": {"cwe": "CWE-611", "severity": "medium", "title": "XML external entity"},
    "file_upload": {"cwe": "CWE-434", "severity": "high", "title": "Unrestricted file upload"},
}
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}


def fold(name):
    """Lower-case a PHP function or class name and drop a leading backslash."""
    return name.strip().lstrip("\\").lower()


# --------------------------------------------------------------------- sources
SUPERGLOBAL_SOURCES = frozenset({"_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES"})
SERVER_CLIENT_KEYS = frozenset({
    "REQUEST_URI", "QUERY_STRING", "PHP_SELF", "PATH_INFO", "CONTENT_TYPE",
})
SERVER_CLIENT_PREFIXES = ("HTTP_",)
# Classes a $_SERVER key cannot trigger.
SERVER_KEY_NEUTRALIZED = {
    # Web servers reject a Host header that contains "/", "\\" or "..".
    "HTTP_HOST": frozenset({"path_traversal"}),
}
FILES_SERVER_KEYS = frozenset({"tmp_name", "size", "error"})  # not client-chosen paths

HEADER_SOURCE_FUNCTIONS = frozenset({"getallheaders", "apache_request_headers"})
WP_QUERY_VAR_FUNCTIONS = frozenset({"get_query_var"})
WP_REQUEST_METHODS = frozenset({
    "get_param", "get_params", "get_json_params", "get_body_params",
    "get_query_params", "get_file_params",
})
FILTER_INPUT_FUNCTIONS = frozenset({"filter_input", "filter_input_array"})
RAW_FILTERS = frozenset({"filter_unsafe_raw", "filter_default"})
INPUT_STREAM = "php://input"
# WordPress hooks whose callback arguments are unescaped visitor input:
# hook name -> {0-based callback parameter position: sanitizer core applied first, or None}.
WP_HOOK_SOURCE_PARAMS = {
    # wp-includes/pluggable.php wp_authenticate(): fires with sanitize_user($username).
    "wp_login_failed": {0: "sanitize_user"},
    # wp_authenticate(): filter ($user, sanitized $username, trimmed $password).
    "authenticate": {1: "sanitize_user", 2: None},
    # wp-includes/user.php wp_signon(): fires with the raw login and password.
    "wp_authenticate": {0: None},
}


# CodeIgniter 3 ($this->input->post()) and 4 ($this->request->getPost()): last name of the receiver -> methods.
CODEIGNITER_SOURCES = {
    "input": frozenset({"post", "get", "get_post", "post_get", "cookie", "input_stream", "user_agent"}),
    "request": frozenset({"getget", "getpost", "getvar", "getpostget", "getgetpost", "getcookie", "getjson",
                          "getjsonvar", "getrawinput", "getrawinputvar"}),
}
# Query builder methods that use a single text argument as SQL.
CODEIGNITER_RAW_SQL = frozenset({"where", "orwhere", "or_where", "having", "orhaving", "or_having"})


def is_client_server_key(key):
    return key in SERVER_CLIENT_KEYS or key.startswith(SERVER_CLIENT_PREFIXES)


# ----------------------------------------------------------------------- sinks
# name -> ((class, positions), ...).  Positions: ints; -1 means the last
# argument; the string "all" means every argument.
FUNCTION_SINKS = {
    # sqli
    "mysqli_query": (("sqli", (1,)),),
    "mysql_query": (("sqli", (0,)),),
    "mysqli_real_query": (("sqli", (1,)),),
    "mysqli_multi_query": (("sqli", (1,)),),
    "mysqli_prepare": (("sqli", (1,)),),
    "pg_query": (("sqli", (-1,)),),
    "sqlite_query": (("sqli", (-1,)),),
    "sqlsrv_query": (("sqli", (1,)),),
    # xss
    "printf": (("xss", "all"),),
    "vprintf": (("xss", "all"),),
    "die": (("xss", (0,)),),
    "exit": (("xss", (0,)),),
    "wp_die": (("xss", (0,)),),
    # cmdi
    "system": (("cmdi", (0,)),),
    "exec": (("cmdi", (0,)),),
    "shell_exec": (("cmdi", (0,)),),
    "passthru": (("cmdi", (0,)),),
    "popen": (("cmdi", (0,)),),
    "proc_open": (("cmdi", (0,)),),
    "pcntl_exec": (("cmdi", (0,)),),
    # code injection
    "eval": (("code_injection", (0,)),),
    "assert": (("code_injection", (0,)),),
    "create_function": (("code_injection", "all"),),
    "call_user_func": (("code_injection", (0,)),),
    "call_user_func_array": (("code_injection", (0,)),),
    # path traversal
    "file_get_contents": (("path_traversal", (0,)),),
    "fopen": (("path_traversal", (0,)),),
    "readfile": (("path_traversal", (0,)),),
    "file": (("path_traversal", (0,)),),
    "unlink": (("path_traversal", (0,)),),
    "file_put_contents": (("path_traversal", (0,)),),
    "copy": (("path_traversal", (0, 1)), ("file_upload", (1,))),
    "rename": (("path_traversal", (0, 1)), ("file_upload", (1,))),
    "mkdir": (("path_traversal", (0,)),),
    "rmdir": (("path_traversal", (0,)),),
    "opendir": (("path_traversal", (0,)),),
    "scandir": (("path_traversal", (0,)),),
    "move_uploaded_file": (("path_traversal", (1,)), ("file_upload", (1,))),
    # ssrf
    "curl_init": (("ssrf", (0,)),),
    "wp_remote_get": (("ssrf", (0,)),),
    "wp_remote_post": (("ssrf", (0,)),),
    "wp_remote_head": (("ssrf", (0,)),),
    "wp_remote_request": (("ssrf", (0,)),),
    "fsockopen": (("ssrf", (0,)),),
    # deserialization
    "unserialize": (("deserialization", (0,)),),
    "maybe_unserialize": (("deserialization", (0,)),),
    # open redirect
    "wp_redirect": (("open_redirect", (0,)),),
}
# Sinks that use the elements of an array argument (a callable array, a command array, printed arrays).
ARRAY_SINKS = frozenset({
    "call_user_func", "call_user_func_array", "proc_open", "vprintf", "print_r", "var_export",
})
# Names the engine evaluates with extra conditions (literal flags, prefixes...).
SPECIAL_SINKS = frozenset({
    "print_r", "var_export", "preg_replace", "curl_setopt", "header",
    "simplexml_load_string", "simplexml_load_file",
})
XXE_FUNCTIONS = frozenset({"simplexml_load_string", "simplexml_load_file"})
XXE_METHODS = frozenset({"loadxml", "load"})
PHP_STREAM_PREFIX = "php://"
# A literal that names a remote host and ends it with a delimiter: input after it cannot reach the filesystem
# or change the host.
FIXED_REMOTE_URL = re.compile(r"(?i)^(?:https?|ftps?)://[^/?#\s\\@]+[/?#]")

# Database-style method sinks: method -> argument positions (all sqli).
DB_METHOD_SINKS = {
    "query": (0,), "get_results": (0,), "get_row": (0,), "get_var": (0,),
    "get_col": (0,), "prepare": (0,), "exec": (0,), "multi_query": (0,),
    "real_query": (0,),
}
DB_RECEIVER_TOKENS = frozenset({
    "db", "dbh", "pdo", "mysqli", "mysql", "con", "conn", "connect", "connection", "database", "wpdb",
    "dbc", "dbcon", "dbconn", "link", "koneksi", "conexao", "conexion",
})
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def receiver_kind(name):
    """Classify a receiver variable/property name: 'wpdb', 'heuristic' or None."""
    if name == "wpdb":
        return "wpdb"
    spaced = _CAMEL.sub("_", name).lower()
    for token in re.split(r"_+", spaced):
        if token.rstrip("0123456789") in DB_RECEIVER_TOKENS:
            return "heuristic"
    return None


def sink_positions(spec, argc):
    """Expand a position spec against an argument count."""
    if spec == "all":
        return tuple(range(argc))
    out = []
    for position in spec:
        index = argc - 1 if position == -1 else position
        if 0 <= index < argc and index not in out:
            out.append(index)
    return tuple(out)


# ------------------------------------------------------------------ sanitizers
# name -> (classes fully neutralized, classes weakly reduced)
SANITIZERS = {}


def _register(names, neutralizes=NONE, weak=NONE):
    for name in names.split():
        SANITIZERS[name] = (frozenset(neutralizes), frozenset(weak))


_register("intval absint floatval doubleval boolval count sizeof strlen mb_strlen "
          "md5 sha1 hash crc32 sanitize_key sanitize_title round floor ceil abs "
          "number_format ord in_array array_key_exists isset empty "
          "array_sum is_numeric", ALL)
_register("esc_html esc_attr esc_textarea esc_js wp_kses wp_kses_post htmlspecialchars "
          "htmlentities strip_tags", {"xss"})
_register("sanitize_text_field", {"xss", "header_injection"})
_register("esc_url", {"xss"})
_register("sanitize_user", weak={"xss"})  # keeps quotes: attribute breakout still works
_register("urlencode rawurlencode", {"xss", "sqli", "cmdi", "header_injection",
                                      "open_redirect", "ssrf", "path_traversal"})
# Escaping protects a value only inside SQL quotes; the engine decides per position.
SQLI_ESCAPED = "sqli_escaped"
SQLI_UNQUOTED = "sqli_unquoted"  # marks a value placed outside SQL quotes
_register("esc_sql mysqli_real_escape_string mysql_real_escape_string "
          "pg_escape_string sqlite_escape_string", {SQLI_ESCAPED})
_register("addslashes", weak={"sqli"})
_register("escapeshellarg", {"cmdi"})
_register("escapeshellcmd", weak={"cmdi"})
_register("basename sanitize_file_name", {"path_traversal"})
_register("wp_validate_redirect", {"open_redirect"})
_register("wp_http_validate_url", {"ssrf"})

# Methods that sanitize regardless of receiver.
SANITIZER_METHODS = {
    "quote": (frozenset({"sqli"}), NONE),
    "esc_like": (frozenset({"sqli"}), NONE),
    "_escape": (frozenset({"sqli"}), NONE),
    "_real_escape": (frozenset({"sqli"}), NONE),
    "real_escape_string": (frozenset({SQLI_ESCAPED}), NONE),
    "escape_string": (frozenset({SQLI_ESCAPED}), NONE),
}

CAST_NEUTRALIZING = frozenset({"int", "integer", "float", "double", "bool", "boolean"})
CAST_PASSTHROUGH = frozenset({"string", "array", "object", "binary"})


# Characters that a value needs to leave its place in each kind of sink. A class is safe when a text can have
# none of them. A function or class name needs only letters, so code injection is never safe.
NEEDED_CHARACTERS = {
    "sqli": " \t\n\r'\"`\\()*/#;,=<>|&", "xss": "<>\"'`=()", "cmdi": " \t\n\r'\"`\\()$;|&<>*?~{}[]!#%^",
    "file_inclusion": "/\\.:", "path_traversal": "/\\.:", "ssrf": "/:.@?#", "open_redirect": "/\\:",
    "header_injection": "\r\n", "deserialization": ":;{", "xxe": "<", "file_upload": ".",
}
ASCII = frozenset(map(chr, range(128)))
PATTERN_TOKEN = re.compile(r"(?P<set>\[\^?\]?(?:\\.|\[:\^?\w+:\]|[^\]\\])*\]|\\[wWdDsS])|(?P<escape>\\[^\w])|"
                           r"(?P<repeat>[*+?]|\{\d+(?:,\d*)?\})|(?P<group>\((?:\?:)?|\))|(?P<other>[^\\\[.])", re.S)
POSIX_SETS = {"[:alnum:]": "a-zA-Z0-9", "[:alpha:]": "a-zA-Z", "[:digit:]": "0-9", "[:word:]": "\\w",
              "[:lower:]": "a-z", "[:upper:]": "A-Z", "[:xdigit:]": "0-9a-fA-F"}


def _pattern_body(pattern):
    """The text between the delimiters of a PHP pattern, or None for flags that change its meaning."""
    pattern = pattern.strip()
    if len(pattern) < 3 or pattern[0].isalnum() or pattern[0] == "\\":
        return None
    end = pattern.rfind({"(": ")", "{": "}", "[": "]", "<": ">"}.get(pattern[0], pattern[0]))
    return pattern[1:end] if end > 0 and re.fullmatch(r"[iusDSU]*", pattern[end + 1:]) else None


def _set_characters(text):
    """The ASCII characters of one character class, or None."""
    for name, characters in POSIX_SETS.items():
        text = text.replace(name, characters)
    try:
        compiled = re.compile(text, re.ASCII)
    except re.error:
        return None
    return None if "[:" in text else frozenset(c for c in ASCII if compiled.fullmatch(c))


def safe_classes(characters):
    """The classes that a text of only these characters cannot trigger."""
    return frozenset(name for name, needed in NEEDED_CHARACTERS.items() if not characters & set(needed))


def kept_classes(pattern, replacement):
    """For ``preg_replace``: the classes that are safe after the pattern removed every other character."""
    body = _pattern_body(pattern)
    if body is None or not re.fullmatch(r"(?:\[\^(?:\\.|\[:\w+:\]|[^\]\\])+\]|\\[WD])\+?", body, re.S):
        return NONE
    removed = _set_characters(body.removesuffix("+"))
    return NONE if removed is None else safe_classes((ASCII - removed) | set(replacement))


def matches_only_safe_text(pattern):
    """True when a text that matches the whole pattern is safe for every class except code injection."""
    body = _pattern_body(pattern)
    start = re.match(r"\^|\\A", body or "")
    end = re.search(r"(?<!\\)(?:\$|\\[zZ])\Z", body or "")
    if not start or not end:
        return False
    body, position, depth, characters = body[start.end():end.start()], 0, 0, set()
    while position < len(body):
        token = PATTERN_TOKEN.match(body, position)
        if token is None:
            return False
        kind, text = token.lastgroup, token.group()
        if kind == "group":
            depth += -1 if text == ")" else 1
        elif kind == "set":
            found = _set_characters(text)
            if found is None:
                return False
            characters |= found
        elif kind == "escape":
            characters.add(text[1])
        elif kind == "other":
            if text in "^$" or text == "|" and not depth:
                return False
            characters |= set() if text == "|" else {text}
        position = token.end()
    return safe_classes(characters) == ALL - {"code_injection"}


def sanitizer_for(name):
    """Return (neutralized, weak) for a function name, or None."""
    entry = SANITIZERS.get(name)
    if entry is not None:
        return entry
    if name.startswith(("is_", "ctype_")):
        return (ALL, NONE)
    return None


# filter_var()/filter_input() constants
FILTER_VALIDATE_ALL = frozenset({
    "filter_validate_int", "filter_validate_float", "filter_validate_bool",
    "filter_validate_boolean", "filter_validate_ip", "filter_sanitize_number_int",
    "filter_sanitize_number_float",
})
FILTER_SANITIZE_XSS = frozenset({
    "filter_sanitize_special_chars", "filter_sanitize_full_special_chars",
    "filter_sanitize_encoded",
})

# ----------------------------------------------------------------- passthrough
# name -> positions that feed the result (None = every argument,
# ("from", n) = argument n onward).
PASSTHROUGH = {}


def _pass(names, positions=(0,)):
    for name in names.split():
        PASSTHROUGH[name] = positions


_pass("trim ltrim rtrim chop strtolower strtoupper ucfirst ucwords lcfirst substr "
      "mb_substr mb_strtolower mb_strtoupper wp_unslash stripslashes stripcslashes "
      "urldecode rawurldecode base64_decode html_entity_decode htmlspecialchars_decode "
      "json_decode nl2br array_values current reset end strval array_pop array_shift "
      "array_slice array_filter array_unique array_reverse array_keys wordwrap strrev "
      "str_repeat mb_convert_encoding utf8_encode utf8_decode stripslashes_deep "
      "str_split array_flip array_column strstr strrchr")
_pass("str_replace str_ireplace preg_replace", (1, 2))
_pass("pathinfo unserialize maybe_unserialize")
_pass("str_pad", (0, 2))
_pass("explode preg_split", (1,))
_pass("substr_replace array_combine", (0, 1))
_pass("sprintf vsprintf implode join array_merge array_replace wp_parse_args", None)
_pass("array_map", ("from", 1))

# Passthrough functions that neither decode, replace nor insert text. After any other one, a review of a project
# validator no longer holds. array_map keeps it only with one of these as its callback.
REVIEW_KEEPING = frozenset(
    "trim ltrim rtrim chop strtolower strtoupper strval array_values current reset end array_pop array_shift "
    "array_slice array_filter array_unique array_reverse array_merge array_replace array_column sprintf vsprintf "
    "implode join".split())
# Sanitizers that delete text. The rest can form a text that the validator refused: "..<b>/" gives "../".
REVIEW_ENDING = frozenset(
    "strip_tags wp_kses wp_kses_post sanitize_text_field sanitize_user sanitize_file_name esc_url basename".split())
# Builtins that change the value of their argument in place.
VALUE_CHANGES = frozenset({"array_walk", "array_walk_recursive", "array_splice", "settype"})

# Parts of a function name that suggest a validator. They only order the review candidates.
VALIDATOR_NAME_WORDS = (
    "valid", "sanit", "filter", "check", "clean", "esc", "secur", "verify", "safe", "allow", "normal",
)

# What a function does with the array keys of its arguments. The other passthrough functions keep them.
ANY_KEY_FUNCTIONS = frozenset({"array_values", "array_slice", "array_map", "array_reverse"})
RENUMBER_FUNCTIONS = frozenset({"array_merge", "wp_parse_args"})  # string keys stay, integer keys change
# The result is one element, or a text made of the elements.
ELEMENT_FUNCTIONS = frozenset({
    "implode", "join", "sprintf", "vsprintf", "current", "reset", "end", "array_pop", "array_shift",
})
# Every element becomes part of one text or becomes a key.
COLLAPSE_FUNCTIONS = frozenset({"array_flip", "array_combine"})
# Functions that give the elements of argument 0 new keys in place.
ARRAY_REINDEX = frozenset({
    "array_shift", "array_unshift", "array_splice", "array_multisort", "sort", "rsort", "usort", "shuffle",
})

# Other functions that change an array argument in place.
ARRAY_CHANGES = frozenset({
    "array_pop", "array_walk", "array_walk_recursive", "asort", "arsort", "ksort", "krsort", "uasort", "uksort",
    "natsort", "natcasesort",
})

# Functions that write tainted data into a by-reference argument:
# name -> (target argument, source argument)
OUT_PARAMS = {
    "preg_match": (2, 1),
    "preg_match_all": (2, 1),
    "parse_str": (1, 0),
}
# Functions that mix every later argument into the first array argument.
ARRAY_APPEND = frozenset({"array_push", "array_unshift"})

# Calls that never return, so code after them on that path is unreachable.
TERMINATING_FUNCTIONS = frozenset({
    "die", "exit", "wp_die", "wp_send_json", "wp_send_json_error", "wp_send_json_success",
})

# Variable guards that make the guarded variable safe on the validated branch.
GUARD_FUNCTIONS = frozenset({
    "is_numeric", "is_int", "is_integer", "is_long", "is_float", "is_double",
    "is_bool", "ctype_digit", "ctype_alnum", "ctype_alpha", "ctype_xdigit",
    "ctype_lower", "ctype_upper", "ctype_punct", "in_array",
})
GUARD_FILTERS = frozenset({
    "filter_validate_int", "filter_validate_float", "filter_validate_bool",
    "filter_validate_boolean", "filter_validate_ip",
})

# Flags of filter_var() that keep `false` as the result for a rejected value.
FILTER_FLAGS = re.compile(r"(?i)\s*\\?FILTER_FLAG_\w+(?:\s*\|\s*\\?FILTER_FLAG_\w+)*\s*\Z")

# WordPress functions that register a callback -> position of the callback, or of the array that holds it.
CALLBACK_ARGUMENTS = {
    "add_action": 1, "add_filter": 1, "add_shortcode": 1, "register_rest_route": 2,
    "add_menu_page": 4, "add_submenu_page": 5,
}
# Array keys that hold a callback in the options of register_rest_route().
CALLBACK_KEYS = frozenset({"callback", "permission_callback", "validate_callback", "sanitize_callback"})

# Stored values. Calls on the result of a SELECT: one row, all rows, one column of a row, and variables that
# get the columns of each row.
ROW_FETCHES = frozenset(
    "mysqli_fetch_array mysqli_fetch_assoc mysqli_fetch_row mysqli_fetch_object fetch fetch_array fetch_assoc "
    "fetch_row fetch_object fetchobject".split())
ALL_ROW_FETCHES = frozenset("mysqli_fetch_all mysqli_stmt_get_result fetch_all fetchall get_result".split())
COLUMN_FETCHES = frozenset("mysqli_fetch_column fetch_column fetchcolumn".split())
RESULT_BINDS = frozenset("mysqli_stmt_bind_result bind_result".split())

STORED_LIMITATIONS = (
    "Stored cross-site scripting is followed from one write to one read of a database column. A value that is read "
    "from the database and written again, or that goes through $_SESSION, a file or an included file, is not "
    "followed.",
    "An SQL text is read only from string parts and variables of one function: INSERT ... SELECT, UNION, sprintf() "
    "texts and SQL expressions around a value are not followed.",
)

LIMITATIONS = (
    "Taint is tracked per array key. Literal strings, literal integers and class constants are exact "
    "keys, up to 3 levels deep. A loop variable over a fixed list of at most 16 literals is exact too. "
    "Every other key counts as any key of the array.",
    "Properties of $this and self::/static:: are summarised per "
    "class (may-analysis, not per instance) and shared with subclasses; properties of "
    "other objects ($obj->p, $this->other->p) are not followed.",
    "Calls to unknown non-project functions do not propagate taint (precision first).",
    "A method call on a receiver of unknown class, or a call to a function with several "
    "declarations, is followed into each project declaration of that name. These findings "
    "have low confidence and name the assumed target. A call with more than 3 candidates "
    "is not followed.",
    "Path conditions are only recognised for simple type, in_array and literal "
    "comparison guards of a variable or of a literal array key, for a preg_match() of the whole value with a list of "
    "harmless characters, for isset() on a literal array, and for project functions that only "
    "return such a guard; other validation is not evaluated.",
    "An unrestricted upload is reported when the client's file name reaches the target path and no check of the "
    "name or extension is known on that path. A finding has low confidence when the function compares the name or "
    "extension in another way. The scan does not know whether the web server runs PHP in the target folder.",
    "Dynamic features (variable variables, callbacks other than those of array_map, "
    "dynamic includes of project files, values passed through hooks) are not followed. Arguments of the "
    "WordPress login hooks are the only hook arguments treated as sources.",
    "Sanitizer effectiveness is context-insensitive (for example esc_html used "
    "inside a script or attribute context).",
)
