"""Contract of a downloadable proof of concept (PoC).

A PoC is the reviewed library source in poc_script.py plus one data literal, the plan. The plan comes from uploaded
source code, so it is untrusted data: it is validated here and appears in the file only inside that literal. A run
request can also carry a script of the operator, with or without a plan; it runs only in the locked PoC container. The web service,
the broker and the sandbox service import this module; it needs only the standard library and confirm_protocol.
"""

import hashlib
import json
from pathlib import Path
import re
import unicodedata

from codevisor.sandbox import confirm_protocol as protocol

SCHEMA = 1
SCRIPT = Path(__file__).with_name("poc_script.py")  # read only by render(); the broker image does not have it
PLAN_LINE = "\nPLAN = None\n"
PLAN_LIMIT = 48 * 1024  # bytes as JSON, so a run request stays below the confirmation request limit
POC_TIMEOUT = 60  # seconds for the script
POC_OUTPUT = 20000  # characters of its output
SCRIPT_LIMIT = 64 * 1024  # UTF-8 bytes of a script that the operator edited
POC_MAX_REQUEST = 256 * 1024  # bytes of a run request as JSON
# finished: an edited script ended by itself; CodeVisor does not judge it. missing: no such kept sandbox.
POC_STATES = ("reproduced", "not_reproduced", "finished", "error", "timeout", "missing")

CHECKS = ("html_marker", "redirect", "file_read", "differential_content")
INPUTS = ("POST_ID", "MARKER_FILE", "EXPECT")
# Placeholders in request values. EXPECT is legal only for the check differential_content.
PLACEHOLDERS = ("MARKER", "MARKER_TAG", "MARKER_URL", "NEW_VALUE", "POST_ID", "MARKER_FILE", "EXPECT", "TOKEN")
TOKEN_KINDS = ("field", "script", "query")  # where the script reads the nonce on a page
CHECK_MARKERS = {"html_marker": "MARKER_TAG", "redirect": "MARKER_URL", "file_read": "MARKER_FILE"}
PLATFORMS = ("wordpress", "standalone")
WORDPRESS_LOGIN = [{"method": "POST", "path": "wp-login.php",
                    "params": [{"name": "log", "value": "{{LOGIN_NAME}}"},
                               {"name": "pwd", "value": "{{LOGIN_PASSWORD}}"}]}]

PLAN_KEYS = {"schema", "finding", "class", "title", "platform", "software", "tested", "role", "login", "rest_token",
             "request", "check", "inputs", "preconditions", "page_token"}
REQUEST_KEYS = {"method", "path", "query", "body", "json"}
GROUPS = ("query", "body", "json")
MAX_FIELDS = 60
MAX_PRECONDITIONS = 20
CLASS_NAME = re.compile(r"[a-z0-9_]{1,64}")
# Printable ASCII without ?, # and backslash, and no ":" in the first segment (it would read as a scheme).
PATH = re.compile(r"(?![^/]*:)(?!/)[!-~]{0,400}")
DOT_SEGMENT = re.compile(r"(?:^|/)(?:\.|%2e){1,2}(?:/|$)", re.IGNORECASE)
SCRIPT_OBJECT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}")


def clean_text(value, limit, breaks=""):
    """A bounded string without control, format or unassigned characters, except those in `breaks`."""
    return isinstance(value, str) and len(value) <= limit and all(
        unicodedata.category(char) not in {"Cc", "Cf", "Cs", "Co", "Cn"} or char in breaks for char in value)


def request_values(request):
    """All field values of a plan's request."""
    return [value for group in GROUPS for value in (request[group] or {}).values()]


def needed_inputs(request, check):
    """What the operator must supply for a target."""
    used = set(protocol.PLACEHOLDER.findall(" ".join(request_values(request))))
    if check in ("file_read", "differential_content"):
        used.add("EXPECT")
    return [name for name in INPUTS if name in used]


def _token_problem(source):
    """The page that shows the nonce: null, or {"path", "kind", "name", "object"}."""
    if not isinstance(source, dict) or set(source) != {"path", "kind", "name", "object"} \
            or source["kind"] not in TOKEN_KINDS or not clean_text(source["name"], 64) \
            or not protocol.PARAM_NAME.fullmatch(source["name"]):
        return "The source of the nonce is not usable."
    name = source["object"]
    if name is not None and (source["kind"] != "script" or not isinstance(name, str)
                             or not SCRIPT_OBJECT.fullmatch(name)):
        return "The script object of the nonce is not usable."
    path = source["path"]
    # Unlike a request path, this one can have a query.
    page = path.partition("?")[0] if isinstance(path, str) else ""
    if not isinstance(path, str) or len(path) > 300 or not re.fullmatch(r"[!-~]*", path) or not PATH.fullmatch(page) \
            or any(part in path for part in ("#", "\\", "//", "..", "{{")) or DOT_SEGMENT.search(page):
        return "The token page must be a page of the application, without a host or \"..\"."
    return None


def _request_problem(request, check):
    if not isinstance(request, dict) or set(request) != REQUEST_KEYS:
        return "The request of the PoC is not complete."
    if request["method"] not in protocol.METHODS:
        return "The method must be one of %s." % ", ".join(protocol.METHODS)
    path = request["path"]
    if not isinstance(path, str) or not PATH.fullmatch(path) or any(part in path for part in ("?", "#", "\\", "//",
                                                                                            "..", "{{")) \
            or DOT_SEGMENT.search(path):
        return "The path must be a page of the application, without a host, a query or \"..\"."
    for group in GROUPS:
        fields = request[group]
        if fields is None and group != "query":
            continue
        if not isinstance(fields, dict) or len(fields) > MAX_FIELDS:
            return "The request has more than %d fields or an unusable group." % MAX_FIELDS
        for name, value in fields.items():
            if not clean_text(name, 128) or not (protocol.PARAM_NAME.fullmatch(name)
                                                 or protocol.FIELD_NAME.fullmatch(name)):
                return "A field name of the request is not usable."
            if not clean_text(value, protocol.LIMITS["param_value"], "\t\r\n"):
                return "The value of field %s is too long or has control characters." % name[:64]
            unknown = set(protocol.PLACEHOLDER.findall(value)) - set(PLACEHOLDERS)
            if check != "differential_content" and "{{EXPECT}}" in value:
                unknown.add("EXPECT")
            if unknown:
                return "The field %s has an unknown placeholder." % name[:64]
    if request["body"] is not None and request["json"] is not None:
        return "The request cannot have a form body and a JSON body."
    if request["method"] == "GET" and (request["body"] is not None or request["json"] is not None):
        return "A GET request has no body."
    return None


def _plan_problem(plan):
    if not isinstance(plan, dict) or set(plan) != PLAN_KEYS or type(plan["schema"]) is not int \
            or plan["schema"] != SCHEMA:
        return "The PoC plan is not complete."
    if not isinstance(plan["finding"], str) or not protocol.FINDING_ID.fullmatch(plan["finding"]) \
            or not isinstance(plan["class"], str) or not CLASS_NAME.fullmatch(plan["class"]):
        return "The PoC plan does not name a finding."
    if not all(clean_text(plan[key], 200) for key in ("title", "software", "tested")):
        return "A text of the PoC plan is not usable."
    platform, role, login = plan["platform"], plan["role"], plan["login"]
    if platform not in PLATFORMS:
        return "The platform of the PoC is not known."
    if role not in (protocol.ROLES if platform == "wordpress" else ("anonymous", "registered")):
        return "The role is not usable for this application."
    if (login is None) != (role == "anonymous"):
        return "The login of the PoC does not fit its role."
    if login is not None:
        if not isinstance(login, dict) or set(login) != {"registers", "steps"} or type(login["registers"]) is not bool:
            return "The login of the PoC is not usable."
        problem = protocol.login_steps_problem(login["steps"])
        if problem:
            return problem
    if type(plan["rest_token"]) is not bool or plan["rest_token"] and (platform != "wordpress" or login is None):
        return "The REST token setting of the PoC is not usable."
    check = plan["check"]
    if check not in CHECKS:
        return "The check of the PoC is not known."
    problem = _request_problem(plan["request"], check)
    if problem:
        return problem
    marker = CHECK_MARKERS.get(check)
    if marker and not any("{{%s}}" % marker in value for value in request_values(plan["request"])):
        return "One field must hold {{%s}}, because the check looks for it." % marker
    source = plan["page_token"]
    if (source is not None) != any("{{TOKEN}}" in value for value in request_values(plan["request"])):
        return "A field holds {{TOKEN}} only when the PoC knows the page that shows the nonce, and the other way round."
    if source is not None:
        problem = _token_problem(source)
        if problem:
            return problem
    if plan["inputs"] != needed_inputs(plan["request"], check):
        return "The inputs of the PoC do not fit its request."
    preconditions = plan["preconditions"]
    if not isinstance(preconditions, list) or len(preconditions) > MAX_PRECONDITIONS \
            or not all(clean_text(item, 400) for item in preconditions):
        return "The preconditions of the PoC are not usable."
    if len(json.dumps(plan)) > PLAN_LIMIT:
        return "The PoC plan is too large."
    return None


def validate_plan(plan):
    """None, or a short sentence for the owner. Never raises."""
    try:
        return _plan_problem(plan)
    except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
        return "The PoC plan is malformed."


def literal(value, pad=""):
    """A readable Python literal of plan data with sorted keys. ascii() escapes every string into pure ASCII."""
    inner = pad + "    "
    if isinstance(value, dict) and value:
        rows = ["%s%s: %s," % (inner, ascii(key), literal(value[key], inner)) for key in sorted(value)]
        return "{\n%s\n%s}" % ("\n".join(rows), pad)
    if isinstance(value, list) and value:
        rows = ["%s%s," % (inner, literal(item, inner)) for item in value]
        return "[\n%s\n%s]" % ("\n".join(rows), pad)
    return ascii(value)


def render(plan):
    """The text of the PoC file. The same plan gives the same bytes. Raises ValueError for an invalid plan."""
    problem = validate_plan(plan)
    if problem:
        raise ValueError(problem)
    source = SCRIPT.read_text(encoding="utf-8")
    if source.splitlines().count(PLAN_LINE.strip()) != 1 or PLAN_LINE not in source:
        raise ValueError("The PoC library has no single plan line.")
    return source.replace(PLAN_LINE, "\nPLAN = %s\n" % literal(plan))


def script_digest(plan):
    return hashlib.sha256(render(plan).encode("utf-8")).hexdigest()


def script_problem(script):
    """None, or a sentence: why this edited script cannot be saved or run. Never raises."""
    if not isinstance(script, str) or not script.strip():
        return "The script is empty."
    try:
        size = len(script.encode("utf-8"))
    except UnicodeEncodeError:
        return "The script has characters that are not text."
    if "\x00" in script:
        return "The script has a NUL character."
    if size > SCRIPT_LIMIT:
        return "The script is larger than %d KiB." % (SCRIPT_LIMIT // 1024)
    return None


def validate_poc_request(request):
    """None, or a sentence: why this run request is not usable. Never raises."""
    try:
        if not isinstance(request, dict) or set(request) != {"run_id", "plan", "values", "account", "folder", "script"}:
            return "The PoC request is not complete."
        if not isinstance(request["run_id"], str) or not protocol.RUN_ID.fullmatch(request["run_id"]):
            return "The PoC request does not name a sandbox."
        plan, values, account, folder = (request[key] for key in ("plan", "values", "account", "folder"))
        # Only an operator's script can run without a plan: a finding without a confirmed test has none.
        problem = validate_plan(plan) if plan is not None or request["script"] is None else None
        if problem:
            return problem
        if not isinstance(values, dict) or set(values) != set(plan["inputs"] if plan else ()):
            return "The values of the PoC run do not fit the plan."
        for name, value in values.items():
            if not value or not clean_text(value, protocol.LIMITS["param_value"]) \
                    or name == "POST_ID" and not re.fullmatch(r"[0-9]{1,20}", value) \
                    or name == "MARKER_FILE" and not value.startswith("/"):
                return "The value of %s is not usable." % name
        if plan and plan["login"] is not None and not plan["login"]["registers"]:
            if not isinstance(account, dict) or set(account) != {"user", "password"} \
                    or not protocol.APP_LOGIN_NAME.fullmatch(account["user"]) \
                    or not protocol.LOGIN_PASSWORD.fullmatch(account["password"]):
                return "The PoC run needs a test account of the sandbox."
        elif account is not None:
            return "The PoC run uses no existing account."
        if folder != "" and (plan and plan["platform"] != "standalone" or not protocol.SITE_PATH.fullmatch(folder)):
            return "The folder of the PoC run is not usable."
        if request["script"] is not None:
            problem = script_problem(request["script"])
            if problem:
                return problem
        # JSON escapes can make a script several times larger than its UTF-8 form.
        if len(json.dumps(request, separators=(",", ":"))) > POC_MAX_REQUEST:
            return "The run request is too large. Make the script smaller."
        return None
    except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
        return "The PoC request is malformed."


# The HTTP requests of a script, as script_recorder.py notes them. They come from a container that runs the operator's
# script, so each part is checked and cut. Studio shows them as text only.
MAX_REQUESTS = 25
REQUESTS_LIMIT = 384 * 1024  # characters of all requests of one run as JSON
SAVED_REQUESTS = 96 * 1024  # the same for the saved last run
REQUEST_TEXTS = {"method": 20, "url": 4000, "body": 16 * 1024, "response": 200 * 1024, "error": 300}


def _pairs(value):
    if not isinstance(value, list):
        raise ValueError("Malformed headers")
    return [[str(name)[:100], str(text)[:1000]] for name, text in value][:30]


def clean_requests(notes, limit=REQUESTS_LIMIT):
    """The usable notes, cut to `limit`: first all long answers to the same length, then the later requests."""
    found = []
    for note in notes[:MAX_REQUESTS] if isinstance(notes, list) else ():
        try:
            item = {name: str(note[name])[:limit] for name, limit in REQUEST_TEXTS.items()}
            item.update({name: note[name] is True for name in ("body_cut", "response_cut")},
                        headers=_pairs(note["headers"]), response_headers=_pairs(note["response_headers"]),
                        status=note["status"] if type(note["status"]) is int and 0 <= note["status"] <= 999 else None,
                        ms=note["ms"] if type(note["ms"]) is int and 0 <= note["ms"] <= 10 ** 6 else 0)
        except (TypeError, KeyError, ValueError):
            continue
        found.append(item)
    length = REQUEST_TEXTS["response"]
    while len(json.dumps(found)) > limit:
        if length:
            length = length // 2 if length > 256 else 0
            for item in found:
                if len(item["response"]) > length:
                    item.update(response=item["response"][:length], response_cut=True)
        else:
            found.pop()
    return found


def make_poc_result(run_id, state, output="", script_sha256=None, duration_ms=None, exit_code=None, requests=()):
    result = {"run_id": run_id, "state": state, "output": str(output)[:POC_OUTPUT], "script_sha256": script_sha256,
              "duration_ms": duration_ms, "exit_code": exit_code, "requests": clean_requests(list(requests))}
    return validate_poc_result(result, run_id)


def validate_poc_result(result, run_id):
    """The result, or ValueError."""
    if not isinstance(result, dict) or set(result) != {"run_id", "state", "output", "script_sha256", "duration_ms",
                                                      "exit_code", "requests"} \
            or result["requests"] != clean_requests(result["requests"]) \
            or result["run_id"] != run_id or result["state"] not in POC_STATES \
            or not isinstance(result["output"], str) or len(result["output"]) > POC_OUTPUT:
        raise ValueError("Malformed PoC result")
    digest, duration, code = result["script_sha256"], result["duration_ms"], result["exit_code"]
    if code is not None and (type(code) is not int or not -255 <= code <= 255) \
            or digest is not None and (not isinstance(digest, str) or not protocol.SHA256.fullmatch(digest)) \
            or duration is not None and (type(duration) is not int or not 0 <= duration <= 10 ** 9):
        raise ValueError("Malformed PoC result")
    return result
