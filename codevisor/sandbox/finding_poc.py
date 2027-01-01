"""Web side of the downloadable proof of concept: build the plan of a confirmed finding, apply the owner's values,
keep them and the owner's script with the revision, and run the PoC in the kept sandbox through the broker.

The plan repeats the request that the dynamic test sent. A finding without a plan gets a starter script for the owner to
edit; its base plan is None. No model writes anything here.
"""

from hashlib import sha256
import json
import re
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

from codevisor.sandbox.confirm_protocol import (CONFIRM_MAX_RESPONSE, PAGE_TEMPLATE, PLACEHOLDER, ROLES,
                                                TEMPLATES)
from codevisor.sandbox.finding_confirm import _call
from codevisor.sandbox import poc_plan

POCS_NAME = ".findings-pocs.json"
POCS_FILE_LIMIT = 8 * 1024 * 1024
RUN_TIMEOUT = 80  # seconds: gunicorn stops a request after 90
REASONS = {
    "not_confirmed": "A proof of concept needs a finding that the dynamic test confirmed.",
    "server_proof": "The proof of this finding is visible only on the server, so a script cannot check it.",
    "needs_token": "The request needs a nonce, and the test found no page that shows it. Run the dynamic test again "
                   "if this result is from an earlier version.",
    "needs_content": "The test put its marker into content of the site. This version does not create content on a "
                     "target.",
    "no_record": "The record of the test is not complete. Run the dynamic test again.",
}
SERVER_PLACEHOLDERS = {"MARKER_SQL", "MARKER_WRITE", "MARKER_SERIALIZED", "MARKER_VALUE"}
REGISTERS_NOTE = "The script registers a new account through the pages of the application. Remove it after the test."
_UNSET = object()
STARTER = Path(__file__).with_name("poc_starter.py")
REQUEST_FIELD = re.compile(r"""\$_(GET|POST|REQUEST|COOKIE)\[['"]([^'"\]]{1,128})['"]\]""")


def _failed(reason):
    return {"plan": None, "values": None, "account": None, "folder": None, "reason": reason}


def build_poc(finding, record, transcript):
    """{"plan", "values", "account", "folder", "reason"}. Without a PoC, plan is None and reason is a key of REASONS.

    `record` is the confirmation record of the finding and `transcript` that of its latest attempt. `values` and
    `account` are for a run in the kept sandbox, and `folder` is the folder of the application there.
    """
    if not isinstance(record, dict) or record.get("result") != "confirmed":
        return _failed("not_confirmed")
    try:
        reason = _spec_problem(record["spec"])
        return _failed(reason) if reason else _build(finding, record, transcript)
    except (TypeError, KeyError, ValueError, AttributeError, IndexError, StopIteration, RecursionError):
        return _failed("no_record")


def _spec_problem(spec):
    """Why the test of this spec cannot become a script, or None."""
    check = spec["oracle"]["kind"]
    used = [set(PLACEHOLDER.findall(param["value"])) for param in spec["params"]]
    if check not in poc_plan.CHECKS or any(names & SERVER_PLACEHOLDERS for names in used):
        return "server_proof"
    if any(names and param["location"] == "attribute" for names, param in zip(used, spec["params"])):
        return "needs_content"
    marker = poc_plan.CHECK_MARKERS.get(check)
    if marker and not any(marker in names for names in used) \
            and any(marker in str(fixture.get("value")) for fixture in spec["fixtures"]):
        return "needs_content"
    return None


def _build(finding, record, transcript):
    spec, check = record["spec"], record["spec"]["oracle"]["kind"]
    environment = record.get("environment") or {}
    sent = next(item["request"] for item in reversed(transcript["requests"]) if item["label"] == "marker")
    if not sent["path"].startswith("/"):
        return _failed("no_record")
    source, shortcode = None, None
    if spec.get("nonce"):
        found = transcript.get("page_token")  # the page where the test saw the nonce
        if not found:
            return _failed("needs_token")
        source = {key: found[key] for key in ("path", "kind", "name", "object")}
        shortcode = found.get("shortcode")
    login = None
    if spec["template"] not in (*TEMPLATES, PAGE_TEMPLATE):
        return _failed("no_record")
    if spec["template"] == PAGE_TEMPLATE:
        platform, role, request = "standalone", "anonymous", _page_request(spec, sent["path"])
        access = record.get("access") or {}
        if access.get("with_login") == "confirmed":
            steps = next(plan["steps"] for plan in spec["login"]["plans"] if plan["source"] == access["source"])
            role, login = "registered", {"registers": True, "steps": steps}
    else:
        platform, role, request = "wordpress", spec["role"], _wordpress_request(spec, sent)
        if role != "anonymous":
            login = {"registers": False, "steps": poc_plan.WORDPRESS_LOGIN}
    request["path"] = quote(request["path"][1:], safe="/%:@!$&'()*+,;=-._~[]")
    if check == "differential_content":
        # The protected text must be the text that the operator gives, not a new token.
        for group in poc_plan.GROUPS:
            if request[group] is not None:
                request[group] = {name: value.replace("{{MARKER}}", "{{EXPECT}}")
                                  for name, value in request[group].items()}
    login, folder, folder_note = _strip_folder(request, login, environment.get("url_path"))
    plan = {
        "schema": poc_plan.SCHEMA, "finding": finding["id"], "class": finding["class"],
        "title": _clean(finding.get("title"), 200), "platform": platform,
        "software": _software(platform, environment), "tested": _tested(environment), "role": role, "login": login,
        "rest_token": spec["template"] == "rest_route" and login is not None, "request": request, "check": check,
        "inputs": poc_plan.needed_inputs(request, check), "page_token": source,
        "preconditions": _preconditions(spec, role, folder_note, shortcode),
    }
    if poc_plan.validate_plan(plan):
        return _failed("no_record")
    used = transcript["values"]
    values = {name: used["MARKER" if name == "EXPECT" else name] for name in plan["inputs"]}
    return {"plan": plan, "values": values, "account": sandbox_account(plan, record), "folder": folder,
            "reason": None}


def starter_script(finding, web_root):
    """The script that the editor shows for a finding without a plan. The page and the field are a first guess.

    `web_root` is the page folder of a standalone application, or None when no page address is known."""
    source, sink = finding.get("source") or {}, finding.get("sink") or {}
    method, field = "GET", None
    found = REQUEST_FIELD.search(str(source.get("label") or ""))
    if found:
        method, field = "POST" if found[1] == "POST" else "GET", found[2]
    root = "/".join(part for part in ("source", web_root) if part) + "/"
    path = str(source.get("path") or "")
    request = {"method": method, "path": path[len(root):] if web_root is not None and path.startswith(root) else ""}
    if field:
        group = {"POST": "body", "COOKIE": "cookies"}.get(found[1], "query")
        request[group] = {field: "cvm-test"}
    place = lambda item: ":".join(str(part) for part in (
        item.get("path"), (item.get("span") or {}).get("start_line")) if part is not None)
    about = {"id": finding["id"], "title": _clean(finding.get("title"), 200),
             "source": _clean(place(source), 400), "sink": _clean(place(sink), 400)}
    text = STARTER.read_text(encoding="utf-8")
    for name, value in (("FINDING", about), ("REQUEST", request)):
        text = text.replace("\n%s = None\n" % name, "\n%s = %s\n" % (name, poc_plan.literal(value)))
    return text


# Sends one request that the operator changed in the request list of the editor. script_recorder.py notes the answer.
SEND_ONE = """import http.client

REQUEST = None

connection = http.client.HTTPConnection("wp", timeout=20)
connection.request(REQUEST["method"], REQUEST["path"], REQUEST["body"].encode("utf-8") or None, dict(REQUEST["headers"]))
connection.getresponse().read()
"""
SENT_BODY = 32 * 1024
# http.client writes these itself. A wrong length would only break the request.
OWN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "accept-encoding"}


def request_script(request):
    """The script that sends one changed request in the sandbox. Raises ValueError with a sentence for the operator."""
    if not isinstance(request, dict) or set(request) != {"method", "path", "headers", "body"}:
        raise ValueError("The request is not complete.")
    method, path, headers, body = (request[key] for key in ("method", "path", "headers", "body"))
    if not isinstance(method, str) or not re.fullmatch(r"[A-Z]{1,20}", method):
        raise ValueError("The method must have capital letters only, for example POST.")
    if not isinstance(path, str) or not re.fullmatch(r"/[!-~]{0,3999}", path):
        raise ValueError("The page must start with / and have no spaces.")
    if not isinstance(body, str) or len(body.encode("utf-8", "replace")) > SENT_BODY:
        raise ValueError("The body is larger than %d KiB." % (SENT_BODY // 1024))
    if not isinstance(headers, list) or len(headers) > 30:
        raise ValueError("A request can have at most 30 headers.")
    for header in headers:
        if not isinstance(header, list) or len(header) != 2 or not all(isinstance(part, str) for part in header) \
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", header[0]) \
                or not re.fullmatch(r"[ -~]{0,4000}", header[1]):
            raise ValueError("Write each header on one line as Name: value.")
    kept = {**request, "headers": [header for header in headers if header[0].lower() not in OWN_HEADERS],
            "body": body.encode("utf-8", "replace").decode("utf-8")}
    return SEND_ONE.replace("\nREQUEST = None\n", "\nREQUEST = %s\n" % poc_plan.literal(kept))


def _wordpress_request(spec, sent):
    """The request of the test with its placeholders still in place."""
    from codevisor.sandbox import confirm_harness  # only here: the harness is large and the web service seldom needs it
    path, shortcode_post = sent["path"], None
    if spec["template"] == "shortcode_render":
        post = sent["query"].get("p")
        if path == "/" and post and "p" not in [param["name"] for param in spec["params"]]:
            path += "?p=" + quote(post)
        shortcode_post = (0, path)
    sandbox = SimpleNamespace(pretty_permalinks=path.startswith("/wp-json/"))
    # The harness puts the session's nonce into the request. Here the script reads it from a page of the target.
    nonces = {spec["nonce"]["action"]: "{{TOKEN}}"} if spec.get("nonce") else {}
    request = confirm_harness.build_request(sandbox, spec, {}, {"cookies": {}, "nonces": nonces}, "marker",
                                            shortcode_post)
    return {key: request[key] for key in ("method", "path", "query", "body", "json")}


def _page_request(spec, path):
    """The fields of a page test, grouped as confirm_harness.PageRun.send groups them."""
    fields = {"query": {}, "body": {}}
    for param in spec["params"]:
        fields[param["location"]][param["name"]] = param["value"]
    return {"method": spec["method"], "path": path, "query": fields["query"],
            "body": fields["body"] if spec["method"] == "POST" else None, "json": None}


def _strip_folder(request, login, url_path):
    """The sandbox serves the application in its URL folder. A target's address has the folder, so the plan does not.

    Returns (login, folder for a run in the sandbox, precondition or None)."""
    if not url_path:
        return login, "", None
    prefix = quote(url_path, safe="/") + "/"
    steps = login["steps"] if login else []
    if request["path"].startswith(prefix) and all(step["path"].startswith(prefix) for step in steps):
        stripped = [dict(step, path=step["path"][len(prefix):]) for step in steps]
        # A step cannot name the start page or begin with a query, so then the folder stays.
        if not login or not poc_plan.protocol.login_steps_problem(stripped):
            request["path"] = request["path"][len(prefix):]
            return login and dict(login, steps=stripped), url_path + "/", None
    return login, "", "Give --target as the address of the server, not of the folder %s." % url_path


def _clean(text, limit):
    """Text from uploaded code as one bounded line without control or format characters."""
    text = "".join(char if poc_plan.clean_text(char, 1) else " " for char in str(text or "")[:limit * 4])
    return " ".join(text.split())[:limit]


def _software(platform, environment):
    if platform == "standalone":
        return "Standalone application"
    plugin = environment.get("plugin") or {}
    return _clean("%s %s" % (plugin.get("name") or "WordPress plugin", plugin.get("version") or ""), 200)


def _tested(environment):
    names = (("wordpress", "WordPress"), ("php", "PHP"), ("mariadb", "MariaDB"))
    return _clean(", ".join("%s %s" % (name, environment[key]) for key, name in names if environment.get(key)), 200)


def _role_note(role):
    return "The target needs an account with the role %s. Give it with --user." % role


def _preconditions(spec, role, folder_note, token_shortcode):
    """What a target needs that the test created in the sandbox."""
    notes = [folder_note] if folder_note else []
    if token_shortcode:
        notes.append("A published page of the target has the shortcode [%s]. Give its path with --token-page."
                     % token_shortcode)
    if role == "registered":
        notes.append(REGISTERS_NOTE)
    elif role != "anonymous":
        notes.append(_role_note(role))
    if spec["template"] == "shortcode_render":
        attributes = "".join(' %s="%s"' % (param["name"], param["value"])
                             for param in spec["params"] if param["location"] == "attribute")
        notes.append("A published page of the target has the shortcode [%s%s]. Set the path to that page."
                     % (spec["shortcode"], attributes))
    for fixture in spec["fixtures"]:
        kind = fixture["kind"]
        value = fixture["value"]
        if spec["oracle"]["kind"] == "differential_content":
            value = str(value).replace("{{MARKER}}", "<the text of --expect>")
        if kind == "create_post":
            notes.append("A post with the status %s has this content: %s" % (fixture["status"], value))
        elif kind == "create_protected_post":
            notes.append("A password-protected post has this content: %s" % value)
        elif kind == "set_option":
            notes.append("The option %s has the value %s" % (fixture["name"], value))
        else:
            notes.append("The option %s has the key %s with the value %s" % (fixture["name"], fixture["key"], value))
    if any("{{POST_ID}}" in param["value"] for param in spec["params"]):
        notes.append("Give the ID of that post with --post-id.")
    for item in spec.get("conditions") or ():
        notes.append("The test does not control this condition: %s (%s line %s)"
                     % (item["text"], item["path"], item["line"]))
    return [_clean(note, 400) for note in notes[:poc_plan.MAX_PRECONDITIONS]]


def sandbox_account(plan, record):
    """The account of the plan's role in the open kept sandbox, or None when the run needs none or there is none."""
    sandbox = record.get("sandbox")
    if not plan["login"] or plan["login"]["registers"] or not isinstance(sandbox, dict) \
            or sandbox.get("state") != "open":
        return None
    return next(({"user": item["user"], "password": item["password"]}
                 for item in sandbox.get("logins") or () if item.get("role") == plan["role"]), None)


def poc_request(run_id, plan, values, account, folder, script=None):
    """The run request for the sandbox. Values that the edited plan no longer uses are left out. `script` is the
    owner's edited text; None runs the file of the plan. Without a plan there must be a script."""
    if plan is None:
        return {"run_id": run_id, "plan": None, "values": {}, "account": None, "folder": folder or "",
                "script": script}
    existing = plan["login"] is not None and not plan["login"]["registers"]
    return {"run_id": run_id, "plan": plan,
            "values": {name: values[name] for name in plan["inputs"] if name in (values or {})},
            "account": account if existing else None, "folder": folder or "", "script": script}


# The owner's values ------------------------------------------------------------------------------------------

def edit_plan(base, form):
    """The base plan with the values of the form. Raises ValueError with a sentence for the owner.

    Form keys: method, path, token_path, role (WordPress only) and field_<group>_<index>, in the field order of the
    base plan.
    Fields are never added or removed."""
    plan = json.loads(json.dumps(base))
    request = plan["request"]
    for group in poc_plan.GROUPS:
        for index, name in enumerate(request[group] or ()):
            value = form.get("field_%s_%d" % (group, index))
            if value is not None:
                request[group][name] = value.replace("\r\n", "\n")
    for key in ("method", "path"):
        if form.get(key) is not None:
            request[key] = form.get(key)
    if request["method"] == "GET":  # a GET request has no body, so its fields go into the query
        for group in ("body", "json"):
            request["query"].update(request[group] or {})
            request[group] = None
    if plan["page_token"] is not None:
        if form.get("token_path") is not None:
            plan["page_token"]["path"] = form.get("token_path")
        if not any("{{TOKEN}}" in value for value in poc_plan.request_values(request)):
            plan["page_token"] = None  # the owner removed the nonce from the request
    role = form.get("role")
    if plan["platform"] == "wordpress" and role is not None and role != plan["role"]:
        rest = request["path"].startswith("wp-json/") or "rest_route" in request["query"]
        notes = [note for note in plan["preconditions"] if note != _role_note(plan["role"])]
        if role in ROLES and role != "anonymous":
            notes.insert(0, _role_note(role))
        plan.update(role=role, rest_token=rest and role != "anonymous", preconditions=notes,
                    login=None if role == "anonymous" else {"registers": False, "steps": poc_plan.WORDPRESS_LOGIN})
    plan["inputs"] = poc_plan.needed_inputs(request, plan["check"])
    problem = poc_plan.validate_plan(plan)
    if problem:
        raise ValueError(problem)
    return plan


# Saved edits and checks --------------------------------------------------------------------------------------

def _base_digest(base):
    return sha256(json.dumps(base, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def read_pocs(folder):
    """{finding id: {"base", "plan", "check", "script", "script_base", "script_check"}} or {}.

    Entries of an earlier version do not have the script keys."""
    try:
        path = Path(folder) / POCS_NAME
        if path.is_symlink():
            return {}
        document = json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(document, dict) or document.get("schema") != 1 or not isinstance(document.get("findings"), dict):
        return {}
    return document["findings"]


def _matches(base, entry):
    return isinstance(entry, dict) and entry.get("base") == _base_digest(base)


def current_plan(base, entry):
    """(plan, edited). The saved edit counts only for the same base plan."""
    if _matches(base, entry):
        plan = entry.get("plan")
        if plan is not None and poc_plan.validate_plan(plan) is None:
            return plan, plan != base
    return base, False


def _check(check):
    return check if isinstance(check, dict) and check.get("state") in poc_plan.POC_STATES else None


def current_check(base, entry):
    """The last run in the sandbox of a PoC of this base plan, or None."""
    return _check(entry.get("check")) if _matches(base, entry) else None


def current_script(base, entry):
    """(the owner's edited script or None, outdated). Outdated: the base plan changed after the edit."""
    script = entry.get("script") if isinstance(entry, dict) else None
    if script is None or poc_plan.script_problem(script):
        return None, False
    return script, entry.get("script_base") != _base_digest(base)


def current_script_check(base, entry):
    """The last run of the edited script since the base plan changed, or None."""
    return _check(entry.get("script_check")) if _matches(base, entry) else None


def save_poc(store, name, owner, finding, base, plan=_UNSET, check=_UNSET, script=_UNSET, script_check=_UNSET):
    """Save the given parts. A new base plan drops the earlier plan and checks, but keeps the edited script.

    script=None removes the edit and its check. Raises ValueError when the edited scripts fill the file."""
    def build(path):
        found = read_pocs(path.parent)
        digest = _base_digest(base)
        entry = found.pop(finding, None)
        old = entry if isinstance(entry, dict) else {}
        if not _matches(base, entry):
            entry = {"base": digest, "plan": None, "check": None, "script": old.get("script"),
                     "script_base": old.get("script_base"), "script_check": None}
        if plan is not _UNSET:
            entry["plan"] = plan
        if check is not _UNSET:
            entry["check"] = check
        if script is not _UNSET:
            if script is None:
                entry.update(script=None, script_base=None, script_check=None)
            elif script != entry.get("script"):  # an unchanged text keeps the base that it was edited from
                entry.update(script=script, script_base=digest)
        if script_check is not _UNSET:
            entry["script_check"] = script_check
        found[finding] = entry
        while True:
            data = json.dumps({"schema": 1, "findings": found}, separators=(",", ":")).encode("utf-8")
            if len(data) <= POCS_FILE_LIMIT:
                return data
            # The finding that was not saved for the longest time goes first, but never one with an edited script.
            oldest = next((key for key, value in found.items() if key != finding
                           and not (isinstance(value, dict) and value.get("script"))), None)
            if oldest is None:
                raise ValueError("The edited scripts of this revision are too large. Reset one of them first.")
            del found[oldest]

    store.update_private_artifact(name, owner, POCS_NAME, build)


# The run -----------------------------------------------------------------------------------------------------

def run_poc(socket_path, request):
    """Run the PoC in the kept sandbox: the result, or "unavailable", "busy" or "failed"."""
    if not socket_path:
        return "unavailable"
    status, payload = _call(socket_path, "POST", "/confirm/poc", request, {}, CONFIRM_MAX_RESPONSE, RUN_TIMEOUT)
    if status == 200:
        try:
            return poc_plan.validate_poc_result(payload, request["run_id"])
        except (ValueError, TypeError, KeyError):
            return "failed"
    if status == 503:
        return "busy"
    return "unavailable" if status in (0, 404) else "failed"
