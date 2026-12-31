#!/usr/bin/env python3
"""CodeVisor proof of concept (PoC) for one finding. It needs Python 3 only.

Use it only on systems that you are authorised to test.

    python poc.py --target http://host/folder/ [--user NAME] [--post-id N] [--file PATH] [--expect TEXT]
                  [--token-page PATH] [--login-step N] [--yes]
    python poc.py --show-plan

The PLAN value below is the data of this finding. The code is the same for each finding. The script logs in when the
finding needs it, reads a page token (nonce) from a page when the request needs one, sends a control request and a
marker request, and compares the answers. The markers are inert.

A password comes from the environment variable POC_PASSWORD or from a prompt, never from the command line.
The script removes nothing from the target. It lists what it created.
Exit code: 0 reproduced, 1 not reproduced, 2 error or wrong usage.
"""

import argparse
import getpass
import html.parser
import http.client
import http.cookiejar
import json
import os
import re
import secrets
import string
import sys
import urllib.error
import urllib.parse
import urllib.request

PLAN = None

TIMEOUT = 20
MAX_BODY = 2 * 1024 * 1024
MAX_FORMS = 50
MAX_HIDDEN_VALUE = 512
MAX_LOGIN_PARAMS = 40
PLACEHOLDER = re.compile(r"\{\{([A-Z_]+)\}\}")
NONCE = r"[0-9a-f]{10}(?![A-Za-z0-9_])"  # a WordPress nonce or REST token
INPUT_OPTIONS = {"POST_ID": "--post-id", "MARKER_FILE": "--file", "EXPECT": "--expect"}


class PocError(Exception):
    """The script cannot continue. The message is safe to print."""


def say(text):
    print(text, flush=True)


# --- HTTP -------------------------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Session:
    """Requests to one application. Cookies stay between requests. Redirects are never followed."""

    def __init__(self, target):
        try:
            parts = urllib.parse.urlsplit(target)
            usable = parts.scheme in ("http", "https") and parts.hostname and parts.port != 0 \
                and "@" not in parts.netloc and not parts.query and not parts.fragment \
                and target.isascii() and target.isprintable() and " " not in target
        except ValueError:
            usable = False
        if not usable:
            raise PocError("--target must be an http or https address, for example http://host/folder/")
        # The base ends with "/", so a path that is added to it cannot change the host.
        self.base = "%s://%s%s/" % (parts.scheme, parts.netloc, parts.path.rstrip("/"))
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPCookieProcessor(self.cookies))
        self.token = None  # the WordPress REST token, when the request needs it
        self.changes = []  # sent requests that can have stored data

    def url(self, path, query=None):
        url = self.base + urllib.parse.quote(path, safe="/%?:@!$&'()*+,;=-._~")
        if query:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(query)
        return url

    def request(self, method, path, query=None, body=None, json_body=None, headers=None):
        """Send one request. Returns {"status", "headers" (lower-case names), "body" (text)}."""
        headers = dict(headers or {}, **{"User-Agent": "codevisor-poc"})
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode()
            headers["Content-Type"] = "application/json"
        elif body is not None:
            data = urllib.parse.urlencode(body).encode()
        elif method != "GET":
            data = b""
        url = self.url(path, query)
        shown = self.url(path)  # without the query, which can hold the page token
        try:
            request = urllib.request.Request(url, data=data, headers=headers, method=method)
            if method != "GET":
                self.changes.append("%s %s" % (method, shown))
            try:
                response = self.opener.open(request, timeout=TIMEOUT)
            except urllib.error.HTTPError as error:  # a 3xx, 4xx or 5xx answer
                response = error
            with response:
                return {"status": response.code,
                        "headers": {name.lower(): value for name, value in response.headers.items()},
                        "body": response.read(MAX_BODY).decode("utf-8", "replace")}
        except (OSError, ValueError, http.client.HTTPException) as error:
            raise PocError("The request to %s failed: %s" % (ascii(shown[:200]), ascii(str(error)[:200])))


# --- forms ------------------------------------------------------------------------------------------------------

class _Forms(html.parser.HTMLParser):
    """The forms of a page: the names of the fields, and the hidden fields with their values."""

    def __init__(self):
        super().__init__()
        self.forms, self.current = [], None

    def handle_starttag(self, tag, attrs):
        if tag == "form" and len(self.forms) < MAX_FORMS:
            self.current = {"names": set(), "hidden": {}}
            self.forms.append(self.current)
        elif tag in ("input", "select", "textarea", "button") and self.current is not None:
            fields = dict(attrs)
            name = fields.get("name")
            if name:
                self.current["names"].add(name)
                value = fields.get("value") or ""
                if (fields.get("type") or "").lower() == "hidden" and len(name) <= 128 \
                        and len(value) <= MAX_HIDDEN_VALUE:
                    self.current["hidden"][name] = value

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


def hidden_fields(page, names):
    """The hidden fields, such as a CSRF token, of the form that shares the most field names with a login step."""
    reader = _Forms()
    try:
        reader.feed(page)
    except (AssertionError, ValueError):
        return {}
    best = max(reader.forms, key=lambda form: len(form["names"] & names), default=None)
    return best["hidden"] if best and best["names"] & names else {}


class _Inputs(html.parser.HTMLParser):
    """The name and value of each input element of a page."""

    def __init__(self):
        super().__init__()
        self.inputs = []

    def handle_starttag(self, tag, attrs):
        if tag == "input":
            fields = dict(attrs)
            self.inputs.append((fields.get("name") or "", fields.get("value") or ""))


def input_fields(page):
    reader = _Inputs()
    try:
        reader.feed(page)
    except (AssertionError, ValueError):
        pass
    return reader.inputs


def find_token(page, source):
    """The page token that `source` describes: the first match in the page, or None.

    source["kind"] is "field" (an input element), "script" (NAME: "token" in inline JavaScript, after the assignment
    of source["object"] when there is one) or "query" (NAME=token in a link)."""
    name = source["name"]
    if source["kind"] == "field":
        return next((value for field, value in input_fields(page) if field == name and re.fullmatch(NONCE, value)),
                    None)
    if source["kind"] == "query":
        pattern = r"(?:[?&]|&amp;|&#0?38;)%s=(%s)" % (re.escape(name), NONCE)
    else:
        pattern = r"""(?<![A-Za-z0-9_$])%s["']?\s*[:=]\s*["']?(%s)""" % (re.escape(name), NONCE)
        if source["object"]:
            owner = re.escape(source["object"])
            start = re.search(r"(?<![A-Za-z0-9_$])(?:var\s+%s\s*=|%s\s*=\s*\{)" % (owner, owner), page)
            if start is None:
                return None
            page = page[start.end():]
    match = re.search(pattern, page)
    return match.group(1) if match else None


# --- options and values -----------------------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise PocError("%s (use --help)" % ascii(message))


def read_options(argv):
    parser = _Parser(prog="poc.py", allow_abbrev=False, description="Use only on systems you are authorised to test.")
    parser.add_argument("--target", metavar="URL", help="address of the application, with its folder")
    parser.add_argument("--user", metavar="NAME", help="account name or e-mail (password: POC_PASSWORD or prompt)")
    parser.add_argument("--post-id", metavar="N", help="ID of an existing post")
    parser.add_argument("--file", metavar="PATH", help="absolute path of a file on the target")
    parser.add_argument("--expect", metavar="TEXT", help="text that proves the exposure")
    parser.add_argument("--token-page", metavar="PATH",
                        help="page of the target that shows the page token, relative to the application")
    parser.add_argument("--login-step", metavar="N", type=int, default=1,
                        help="first login step to send; use it when the account already exists")
    parser.add_argument("--yes", action="store_true", help="do not ask before requests that can change data")
    parser.add_argument("--show-plan", action="store_true", help="print the plan and send nothing")
    return parser.parse_args(argv)


def read_inputs(plan, options):
    """The values that the operator supplies for this target. All must be there before the first request."""
    given = {"POST_ID": options.post_id, "MARKER_FILE": options.file, "EXPECT": options.expect}
    missing = [INPUT_OPTIONS[name] for name in plan["inputs"] if not given[name]]
    if missing:
        raise PocError("This PoC also needs: %s" % ", ".join(missing))
    if "POST_ID" in plan["inputs"] and not re.fullmatch(r"[0-9]{1,20}", options.post_id):
        raise PocError("--post-id must be a number.")
    path = options.token_page
    if path is not None and (path.startswith("/") or "//" in path or ".." in path
                             or re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", path)):
        raise PocError("--token-page must be a path below the application, for example page.php.")
    return {name: given[name] for name in plan["inputs"]}


def choose_account(plan, options):
    """The account of the login and whether the script invented it. Returns (None, False) without a login."""
    login_plan = plan["login"]
    if login_plan is None:
        return None, False
    if not 1 <= options.login_step <= len(login_plan["steps"]):
        raise PocError("--login-step must be 1 to %d." % len(login_plan["steps"]))
    user, password = options.user, os.environ.get("POC_PASSWORD")
    generated = not user and not password and login_plan["registers"] and options.login_step == 1
    if generated:
        user = "cvm_" + "".join(secrets.choice(string.ascii_lowercase) for _ in range(8))
        password = secrets.token_hex(12)
    if not user:
        raise PocError("This PoC needs --user with the name of an account.")
    if not password and sys.stdin.isatty():
        password = getpass.getpass("Password of the account: ")
    if not password:
        raise PocError("Set the environment variable POC_PASSWORD to the password of the account.")
    return {"LOGIN_NAME": user.partition("@")[0], "LOGIN_EMAIL": user if "@" in user else user + "@example.com",
            "LOGIN_PASSWORD": password, "LOGIN_PHONE": "9%09d" % secrets.randbelow(10 ** 9)}, generated


def make_values(plan, inputs):
    """The values of the control request and of the marker request. Each has its own inert markers."""
    number = 100 + secrets.randbelow(800)
    both = []
    for offset in (0, 1):
        token = secrets.token_hex(8)
        both.append(dict(inputs, MARKER="cvm" + token, MARKER_TAG="<cvm-%s></cvm-%s>" % (token, token),
                         MARKER_URL="http://example.com/cvm" + token, NEW_VALUE=str(number + offset)))
    control, marker = both
    if "MARKER_FILE" in inputs:  # the control names a file that does not exist
        control["MARKER_FILE"] = "%s.%s" % (inputs["MARKER_FILE"], secrets.token_hex(4))
    if plan["check"] == "differential_content":  # the control asks for a random text instead of the expected one
        control["EXPECT"] = marker["ECHO"] = control["MARKER"]
    return control, marker


def fill(value, values):
    """Replace {{NAME}} placeholders in a text, or in each text of a dict or list."""
    if isinstance(value, str):
        return PLACEHOLDER.sub(lambda match: values.get(match.group(1), match.group(0)), value)
    if isinstance(value, dict):
        return {key: fill(item, values) for key, item in value.items()}
    if isinstance(value, list):
        return [fill(item, values) for item in value]
    return value


def has_control(plan):
    """A differential_content request without the expected text has no other value to compare with."""
    request = plan["request"]
    return plan["check"] != "differential_content" \
        or "{{EXPECT}}" in json.dumps([request["query"], request["body"], request["json"]])


def changes_data(plan, options):
    """True when a request can change data on the target. The login of an existing account does not count."""
    login_plan = plan["login"]
    registers = login_plan is not None and login_plan["registers"] and options.login_step == 1 \
        and any(step["method"] != "GET" for step in login_plan["steps"])
    return registers or plan["request"]["method"] != "GET"


def ask_to_continue(session, plan, options):
    say("These requests can change data on the target:")
    if plan["login"]:
        for step in plan["login"]["steps"][options.login_step - 1:]:
            names = ", ".join(item["name"] for item in step["params"])
            say("  login: %s %s fields %s" % (step["method"], ascii(session.url(step["path"])), ascii(names)))
    request = plan["request"]
    fields = {key: request[key] for key in ("query", "body", "json") if request[key]}
    say("  request%s: %s %s %s" % (" (sent as control and as marker)" if has_control(plan) else "",
                                   request["method"], ascii(session.url(request["path"])), ascii(fields)))
    if options.yes:
        return
    if not sys.stdin.isatty():
        raise PocError("There is no terminal to ask. Add --yes to send these requests. Nothing was sent.")
    try:
        answer = input("Continue? [y/N] ")
    except EOFError:
        answer = ""
    if answer.strip().lower() not in ("y", "yes"):
        raise PocError("Stopped. Nothing was sent.")


# --- the blocks of the PoC --------------------------------------------------------------------------------------

def login(session, plan, account, first_step):
    """Send the login steps (with registration first, when the plan has it)."""
    steps = plan["login"]["steps"]
    for number, step in enumerate(steps[first_step - 1:], first_step):
        params = {item["name"]: fill(item["value"], account) for item in step["params"]}
        if step["method"] == "POST" or params:
            # Open the page first and take the hidden fields of its form.
            page = session.request("GET", step["path"])
            for name, value in hidden_fields(page["body"], set(params)).items():
                if len(params) < MAX_LOGIN_PARAMS:
                    params.setdefault(name, value)
        if step["method"] == "GET":
            response = session.request("GET", step["path"], query=params)
        else:
            response = session.request(step["method"], step["path"], body=params)
        say("  login step %d of %d: %s %s -> HTTP %s"
            % (number, len(steps), step["method"], ascii(step["path"]), response["status"]))


def session_check(session, plan):
    """Stop when the login clearly did not work. Cookie names are shown, never their values."""
    names = sorted({cookie.name for cookie in session.cookies})
    say("  cookies: %s" % (", ".join(ascii(name) for name in names) or "none"))
    if plan["platform"] == "wordpress":
        if get_token(session) is None:
            raise PocError("The login failed: WordPress gave no token. Check the account and the password.")
        say("  the login works")
    elif not names:
        raise PocError("The login failed: the application set no cookie.")
    else:
        say("  a cookie is set, but this does not prove that the login worked")


def get_token(session):
    """The WordPress REST token of the session, or None."""
    response = session.request("GET", "wp-admin/admin-ajax.php", query={"action": "rest-nonce"})
    token = response["body"].strip()
    return token if response["status"] == 200 and re.fullmatch(NONCE, token) else None


def page_token(session, plan, path):
    """Read the page token (nonce) from the page `path`. It is never printed."""
    source = plan["page_token"]
    response = session.request("GET", path)
    token = find_token(response["body"], source)
    if token is None:
        raise PocError("The page %s (HTTP %s) does not show the token %s. Give the path of a page that shows it with "
                       "--token-page." % (ascii(session.url(path)), response["status"], ascii(source["name"])))
    say("  page token %s read from %s" % (ascii(source["name"]), ascii(session.url(path))))
    return token


def send_request(session, plan, values):
    """Send the request of the finding with one set of values."""
    request = plan["request"]
    headers = {"X-WP-Nonce": session.token} if session.token else {}
    response = session.request(request["method"], request["path"], query=fill(request["query"], values),
                               body=fill(request["body"], values), json_body=fill(request["json"], values),
                               headers=headers)
    say("  %s %s -> HTTP %s, %d characters" % (request["method"], ascii(request["path"]),
                                               response["status"], len(response["body"])))
    return response


def check_result(plan, values, control, marker):
    """Decide from the two answers. Returns (reproduced, one sentence). `control` is None when there is none."""
    check, body, status = plan["check"], marker["body"], marker["status"]
    if check == "html_marker":
        tag = values["MARKER_TAG"]
        if tag in control["body"]:
            return False, "The control answer already contained the marker element."
        if tag not in body:
            escaped = any(form + tag[1:tag.index(">")] in body for form in ("&lt;", "&#60;", "&#x3c;", "&#x3C;",
                                                                            "\\u003c", "\\u003C"))
            return False, "The marker element is not in the answer%s." % (" (it is there escaped)" if escaped else "")
        kind = marker["headers"].get("content-type", "").lower()
        if kind and "html" not in kind:
            return False, "The marker is in the answer, but the answer is %s, not HTML." % ascii(kind.split(";")[0])
        return True, "The marker element is unescaped in an HTML answer (HTTP %s)." % status
    if check == "redirect":
        location = marker["headers"].get("location", "")
        if values.get("TOKEN"):
            location = location.replace(values["TOKEN"], "(token)")
        if 300 <= status < 400 and location.startswith(values["MARKER_URL"]):
            return True, "HTTP %s redirects to the marker address." % status
        return False, "No redirect to the marker address (HTTP %s, Location %s)." % (status, ascii(location[:80]))
    if check == "file_read":
        if values["EXPECT"] in control["body"]:
            return False, "The control answer already contained the expected text."
        if values["EXPECT"] in body:
            return True, "The answer contains the expected text of the file (HTTP %s)." % status
        return False, "The answer does not contain the expected text (HTTP %s)." % status
    if check == "differential_content":
        if control is not None and values["ECHO"] in control["body"]:
            return False, "The page repeats its input, so the expected text in an answer proves nothing."
        if values["EXPECT"] in body:
            return True, "The answer contains the expected text (HTTP %s)." % status
        return False, "The answer does not contain the expected text (HTTP %s)." % status
    raise PocError("The plan has an unknown check.")


def cleanup(session, account, created, generated, markers):
    """Say what the script possibly left on the target. It removes nothing."""
    if created:
        say("  account to remove: name %s, e-mail %s" % (ascii(account["LOGIN_NAME"]), ascii(account["LOGIN_EMAIL"])))
        if generated:
            say("  password of this new account: %s" % account["LOGIN_PASSWORD"])
    for change in session.changes:
        say("  sent, can have stored data: %s" % ascii(change))
    if session.changes and markers:
        say("  markers to search for: %s" % ", ".join(markers))
    if not created and not session.changes:
        say("  nothing to remove")


# --- main -------------------------------------------------------------------------------------------------------

def run(plan, options):
    """All blocks in order. Returns True when the finding is reproduced."""
    if not options.target:
        raise PocError("--target is needed (use --help).")
    session = Session(options.target)
    inputs = read_inputs(plan, options)
    account, generated = choose_account(plan, options)
    say("Finding %s: %s" % (ascii(plan["finding"]), ascii(plan["title"])))
    say("Software: %s. Tested with: %s" % (ascii(plan["software"]), ascii(plan["tested"])))
    say("Use it only on systems that you are authorised to test.")
    for text in plan["preconditions"]:
        say("Precondition: %s" % ascii(text))
    if changes_data(plan, options):
        ask_to_continue(session, plan, options)
    created = account is not None and plan["login"]["registers"] and options.login_step == 1
    markers = []
    try:
        say("[1/6] Login")
        if account:
            login(session, plan, account, options.login_step)
            if not created:
                session.changes.clear()  # the login of an existing account leaves nothing to remove
        else:
            say("  not needed")
        say("[2/6] Session check")
        if account:
            session_check(session, plan)
        else:
            say("  not needed")
        say("[3/6] Token")
        if plan["rest_token"] and account:
            session.token = get_token(session)
            say("  WordPress REST token %s" % ("received" if session.token else "not received"))
        if plan["page_token"]:
            path = plan["page_token"]["path"] if options.token_page is None else options.token_page
            inputs["TOKEN"] = page_token(session, plan, path)  # the same in the control and the marker request
        elif not (plan["rest_token"] and account):
            say("  not needed")
        say("[4/6] Requests")
        control_values, marker_values = make_values(plan, inputs)
        control = None
        if has_control(plan):
            markers.append(control_values["MARKER"])
            control = send_request(session, plan, control_values)
        markers.append(marker_values["MARKER"])
        marker = send_request(session, plan, marker_values)
        say("[5/6] Result")
        reproduced, sentence = check_result(plan, marker_values, control, marker)
        say("  " + sentence)
        return reproduced
    finally:
        say("[6/6] Cleanup")
        cleanup(session, account, created, generated, markers)


def main(argv=None):
    try:
        options = read_options(argv)
        if PLAN is None:
            raise PocError("This file has no plan. Download the PoC of a finding from CodeVisor.")
        if options.show_plan:
            say(json.dumps(PLAN, indent=2))
            return 0
        reproduced = run(PLAN, options)
    except PocError as error:
        say("Error: %s" % error)
    except KeyboardInterrupt:
        say("Error: interrupted.")
    except Exception as error:  # the last line must always be a result
        say("Error: %s: %s" % (type(error).__name__, ascii(str(error)[:200])))
    else:
        say("RESULT: reproduced" if reproduced else "RESULT: not reproduced")
        return 0 if reproduced else 1
    say("RESULT: error")
    return 2


if __name__ == "__main__":
    sys.exit(main())
