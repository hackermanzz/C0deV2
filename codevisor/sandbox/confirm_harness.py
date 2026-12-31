"""Host-side test harness for one confirmation spec (stdlib only, duck-typed sandbox).

`run_test(sandbox, spec, finding, run_id)` expands the spec's placeholders with per-run values, creates
the fixtures and sessions, sends a control request and the marker request through the sandbox's runner,
and lets confirm_oracles decide. Values never enter PHP source: every wp_eval receives them as a JSON
payload on stdin and the PHP below is constant.
"""

import base64
import email.utils
import html.parser
import itertools
import json
import os
import re
import secrets
import string
import time
import urllib.parse
import subprocess

from codevisor.sandbox import confirm_oracles
from codevisor.sandbox import confirm_protocol
from codevisor.sandbox.poc_script import find_token, hidden_fields, input_fields
from codevisor.sandbox.schema_check import tokens_of

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MU_PLUGIN_DIR = os.path.join(PROJECT_ROOT, "docker", "confirm", "mu-plugins")

SCRATCH_DIR = "/tmp/cvm-scratch"
PROBE_LOG = "/tmp/cvm-probe.log"
PHP_ERROR_LOG = "/tmp/cvm-php-errors.log"
LISTENER_URL = "http://cvm-listener:8080/"
EVIDENCE_BODY_CAP = 256 * 1024
EVIDENCE_LOG_CAP = 1024 * 1024
RESULT_TAG = "@@CVM@@"

PHP_SCRATCH = r"""
$p = json_decode(stream_get_contents(STDIN), true);
if (!is_dir($p['dir'])) { mkdir($p['dir'], 0777, true); }
chmod($p['dir'], 0777);
foreach ($p['files'] as $f) { file_put_contents($f['path'], $f['content']); chmod($f['path'], 0644); }
echo "@@CVM@@" . json_encode(['ok' => true]);
"""

PHP_FIXTURES = r"""
$p = json_decode(stream_get_contents(STDIN), true);
kses_remove_filters();
$coerce = function ($v, $t) {
    if ($t === 'int') { return (int) $v; }
    if ($t === 'bool') { return $v === 'true'; }
    if ($t === 'json') { return json_decode($v, true); }
    return $v;
};
$out = array();
foreach ($p['fixtures'] as $f) {
    $row = array('kind' => $f['kind']);
    if ($f['kind'] === 'create_post' || $f['kind'] === 'create_protected_post') {
        $post = array('post_title' => 'cvm fixture', 'post_content' => $f['value'], 'post_type' => 'post',
                      'post_status' => $f['kind'] === 'create_post' ? $f['status'] : 'publish',
                      'post_author' => (int) $p['author']);
        if ($f['kind'] === 'create_protected_post') { $post['post_password'] = $f['password']; }
        $row['id'] = wp_insert_post(wp_slash($post), true);
        if (is_wp_error($row['id'])) { $row['id'] = null; } else { $row['path'] = wp_make_link_relative(get_permalink($row['id'])); }
    } elseif ($f['kind'] === 'set_option') {
        update_option($f['name'], $coerce($f['value'], $f['value_type']));
        $row['name'] = $f['name'];
    } elseif ($f['kind'] === 'update_option_key') {
        $cur = get_option($f['name']);
        if (!is_array($cur)) { $cur = array(); }
        $cur[$f['key']] = $coerce($f['value'], $f['value_type']);
        update_option($f['name'], $cur);
        $row['name'] = $f['name'];
        $row['key'] = $f['key'];
    }
    $out[] = $row;
}
echo "@@CVM@@" . json_encode($out);
"""

PHP_SESSIONS = r"""
$p = json_decode(stream_get_contents(STDIN), true);
$out = array();
foreach ($p['sessions'] as $s) {
    $uid = (int) $s['user'];
    $cookies = array();
    if ($uid > 0) {
        $exp = time() + DAY_IN_SECONDS;
        $token = WP_Session_Tokens::get_instance($uid)->create($exp);
        $cookies[AUTH_COOKIE] = wp_generate_auth_cookie($uid, $exp, 'auth', $token);
        $cookies[LOGGED_IN_COOKIE] = wp_generate_auth_cookie($uid, $exp, 'logged_in', $token);
        $_COOKIE[LOGGED_IN_COOKIE] = $cookies[LOGGED_IN_COOKIE];
    } else {
        unset($_COOKIE[LOGGED_IN_COOKIE]);
    }
    wp_set_current_user($uid);
    $nonces = array();
    foreach ($s['actions'] as $action) { $nonces[$action] = wp_create_nonce($action); }
    $out[$s['role']] = array('cookies' => $cookies, 'nonces' => $nonces);
}
echo "@@CVM@@" . json_encode($out);
"""

# Absent state is null: a missing option, array key or post. post_count counts one post type, either in one
# status or in every live status (not trash, auto-draft or inherit), so trashing a post lowers the live count.
PHP_OBSERVE = r"""
$p = json_decode(stream_get_contents(STDIN), true);
global $wpdb;
if ($p['type'] === 'option') {
    $missing = new stdClass();
    $v = get_option($p['name'], $missing);
    if ($v === $missing) { $v = null; }
} elseif ($p['type'] === 'option_key') {
    $opt = get_option($p['name']);
    $v = (is_array($opt) && array_key_exists($p['key'], $opt)) ? $opt[$p['key']] : null;
} elseif ($p['type'] === 'post') {
    $post = get_post((int) $p['id']);
    $v = $post ? array('status' => $post->post_status, 'type' => $post->post_type, 'author' => (int) $post->post_author,
                       'title' => $post->post_title, 'content_sha1' => sha1($post->post_content)) : null;
} elseif ($p['key'] !== null) {
    $v = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = %s AND post_status = %s",
                                             $p['name'], $p['key']));
} else {
    $v = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = %s AND post_status NOT IN ('trash', 'auto-draft', 'inherit')",
                                             $p['name']));
}
echo "@@CVM@@" . json_encode(array('v' => $v));
"""


# The shortcode tags whose callback is defined below wp-content/plugins.
PHP_SHORTCODES = r"""
global $shortcode_tags;
$root = realpath(WP_PLUGIN_DIR) . DIRECTORY_SEPARATOR;
$tags = array();
foreach ((array) $shortcode_tags as $tag => $call) {
    try {
        if (is_string($call) && strpos($call, '::') !== false) { $call = explode('::', $call, 2); }
        if (is_array($call)) { $code = new ReflectionMethod($call[0], $call[1]); }
        elseif (is_object($call) && !($call instanceof Closure)) { $code = new ReflectionMethod($call, '__invoke'); }
        else { $code = new ReflectionFunction($call); }
    } catch (Throwable $error) { continue; }
    if (strpos((string) realpath((string) $code->getFileName()), $root) === 0) { $tags[] = (string) $tag; }
}
echo "@@CVM@@" . json_encode($tags);
"""


SCRIPT_NAMES = {"fixtures": PHP_FIXTURES, "sessions": PHP_SESSIONS, "observe": PHP_OBSERVE, "scratch": PHP_SCRATCH,
                "shortcodes": PHP_SHORTCODES}

# The search for a page that shows the nonce of a confirmed test, for the proof of concept (find_page_token).
TOKEN_CHECKS = ("html_marker", "redirect", "file_read", "differential_content")
MAX_TOKEN_REQUESTS = 25
MAX_ADMIN_LINKS = 12  # leaves requests for the shortcode pages
MAX_SHORTCODE_PAGES = 10
MAX_TOKEN_PATH = 300


class HarnessFailure(Exception):
    """Raised inside a run for an outcome that is already a (result, reason)."""

    def __init__(self, result, reason, detail):
        super().__init__(detail)
        self.result, self.reason, self.detail = result, reason, detail


def _eval_json(sandbox, php, payload):
    output = sandbox.wp_eval(php, payload)
    index = (output or "").rfind(RESULT_TAG)
    if index < 0:
        raise HarnessFailure("harness_error", "sandbox_failed", "wp eval gave no result: %s" % (output or "")[:200])
    try:
        return json.loads(output[index + len(RESULT_TAG):].strip().splitlines()[0])
    except (ValueError, IndexError):
        raise HarnessFailure("harness_error", "invalid_response", "wp eval result was not JSON")


def new_token():
    return "cvm" + secrets.token_hex(8)


def build_values(token, files=True):
    """Placeholder expansion for one token. File paths use their own random names, never the token."""
    values = {
        "MARKER": token,
        "MARKER_TAG": "<cvm-%s></cvm-%s>" % (token[3:], token[3:]),
        "MARKER_SQL": "%s'/*%s*/" % (token, token),
        "MARKER_URL": LISTENER_URL + token,
        "MARKER_SERIALIZED": 'O:%d:"Cvm_%s":0:{}' % (len(token) + 4, token),
    }
    values["MARKER_FILE"] = "%s/r%s.txt" % (SCRATCH_DIR, secrets.token_hex(6))
    values["MARKER_WRITE"] = "%s/w%s.out" % (SCRATCH_DIR, secrets.token_hex(6))
    return values


def expand(text, values):
    if not isinstance(text, str):
        return text
    return confirm_protocol.PLACEHOLDER.sub(lambda match: values.get(match.group(1), match.group(0)), text)


def shortcode_markup(tag, attributes):
    """[tag name="value"] with values escaped so they cannot close the quote or the shortcode."""
    parts = [tag]
    for name, value in attributes:
        safe = str(value).replace('"', "&quot;").replace("[", "&#91;").replace("]", "&#93;")
        safe = re.sub(r"[\r\n]+", " ", safe)
        parts.append('%s="%s"' % (re.sub(r"[^A-Za-z0-9_-]", "", name), safe))
    return "[" + " ".join(parts) + "]"


def build_request(sandbox, spec, values, session, label, shortcode_post=None):
    """One request dict for the runner. `session` is {cookies, nonces} for the acting role."""
    template, method = spec["template"], spec["method"]
    groups = {"body": {}, "query": {}, "json": {}, "attribute": []}
    for param in spec["params"]:
        value = expand(param["value"], values)
        if param["location"] == "attribute":
            groups["attribute"].append((param["name"], value))
        else:
            groups[param["location"]][param["name"]] = value
    nonce = spec.get("nonce")
    headers = {}
    if nonce:
        nonce_value = session["nonces"].get(nonce["action"], "")
        place = "query" if method == "GET" or template == "shortcode_render" else "body"
        if template == "rest_route" and groups["json"]:
            place = "json"
        groups[place][nonce["param"]] = nonce_value
    if template in ("wp_ajax", "admin_post"):
        path = "/wp-admin/admin-ajax.php" if template == "wp_ajax" else "/wp-admin/admin-post.php"
        merged = dict(groups["body"], **groups["json"])
        merged["action"] = spec["action"]
        if method == "GET":
            return _request(label, method, path, dict(groups["query"], **merged), None, None, headers, session)
        return _request(label, method, path, groups["query"], merged, None, headers, session)
    if template == "rest_route":
        if session["cookies"]:
            headers["X-WP-Nonce"] = session["nonces"].get("wp_rest", "")
        path, query = _rest_target(sandbox, spec["route"])
        query.update(groups["query"])
        if method == "GET":
            query.update(groups["body"])
            query.update(groups["json"])
            return _request(label, method, path, query, None, None, headers, session)
        if groups["json"]:
            return _request(label, method, path, query, None, dict(groups["body"], **groups["json"]), headers,
                            session)
        return _request(label, method, path, query, groups["body"] or None, None, headers, session)
    # Request the canonical permalink: WordPress answers ?p=<id> with a redirect once pretty permalinks are on.
    post_id, permalink = shortcode_post if isinstance(shortcode_post, tuple) else (shortcode_post, None)
    path, query = "/", {"p": str(post_id)}
    if isinstance(permalink, str) and permalink.startswith("/"):
        parts = urllib.parse.urlsplit(permalink)
        path, query = parts.path or "/", dict(urllib.parse.parse_qsl(parts.query))
    query.update(groups["query"])
    query.update(groups["body"])
    return _request(label, "GET", path, query, None, None, headers, session)


def _rest_target(sandbox, route):
    if getattr(sandbox, "pretty_permalinks", False):
        return "/wp-json" + route, {}
    return "/index.php", {"rest_route": route}


def _request(label, method, path, query, body, json_body, headers, session):
    return {"label": label, "method": method, "path": path, "query": dict(query or {}), "body": body,
            "json": json_body, "headers": headers, "cookies": dict(session["cookies"])}


def redact(request):
    shown = dict(request)
    shown["cookies"] = {name: "<redacted>" for name in request.get("cookies") or {}}
    return shown


def _truncate_response(response):
    shown = dict(response)
    body = shown.get("body") or ""
    if len(body.encode("utf-8", "replace")) > EVIDENCE_BODY_CAP:
        shown["body"] = body.encode("utf-8", "replace")[:EVIDENCE_BODY_CAP].decode("utf-8", "ignore")
        shown["body_truncated"] = True
    return shown


def _describe(response, marker):
    if response is None:
        return "not sent"
    if response.get("error"):
        return "transport error: %s" % response["error"][:120]
    body = response.get("body") or ""
    return "HTTP %s, %d characters, marker %s" % (response.get("status"), len(body),
                                                  "present" if marker[3:] in body else "absent")  # also in MARKER_TAG


class _Links(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a" and dict(attrs).get("href"):
            self.links.append(dict(attrs)["href"])


def admin_links(page, base_url):
    """The pages below wp-admin/ that `page` links to, plugin pages (page=) first. A link that can change something,
    with an action or a nonce parameter, is left out. Paths have no leading slash."""
    reader = _Links()
    try:
        reader.feed(page)
    except (AssertionError, ValueError):
        pass
    found = []
    for link in reader.links:
        try:
            url = urllib.parse.urlsplit(urllib.parse.urljoin(base_url + "/wp-admin/", link.strip()))
        except ValueError:
            continue
        names = [name.lower() for name, _ in urllib.parse.parse_qsl(url.query, keep_blank_values=True)]
        if url.netloc != urllib.parse.urlsplit(base_url).netloc or not url.path.startswith("/wp-admin/") \
                or ".." in url.path or "//" in url.path or url.path.endswith("wp-login.php") \
                or any("action" in name or "nonce" in name for name in names):
            continue
        found.append((url.path[1:] + ("?" + url.query if url.query else ""), "page" in names))
    return list(dict.fromkeys(path for path, _ in sorted(found, key=lambda item: not item[1])))


def token_source(page, path, nonce):
    """How a PoC can read `nonce` from the page: {path, kind, name, object}, or None. The nonce must be what
    poc_script.find_token reads with it."""
    forms = [("field", name, None) for name, value in input_fields(page) if value == nonce]
    forms += [("query", match[1], None) for match in re.finditer(
        r"(?:[?&]|&amp;|&#0?38;)([A-Za-z0-9_\[\].-]{1,64})=%s(?![A-Za-z0-9_])" % nonce, page)]
    for match in re.finditer(r"""(?<![A-Za-z0-9_$\[\].-])([A-Za-z0-9_\[\].-]{1,64})["']?\s*[:=]\s*["']?%s(?![A-Za-z0-9_])"""
                             % nonce, page):
        owners = re.findall(r"(?<![A-Za-z0-9_$])(?:var\s+([A-Za-z_$][A-Za-z0-9_$]{0,63})\s*=|"
                            r"([A-Za-z_$][A-Za-z0-9_$]{0,63})\s*=\s*\{)", page[:match.start()])
        forms.append(("script", match[1], "".join(owners[-1]) if owners else None))
    for kind, name, owner in forms:
        source = {"path": path, "kind": kind, "name": name, "object": owner}
        if confirm_protocol.PARAM_NAME.fullmatch(name) and find_token(page, source) == nonce:
            return source
    return None


class Run:
    def __init__(self, sandbox, spec, finding, run_id):
        self.sandbox, self.spec, self.finding, self.run_id = sandbox, spec, finding, run_id
        self.marker = new_token()
        self.control_token = new_token()
        while self.control_token == self.marker:
            self.control_token = new_token()
        self.marker_values = build_values(self.marker)
        self.control_values = build_values(self.control_token)
        self.evidence = {}
        self.observations = []
        self.sent = 0
        self.fixture_rows = []
        self.sessions = {}
        self.shortcode_post = None
        self.control_post = None
        self.post_id = None
        self.steps = []
        self.exchanges = []
        self.oracle_summary = None
        self.shots = []
        self.marker_fatal = None
        self.page_token = None  # where a page shows the nonce of the request

    def eval(self, name, purpose, payload, shown=None):
        """Run one fixed harness script with its JSON payload and record both for the transcript."""
        step = {"script": name, "purpose": purpose, "payload": payload}
        self.steps.append(step)
        result = _eval_json(self.sandbox, SCRIPT_NAMES[name], payload)
        step["result"] = shown(result) if shown else result
        return result

    def transcript(self):
        """Everything the run used, bounded for Studio: the plan, values, scripts, steps, requests and decision."""
        used = []
        for step in self.steps:
            if step["script"] not in used:
                used.append(step["script"])
        document = {"spec": self.spec, "values": {key: str(value) for key, value in self.marker_values.items()},
                    "fixtures": [dict(row) for row in self.fixture_rows],
                    "scripts": {name: SCRIPT_NAMES[name].strip() for name in used},
                    "steps": json.loads(json.dumps(self.steps, default=str)),
                    "requests": [dict(item) for item in self.exchanges]}
        if self.shots:
            document["screenshots"] = [dict(item) for item in self.shots]
        if self.oracle_summary is not None:
            document["oracle"] = json.loads(json.dumps(self.oracle_summary, default=str))
        if self.page_token:
            document["page_token"] = dict(self.page_token)
        # The setup log (added by the helper) needs room too; response bodies shrink until the rest fits.
        limit = confirm_protocol.TRANSCRIPT_LIMIT - 64 * 1024
        shown = document
        for cap in (confirm_protocol.TRANSCRIPT_BODY_LIMIT, 4096, 1024, 0):
            shown = json.loads(json.dumps(document, default=str))
            for item in shown["requests"]:
                item["response"]["body"] = item["response"]["body"][:cap]
                item["response"]["body_shown"] = len(item["response"]["body"])
            if len(json.dumps(shown, separators=(",", ":"))) <= limit:
                return shown
        shown["steps"] = [dict(step, payload="(omitted: too large)", result="(omitted: too large)")
                          for step in shown["steps"]]
        return shown

    def observe(self, label, text):
        if len(self.observations) < confirm_protocol.MAX_OBSERVATIONS:
            self.observations.append({"label": label[:80], "text": text[:400]})

    def uses(self, name):
        return ("{{%s}}" % name) in json.dumps(self.spec)

    # --- setup ---------------------------------------------------------------------------

    def prepare_files(self):
        files = []
        if self.uses("MARKER_FILE"):
            for token, values in ((self.marker, self.marker_values), (self.control_token, self.control_values)):
                files.append({"path": values["MARKER_FILE"], "content": "CVM-FILE %s\n" % token})
        if self.uses("MARKER_FILE") or self.uses("MARKER_WRITE") or self.spec["oracle"]["kind"] == "file_write":
            self.eval("scratch", "Create the scratch folder and the marker files", {"dir": SCRATCH_DIR, "files": files})

    def create_fixtures(self):
        items = []
        for fixture in self.spec["fixtures"]:
            item = dict(fixture, value=expand(fixture["value"], self.marker_values))
            if fixture["kind"] == "create_protected_post":
                item["password"] = "pw" + secrets.token_hex(6)
            items.append(item)
        if self.spec["template"] == "shortcode_render":
            # One post per value set: the control request renders a post built from the control values.
            for values in (self.control_values, self.marker_values):
                attributes = [(p["name"], expand(p["value"], values))
                              for p in self.spec["params"] if p["location"] == "attribute"]
                items.append({"kind": "create_post", "name": None, "key": None, "status": "publish",
                              "value_type": "string",
                              "value": shortcode_markup(self.spec["shortcode"], attributes)})
        if not items:
            return
        author = int((getattr(self.sandbox, "users", None) or {}).get("administrator") or 0)
        rows = self.eval("fixtures", "Create the test plan's fixtures", {"fixtures": items, "author": author})
        for item, row in zip(items, rows):
            row = dict(row)
            if item.get("password"):
                row["password"] = item["password"]
            self.fixture_rows.append(row)
        index = confirm_protocol.observed_post(self.spec)
        if index is not None:
            post_id = self.fixture_rows[index].get("id") if index < len(self.fixture_rows) else None
            if not post_id:
                raise HarnessFailure("harness_error", "sandbox_failed", "The post fixture was not created.")
            self.post_id = int(post_id)
            for values in (self.marker_values, self.control_values):
                values["POST_ID"] = str(self.post_id)
        if self.spec["template"] == "shortcode_render":
            self.control_post = (rows[-2].get("id"), rows[-2].get("path"))
            self.shortcode_post = (rows[-1].get("id"), rows[-1].get("path"))
            if not self.shortcode_post[0] or not self.control_post[0]:
                raise HarnessFailure("harness_error", "sandbox_failed", "The shortcode post was not created.")

    def create_sessions(self):
        spec = self.spec
        roles = [spec["role"]]
        if spec["oracle"]["kind"] == "differential_content":
            roles.append(spec["oracle"]["compare_role"])
        roles += [shot["role"] for shot in spec["screenshots"] if shot["role"] not in roles]
        roles = list(dict.fromkeys(roles))
        send_nonce = spec.get("nonce") and self.finding.get("class") != "csrf"
        sessions = []
        for role in roles:
            actions = []
            if send_nonce:
                actions.append(spec["nonce"]["action"])
            if spec["template"] == "rest_route" and role != "anonymous":
                actions.append("wp_rest")
            user = 0 if role == "anonymous" else self.sandbox.users[role]
            sessions.append({"role": role, "user": user, "actions": actions})
        self.sessions = self.eval(
            "sessions", "Log in each role used by the test and create its nonces", {"sessions": sessions},
            shown=lambda out: {role: {"cookies": "<redacted>", "nonces": (value or {}).get("nonces") or {}}
                               for role, value in (out or {}).items()} if isinstance(out, dict) else out)
        for role in roles:
            entry = self.sessions.setdefault(role, {})
            for key in ("cookies", "nonces"):
                entry[key] = dict(entry.get(key) or {})  # PHP encodes an empty map as []

    def effective_spec(self):
        if self.finding.get("class") == "csrf" and self.spec.get("nonce"):
            return dict(self.spec, nonce=None)
        return self.spec

    # --- requests ------------------------------------------------------------------------

    def send(self, label, values, role, title, spec=None):
        return self.exchange(label, role, title, build_request(
            self.sandbox, spec or self.effective_spec(), values, self.sessions[role], label,
            self.control_post if values is self.control_values else self.shortcode_post))

    def shown(self, response):
        """The form of an answer that the transcript and the evidence show."""
        return response

    def hide(self, value):
        """A value without the secrets of the test, for the transcript and the evidence. WordPress runs have none."""
        return value

    def exchange(self, label, role, title, request, note=True):
        responses = self.sandbox.http([request])
        if not isinstance(responses, list) or len(responses) != 1 or not isinstance(responses[0], dict):
            raise HarnessFailure("harness_error", "invalid_response", "The runner returned an unexpected reply.")
        response = responses[0]
        self.sent += 1
        shown, asked = self.shown(response), self.hide(redact(request))
        body = str(shown.get("body") or "")
        self.exchanges.append({
            "label": label, "title": title, "role": role, "request": asked,
            "response": {"status": shown.get("status"), "headers": dict(shown.get("headers") or {}),
                         "body": body, "body_length": len(body), "body_truncated": bool(shown.get("body_truncated")),
                         "elapsed_ms": shown.get("elapsed_ms"), "error": shown.get("error")}})
        self.evidence["requests/%02d-%s.json" % (self.sent, label)] = json.dumps(
            {"request": asked, "response": _truncate_response(shown)}, indent=2, default=str)
        if note:
            self.observe("%s (%s)" % (title, role), _describe(response, self.marker))
        return response

    def php_errors(self):
        """The probe mu-plugin's log of PHP fatals: one message per fatal, ending ' in <file>:<line>'."""
        return (self.sandbox.read_file(PHP_ERROR_LOG) or b"").decode("utf-8", "replace")

    def marker_request(self):
        logged = len(self.php_errors())
        response = self.send("marker", self.marker_values, self.spec["role"], "Marker request")
        if response.get("error"):
            reason = "timeout" if "timeout" in response["error"].lower() else "sandbox_failed"
            raise HarnessFailure("harness_error", reason, "The marker request failed: %s" % response["error"][:200])
        fatal = self.php_errors()[logged:].strip()
        if fatal:
            self.marker_fatal = " ".join(fatal.splitlines()[0].split())[:300]
            self.observe("PHP fatal error", self.marker_fatal)
        return response

    def control_request(self):
        return self.send("control", self.control_values, self.spec["role"], "Control request")

    def baseline_request(self, overrides):
        """The plugin's ordinary use of the same request: params overridden or omitted, control values."""
        spec = self.effective_spec()
        changes = {item["name"]: item["value"] for item in overrides}
        params = [dict(param, value=changes[param["name"]]) if param["name"] in changes else param
                  for param in spec["params"] if not (param["name"] in changes and changes[param["name"]] is None)]
        response = self.send("baseline", self.control_values, spec["role"], "Baseline request",
                             dict(spec, params=params))
        if response.get("error"):
            reason = "timeout" if "timeout" in response["error"].lower() else "sandbox_failed"
            raise HarnessFailure("harness_error", reason, "The baseline request failed: %s" % response["error"][:200])
        return response

    # --- screenshots ---------------------------------------------------------------------
    # Pictures for the reader; they never feed the oracle, and a failed one is recorded, not raised.

    def capture(self, label, role, when, item, shown_path):
        number = len(self.shots) + 1
        entry = {"label": label, "role": role, "when": when, "path": shown_path, "status": None, "file": None,
                 "error": None}
        self.shots.append(entry)
        try:
            reply = self.sandbox.screenshot(dict(item, label=label, markers=[self.marker]))
            if not isinstance(reply, dict):
                raise ValueError("unexpected reply")
            entry["status"] = reply.get("status")
            entry["path"] = str(reply.get("path") or shown_path)[:300]
            if reply.get("png") is None:
                raise ValueError(str(reply.get("error") or "no image")[:200])
            data = base64.b64decode(reply["png"], validate=True)
            slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:40] or "page"
            entry["file"] = "screenshots/%02d-%s.png" % (number, slug)
            self.evidence[entry["file"]] = data
        except Exception as error:  # A sandbox or rendering failure costs the picture, never the result.
            entry["error"] = str(error)[:200] or type(error).__name__

    def capture_pages(self, when):
        """The spec's pages for this moment, fetched as each page's role with this run's values."""
        for shot in self.spec["screenshots"]:
            if shot["when"] != when:
                continue
            target = urllib.parse.urlsplit(expand(shot["path"], self.marker_values))
            request = _request(shot["label"], "GET", target.path or "/", dict(urllib.parse.parse_qsl(target.query)),
                               None, None, {}, self.sessions[shot["role"]])
            shown = target.path + ("?" + target.query if target.query else "")
            self.capture(shot["label"], shot["role"], when, {"request": request}, shown)

    def capture_responses(self, obs):
        """The marker (and compare) response the oracle judged, rendered when it is a web page."""
        for key, title, role in (("marker_response", "Marker response", self.spec["role"]),
                                 ("compare", "Compare response", (self.spec["oracle"].get("compare_role")))):
            response = obs.get(key)
            if not isinstance(response, dict) or response.get("error") or "text/html" not in str(
                    (response.get("headers") or {}).get("content-type", "")).lower():
                continue
            label = key.split("_")[0]
            request = next((item["request"] for item in reversed(self.exchanges) if item["label"] == label), {})
            self.capture(title, role, "after", {"html": str(response.get("body") or "")},
                         str(request.get("path") or "/"))

    def describe_observation(self):
        observe = self.spec["oracle"]["observe"]
        kind = observe["type"]
        if kind == "post_count":
            what = "Number of %s posts %s" % (observe["name"], "with status %s" % observe["key"] if observe["key"]
                                              else "in live statuses")
        elif kind == "post":
            what = "Fixture post #%s" % self.post_id
        elif kind == "option_key":
            what = "Option %s[%s]" % (observe["name"], observe["key"])
        elif kind == "option":
            what = "Option %s" % observe["name"]
        else:
            what = "File %s" % expand(observe.get("name") or "{{MARKER_WRITE}}", self.marker_values)
        return "%s, expected to be %s" % (what, observe["expect"])

    def observe_state(self):
        observe = self.spec["oracle"]["observe"]
        if observe["type"] == "file":
            path = expand(observe.get("name") or "{{MARKER_WRITE}}", self.marker_values)
            data = self.sandbox.read_file(path)
            return None if data is None else data.decode("utf-8", "replace")
        payload = {"type": observe["type"], "name": observe.get("name"), "key": observe.get("key"),
                   "id": self.post_id}
        return self.eval("observe", "Read the watched state", payload)["v"]

    # --- main ----------------------------------------------------------------------------

    def execute(self):
        spec, kind = self.spec, self.spec["oracle"]["kind"]
        self.evidence["spec.json"] = json.dumps(spec, indent=2)
        self.prepare_files()
        self.create_fixtures()
        self.evidence["fixtures.json"] = json.dumps(
            {"marker": self.marker, "control_token": self.control_token, "values": self.marker_values,
             "control_values": self.control_values, "fixtures": self.fixture_rows,
             "users": dict(getattr(self.sandbox, "users", {}) or {})}, indent=2)
        if self.fixture_rows:
            self.observe("Fixtures", "; ".join("%s%s" % (row["kind"], " #%s" % row["id"] if row.get("id") else
                                                        " " + str(row.get("name", ""))) for row in self.fixture_rows))
        self.create_sessions()
        # Before any request and before the watched state is read, so a page view cannot move the baseline.
        self.capture_pages("before")
        obs = {"marker": self.marker, "control_token": self.control_token, "values": self.marker_values}
        if kind == "state_change":
            # Only the claimed change on the watched state counts, and not when the plugin's ordinary use (the
            # baseline, sent first) already makes it. A replay with other marker values would make the same
            # change as the marker request, so no separate control is sent.
            obs["expect"] = spec["oracle"]["observe"]["expect"]
            obs["observed"] = self.describe_observation()
            self.observe("Watched", obs["observed"])
            obs["before"] = self.observe_state()
            baseline = spec["oracle"].get("baseline")
            if baseline is not None:
                obs["baseline_response"] = self.baseline_request(baseline)
                obs["baseline_after"] = self.observe_state()
            obs["marker_response"] = self.marker_request()
            obs["after"] = self.observe_state()
        else:
            # Without a placeholder in the request the control would be the marker request again, so it could
            # not tell the two apart; the marker then lives only in fixture content and the compare role checks it.
            if confirm_protocol.PLACEHOLDER.search(json.dumps(spec["params"])):
                obs["control"] = self.control_request()
            else:
                self.observe("Control request", "Skipped: the request carries no marker, only the fixture content does.")
            if kind == "file_write" and self.sandbox.read_file(self.marker_values["MARKER_WRITE"]) is not None:
                raise HarnessFailure("harness_error", "sandbox_failed", "The marker path existed before the request.")
            if kind == "query_log":
                self.sandbox.mark_query_log()
            obs["marker_response"] = self.marker_request()
            if kind == "differential_content":
                compare_role = spec["oracle"]["compare_role"]
                obs["compare"] = self.send("compare", self.marker_values, compare_role, "Compare request")
            elif kind == "query_log":
                obs["query_log"] = self.sandbox.query_log() or ""
                self.evidence["logs/query.log"] = obs["query_log"][:EVIDENCE_LOG_CAP]
            elif kind == "listener":
                obs["hits"] = self.sandbox.listener_hits() or []
                self.evidence["logs/listener-hits.json"] = json.dumps(obs["hits"][:200], indent=2)[:EVIDENCE_LOG_CAP]
            elif kind == "file_write":
                obs["write_exists"] = self.sandbox.read_file(self.marker_values["MARKER_WRITE"]) is not None
            elif kind == "unserialize":
                data = self.sandbox.read_file(PROBE_LOG)
                obs["probe_log"] = (data or b"").decode("utf-8", "replace")
        decision = confirm_oracles.decide(kind, obs)
        if decision[0] != "confirmed" and self.marker_fatal:
            # Silence after a crash says nothing about the finding: the code under test may never have run.
            decision = ("not_testable", "plugin_crashed",
                        "The marker request stopped with a PHP fatal error: %s" % self.marker_fatal)
        self.oracle_summary = confirm_oracles.summarize(kind, obs, decision)
        self.evidence["oracle.json"] = json.dumps(self.oracle_summary, indent=2, default=str)
        self.observe("Oracle %s" % kind, decision[2])
        self.collect_logs()
        # After the decision, so nothing captured here can change it.
        self.capture_responses(obs)
        self.capture_pages("after")
        if decision[0] == "confirmed" and spec["nonce"] and kind in TOKEN_CHECKS:
            self.find_page_token()
        return decision

    # --- page token ----------------------------------------------------------------------
    # For the proof of concept: which page shows the nonce that the request needs. It runs after the decision.

    def find_page_token(self):
        role = self.spec["role"]
        nonce = self.sessions[role]["nonces"].get(self.spec["nonce"]["action"])
        if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{10}", nonce):
            return
        try:
            self.page_token = self.search_page_token(role, nonce)
        except Exception as error:  # a failure costs the page token, never the result
            self.observe("Page token", "Not found: the search failed (%s)." % type(error).__name__)
            return
        self.observe("Page token", "Found at /%s" % self.page_token["path"] if self.page_token else "Not found.")

    def search_page_token(self, role, nonce):
        """The source of the first page, fetched as `role`, that shows the nonce. A session has one nonce for an
        action, so an exact match proves the page. Same keys as token_source, plus the shortcode of the page."""
        fetched = set()

        def fetch(paths):
            """GET the new paths, within the limit. Returns [(path, body)]."""
            batch = [path for path in dict.fromkeys(paths) if path not in fetched and len(path) <= MAX_TOKEN_PATH
                     and nonce not in path][:MAX_TOKEN_REQUESTS - len(fetched)]
            if not batch:
                return []
            fetched.update(batch)
            requests = []
            for path in batch:
                parts = urllib.parse.urlsplit("/" + path)
                query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
                requests.append(_request("page-token", "GET", parts.path, query, None, None, {}, self.sessions[role]))
            return [(path, str(response.get("body") or ""))
                    for path, response in zip(batch, self.sandbox.http(requests)) if not response.get("error")]

        def search(pages, shortcodes):
            for path, body in pages:
                source = token_source(body, path, nonce)
                if source:
                    return dict(source, shortcode=shortcodes.get(path))
            return None

        shortcodes = {}
        paths = [""] + [str(row["path"]).lstrip("/") for row in self.fixture_rows if row.get("path")]
        if self.shortcode_post and self.shortcode_post[1]:
            own = str(self.shortcode_post[1]).lstrip("/")
            paths.append(own)
            shortcodes[own] = self.spec["shortcode"]
        source = search(fetch(paths), shortcodes)
        if source is None and role != "anonymous":
            admin = fetch(["wp-admin/"])
            source = search(admin, {})
            if source is None and admin:
                links = admin_links(admin[0][1], getattr(self.sandbox, "base_url", "http://wp"))
                source = search(fetch([path for path in links if path not in fetched][:MAX_ADMIN_LINKS]), {})
        return source or search(*self.shortcode_pages(fetch, MAX_TOKEN_REQUESTS - len(fetched)))

    def shortcode_pages(self, fetch, room):
        """One new published post for each shortcode of the plugin. Returns ([(path, body)], {path: tag})."""
        tags = self.eval("shortcodes", "List the shortcodes of the plugin", {}) if room > 0 else []
        tags = [tag for tag in tags if isinstance(tag, str) and confirm_protocol.SHORTCODE.fullmatch(tag)]
        tags = tags[:min(room, MAX_SHORTCODE_PAGES)]
        if not tags:
            return [], {}
        items = [{"kind": "create_post", "name": None, "key": None, "status": "publish", "value_type": "string",
                  "value": "[%s]" % tag} for tag in tags]
        author = int((getattr(self.sandbox, "users", None) or {}).get("administrator") or 0)
        rows = self.eval("fixtures", "Publish a page for each shortcode of the plugin",
                         {"fixtures": items, "author": author})
        shortcodes = {str(row["path"]).lstrip("/"): tag for tag, row in zip(tags, rows) if row.get("path")}
        return fetch(list(shortcodes)), shortcodes

    def collect_logs(self):
        for name, path in (("logs/probe.log", PROBE_LOG), ("logs/php-errors.log", PHP_ERROR_LOG)):
            try:
                data = self.sandbox.read_file(path)
            except Exception:
                data = None
            if data:
                self.evidence[name] = self.hide(data.decode("utf-8", "replace"))[:EVIDENCE_LOG_CAP]


# The marker in the place where the neutral value stood. It ends the string, adds a comment with the token and starts
# the string again. The database joins the strings, so the statement keeps its meaning. In a name between backticks,
# it ends the name and starts a second one after a dot: the statement stays correct, but no such name exists.
PAGE_VALUES = {"'": "{0}'/*{1}*/'", '"': '{0}"/*{1}*/"', "`": "{0}`/*{1}*/.`{0}", "": "{0}/*{1}*/"}
MISSING = (1146, 1054)  # no such table, no such column
# Results that a missing table or column can cause.
REPAIRABLE = ("statement_refused", "condition_unmet", "page_crashed")
MAX_REPAIRS = 8


def statement_shape(sql):
    """The statement without its values and spaces, to compare a logged statement with one from the code."""
    shape = []
    for token in tokens_of(sql):
        text = "?" if token.kind == "string" or token.kind == "word" and token.text[0].isdigit() else token.text.lower()
        if text != "?" or shape[-1:] != ["?"]:
            shape.append(text)
    return shape


FIRST_NEW_VALUE = 21

# The official PHP images set no session.save_path, so PHP keeps its sessions in /tmp (checked in the image).
SESSION_DIR = "/tmp"
SESSION_ID = re.compile(r"[A-Za-z0-9,-]{16,128}")
# Values that PHP writes for a key that holds nothing.
EMPTY_VALUES = (b"N;", b's:0:"";', b"b:0;", b"a:0:{}")
_SCALAR = re.compile(rb'N;|[bidrR]:[^;{}"]*;')
_COMPOUND = re.compile(rb"([saOCE]):([0-9]{1,9}):")
# A cookie value of at least this length is hidden wherever it appears. A shorter one would change ordinary text.
SECRET_LENGTH = 8
HIDDEN = "(hidden)"
MAX_COOKIES = 20
LOGIN_BODY_SHOWN = 2000
MAX_LOGIN_EVIDENCE = 150  # requests of login steps after this number stay in the transcript only
PLAN_NAMES = {"owner": "steps of the owner", "code": "steps from the code"}
ENTER_STEPS = " Enter the login steps in the project panel."


def _value_end(data, at, depth=0):
    """The index after the serialised PHP value that starts at `at`. Raises ValueError for text that PHP does not
    write. Lengths are in bytes, and a string can contain any byte."""
    scalar = _SCALAR.match(data, at)
    if scalar:
        return scalar.end()
    head = _COMPOUND.match(data, at)
    if head is None or depth > 32:
        raise ValueError("not a PHP value")
    kind, number, at = head[1], int(head[2]), head.end()
    if kind in (b"s", b"E"):
        end = at + number + 3  # "text";
        if data[at:at + 1] != b'"' or data[end - 2:end] != b'";':
            raise ValueError("not a PHP string")
        return end
    if kind in (b"O", b"C"):  # "Class":count:{
        counted = re.compile(rb":([0-9]{1,9}):").match(data, at + number + 2)
        if counted is None:
            raise ValueError("not a PHP object")
        number, at = int(counted[1]), counted.end()
    if data[at:at + 1] != b"{":
        raise ValueError("not a PHP array")
    at += 1
    if kind == b"C":
        at += number
    else:
        for _ in range(number * 2):
            at = _value_end(data, at, depth + 1)
    if data[at:at + 1] != b"}":
        raise ValueError("not a PHP array")
    return at + 1


def session_set_keys(data):
    """The keys of a session file (PHP's `php` form: key|value key|value) that hold a value."""
    found, at = set(), 0
    try:
        while (bar := data.find(b"|", at)) >= 0:
            end = _value_end(data, bar + 1)
            if data[bar + 1:end] not in EMPTY_VALUES:
                found.add(data[at:bar].decode("utf-8", "replace"))
            at = end
    except (ValueError, RecursionError):
        pass
    return found


def keep_cookies(jar, header):
    """Apply a Set-Cookie header (one line for each cookie) to {name: value}. Domain and path are ignored."""
    for line in header.split("\n"):
        first, *attributes = line.split(";")
        name, equals, value = (part.strip() for part in first.partition("="))
        if not equals or not name:
            continue
        options = {key.strip().lower(): text.strip() for key, _, text in (item.partition("=") for item in attributes)}
        expired = value in ("", "deleted")
        if "max-age" in options:
            expired = expired or not options["max-age"].isdigit() or int(options["max-age"]) == 0
        elif "expires" in options:
            try:
                expired = expired or email.utils.parsedate_to_datetime(options["expires"]).timestamp() < time.time()
            except (TypeError, ValueError, OverflowError):
                pass
        if expired:
            jar.pop(name, None)
        elif name in jar or len(jar) < MAX_COOKIES:
            jar[name] = value


def _new_account():
    name = "cvm_" + "".join(secrets.choice(string.ascii_lowercase) for _ in range(8))
    return {"LOGIN_NAME": name, "LOGIN_EMAIL": name + "@example.com", "LOGIN_PASSWORD": secrets.token_hex(12),
            "LOGIN_PHONE": "9%09d" % secrets.randbelow(10 ** 9)}


class PageRun(Run):
    """One test of a page of a standalone application. `path` is the page's URL path. `check` has the SQL statements
    of the application (protocol: schema_check), or is None.

    A spec with a `login` is tested without a session first. When that does not confirm the finding, the run registers
    and logs in through the application's own pages and tests again."""

    def __init__(self, sandbox, spec, finding, run_id, path, check):
        super().__init__(sandbox, spec, finding, run_id)
        self.path, self.check = path, check
        self.additions = []
        self.small_numbers = itertools.count(FIRST_NEW_VALUE)
        self.jar = None  # the cookies of the session, only while the test has one
        self.secrets = set()  # cookie values that no evidence shows
        self.account, self.access, self.logins = {}, None, []

    def schema_use(self):
        # The marker of these tests is not stored, or its stored type cannot block the flaw.
        return {"database": "repaired" if self.additions else "supplied", "additions": self.additions,
                "guessed_type": False}

    def new_values(self):
        """New tokens and numbers for each attempt. The numbers match no row, and each is used once."""
        self.marker, self.control_token = new_token(), new_token()
        first = secrets.randbelow(8 * 10 ** 8) + 10 ** 8
        self.control_values, self.marker_values = [
            {**{key: build_values(token)[key] for key in ("MARKER", "MARKER_TAG")}, "MARKER_VALUE": str(number),
             "NEW_VALUE": str(next(self.small_numbers))}
            for token, number in ((self.control_token, first), (self.marker, first + 1))]

    def send(self, label, values, role, title, spec=None):
        fields = {"query": {}, "body": {}}
        for param in self.spec["params"]:
            fields[param["location"]][param["name"]] = expand(param["value"], values)
        body = fields["body"] if self.spec["method"] == "POST" else None
        if self.jar is not None:
            role, title = "registered", title + " with login"
        title += " after schema repair" if self.additions else ""
        return self.exchange(label, role, title, _request(label, self.spec["method"], self.path, fields["query"], body,
                                                          None, {}, {"cookies": self.jar or {}}))

    # --- what the evidence shows -------------------------------------------------------------------------

    def shown(self, response):
        header = (response.get("headers") or {}).get("set-cookie")
        if not header:
            return self.hide(response)
        jar = {}
        keep_cookies(jar, header)
        sent = (self.marker, self.control_token, self.account.get("LOGIN_NAME", self.marker))
        for value in jar.values():
            for text in (value, urllib.parse.unquote(value)):
                if len(text) >= SECRET_LENGTH and not any(part in text for part in sent):
                    self.secrets.add(text)
        if self.jar is not None:
            keep_cookies(self.jar, header)
        names = "\n".join("%s=%s" % (line.partition("=")[0].strip()[:64], HIDDEN) for line in header.split("\n"))
        hidden = self.hide(response)
        return dict(hidden, headers=dict(hidden["headers"], **{"set-cookie": names}))

    def hide(self, value):
        if isinstance(value, str):
            for secret in sorted(self.secrets, key=len, reverse=True):
                value = value.replace(secret, HIDDEN)
        elif isinstance(value, dict):
            return {key: self.hide(item) for key, item in value.items()}
        elif isinstance(value, (list, tuple)):
            return type(value)(self.hide(item) for item in value)
        return value

    def observe(self, label, text):
        super().observe(label, self.hide(text))

    def transcript(self):
        document = self.hide(super().transcript())
        document["values"].update(self.account)
        requests = document["requests"]
        while len(json.dumps(document, separators=(",", ":"))) > confirm_protocol.TRANSCRIPT_LIMIT - 64 * 1024:
            older = next((item for item in requests if item["label"].startswith("login-")), None)
            if older is None:
                break
            requests.remove(older)
        return document

    def capture_responses(self, obs):
        super().capture_responses(self.hide(obs))

    def capture(self, label, role, when, item, shown_path):
        super().capture(label, role if self.jar is None else "registered", when, item, shown_path)

    # --- one test ----------------------------------------------------------------------------------------

    def recorded(self, name, send, value):
        """Send one request, and read which statements the database got and which it refused."""
        if self.check is None and self.spec["oracle"]["kind"] != "query_accepted":
            return send(), {"value": value, "statements": []}
        self.sandbox.mark_sql()
        response = send()
        return response, {"value": value, "statements": self.sql_statements(name)}

    def sql_statements(self, name):
        """The statements since mark_sql. Both logs go to the evidence."""
        log, errors = self.sandbox.sql_record()
        self.evidence["logs/%02d-%s-query.log" % (self.sent, name)] = self.hide(log)[:EVIDENCE_LOG_CAP]
        self.evidence["logs/%02d-%s-sql-errors.log" % (self.sent, name)] = self.hide(errors)[:EVIDENCE_LOG_CAP]
        return confirm_oracles.read_statements(log, errors)

    def attempt(self):
        """A neutral request, the marker request and the decision. Returns (observations, decision)."""
        self.new_values()
        self.marker_fatal = None
        kind = self.spec["oracle"]["kind"]
        obs = {"marker": self.marker, "control_token": self.control_token, "values": self.marker_values,
               "statement": self.spec["oracle"]["statement"]}
        neutral, number = self.control_values["MARKER_VALUE"], self.marker_values["MARKER_VALUE"]
        obs["control"], obs["neutral"] = self.recorded("neutral", self.control_request, neutral)
        if kind == "query_accepted":
            seen = next(iter(confirm_oracles.page_statements(obs, "neutral")), {"sql": ""})
            form = PAGE_VALUES.get(confirm_oracles.value_place(seen["sql"], neutral), PAGE_VALUES["'"])
            self.marker_values["MARKER_VALUE"] = form.format(number, self.marker)
        obs["marker_response"], obs["attack"] = self.recorded("marker", self.marker_request, number)
        return obs, self.judge(kind, obs)

    def judge(self, kind, obs):
        decision = confirm_oracles.decide(kind, obs)
        status = obs["marker_response"].get("status") or 0
        if decision[0] == "confirmed" or decision[1] in ("statement_refused", "control_matched"):
            return decision
        if self.marker_fatal or status >= 500:
            return ("not_testable", "page_crashed", "The marker request stopped with a PHP fatal error: %s"
                    % self.marker_fatal if self.marker_fatal else "The page answered HTTP %s." % status)
        if kind == "html_marker" and self.marker[3:] not in (obs["marker_response"].get("body") or "") \
                and (self.spec["conditions"] or not 200 <= status < 300):
            decision = ("not_testable", "condition_unmet", "The page answered HTTP %s and did not show the value, so the "
                        "code possibly did not run." % status)
        if decision[1] == "condition_unmet" and self.spec["conditions"]:
            condition = self.spec["conditions"][-1]
            decision = (*decision[:2], "%s The test does not control this condition: `%s` (%s line %d)." % (
                decision[2], condition["text"][:160], condition["path"][-120:], condition["line"]))
        return decision

    def missing_statements(self, obs):
        """The statements that the finding needs and that the database refused, because a table or column is missing.

        They are the finding's own statement when the page sent it. When not, they are the statements that failed
        before it, because the page stopped there or took another branch."""
        sent = obs["neutral"]["statements"] + obs["attack"]["statements"]
        own = []
        if obs["statement"]:
            own = confirm_oracles.page_statements(obs, "neutral") + confirm_oracles.page_statements(obs, "attack")
        return self.refused_for_missing(own or sent)

    def refused_for_missing(self, sent):
        """The application's statements with the form of a sent statement that needs a missing table or column."""
        shapes = [statement_shape(item["sql"]) for item in sent if item["error"] and item["error"]["code"] in MISSING]
        return [item for item in self.check["statements"] if item["sql"] is not None
                and statement_shape(item["sql"]) in shapes]

    def repair(self, needed, problem):
        """Add the tables and columns that `needed` statements miss. Returns False when nothing was added."""
        added = self.sandbox.add_missing(self.check, needed) if needed else []
        if not added:
            return False
        self.observe("Supplied database" if not self.additions else "Database after repair", problem)
        self.additions += added
        self.observe("Added to the database", ", ".join(
            "table %s" % item["table"] if item["column"] is None else "column %s.%s" % (item["table"], item["column"])
            for item in added))
        return True

    def test(self):
        """One attempt. With a session, a result that does not confirm counts only while the session stays."""
        obs, decision = self.attempt()
        if self.jar is not None and decision[0] != "confirmed" and self.session_keys()[1]:
            decision = ("not_testable", "login_failed", "The page ended the session, so the test does not show "
                        "whether the finding is real." + ENTER_STEPS)
        return obs, decision

    def repaired_test(self):
        obs, decision = self.test()
        for _ in range(MAX_REPAIRS):
            # The supplied database first. Only what this finding needs is added, and only when it is missing.
            needed = self.missing_statements(obs) if decision[1] in REPAIRABLE and self.check else []
            if not self.repair(needed, decision[2]):
                break
            obs, decision = self.test()
        return obs, decision

    # --- login -------------------------------------------------------------------------------------------

    def session_keys(self):
        """(PHP has a session file for a cookie, the needed keys that are not set in it)."""
        keys = self.spec["login"]["keys"]
        found, missing = False, keys
        for value in list(self.jar.values()):
            if not SESSION_ID.fullmatch(value):
                continue
            data = self.sandbox.read_file("%s/sess_%s" % (SESSION_DIR, value))
            if data is None:
                continue
            present = session_set_keys(data)
            rest = [key for key in keys if key not in present]
            if not found or len(rest) < len(missing):
                found, missing = True, rest
        return found, missing

    def login_request(self, label, title, method, path, params):
        query, body = (params, None) if method == "GET" else ({}, params)
        response = self.exchange(label, "registered", title, _request(
            label, method, "/" + path, query, body, None, {}, {"cookies": self.jar}), note=False)
        item = self.exchanges[-1]["response"]
        item["body"] = item["body"][:LOGIN_BODY_SHOWN]
        if self.sent > MAX_LOGIN_EVIDENCE:
            del self.evidence["requests/%02d-%s.json" % (self.sent, label)]
        if response.get("error"):
            reason = "timeout" if "timeout" in response["error"].lower() else "sandbox_failed"
            raise HarnessFailure("harness_error", reason, "A login request failed: %s" % response["error"][:200])
        return response

    def login_step(self, step, label, title):
        """Open the page of the step, take the hidden fields of its form and send the step. Returns the status."""
        params = {item["name"]: expand(item["value"], self.account) for item in step["params"]}
        if step["method"] == "POST" or params:
            page = self.login_request(label + "-form", title + ": open the form", "GET", step["path"], {})
            for name, value in hidden_fields(str(page.get("body") or ""), set(params)).items():
                if len(params) < confirm_protocol.MAX_LOGIN_PARAMS:
                    params.setdefault(name, value)
        return self.login_request(label, title, step["method"], step["path"], params).get("status")

    def try_plan(self, plan):
        """Register and log in with a new account and no cookies. Returns (worked, what happened, statements)."""
        self.account, self.jar = _new_account(), {}
        if self.check:
            self.sandbox.mark_sql()
        answers = []
        for number, step in enumerate(plan["steps"], 1):
            status = self.login_step(step, "login-%d" % number, "Login step %d of %d (%s)%s" % (
                number, len(plan["steps"]), PLAN_NAMES[plan["source"]], " after schema repair" if self.additions else ""))
            answers.append("step %d (%s) HTTP %s" % (number, step["path"][:40], status))
        statements = self.sql_statements("login") if self.check else []
        found, missing = self.session_keys()
        happened = "%s: %s" % (PLAN_NAMES[plan["source"]].capitalize(), ", ".join(answers))
        happened += "; " + (
            "the session key %s was not set" % ", ".join(missing)[:100] if found and missing else
            "PHP made no session file in %s for these cookies" % SESSION_DIR if not found else "the session is set")
        self.observe("Login", happened)
        if missing:
            self.jar = None
            return False, happened, statements
        user = "LOGIN_EMAIL" if any("{{LOGIN_EMAIL}}" in item["value"] for step in plan["steps"]
                                    for item in step["params"]) else "LOGIN_NAME"
        self.logins = [{"role": "registered", "user": self.account[user], "password": self.account["LOGIN_PASSWORD"]}]
        return True, happened, statements

    def log_in(self):
        """Try each plan once, in order. When none works because a table or column is missing, add it and try again.
        Returns (source of the plan that works or None, why none works)."""
        for attempts in range(MAX_REPAIRS + 1):
            happened, statements = [], []
            for plan in self.spec["login"]["plans"]:
                worked, text, sent = self.try_plan(plan)
                if worked:
                    return plan["source"], ""
                happened.append(text)
                statements += sent
            needed = self.refused_for_missing(statements) if self.check and attempts < MAX_REPAIRS else []
            if not self.repair(needed, "The login did not work. " + happened[-1]):
                break
        return None, "The login did not work. %s" % ". ".join(happened)[:400] + "." + ENTER_STEPS

    def execute(self):
        self.evidence["spec.json"] = json.dumps(self.spec, indent=2)
        kind = self.spec["oracle"]["kind"]
        if self.spec["login"] is None:
            obs, decision = self.repaired_test()
        else:
            self.observe("Without login", "The first test has no session and uses the supplied database.")
            obs, decision = self.attempt()
            self.access = {"without_login": decision[0], "with_login": None, "source": None}
            if decision[0] != "confirmed":
                self.observe("Result without login", decision[2])
                source, problem = self.log_in()
                if source is None:
                    decision = ("not_testable", "login_failed", problem)
                else:
                    obs, decision = self.repaired_test()
                    self.access.update(with_login=decision[0], source=source)
        self.oracle_summary = confirm_oracles.summarize(kind, self.hide(obs), self.hide(decision))
        self.evidence["oracle.json"] = json.dumps(self.oracle_summary, indent=2, default=str)
        del self.observations[confirm_protocol.MAX_OBSERVATIONS - 1:]  # the last place is for the decision
        self.observe("Oracle %s" % kind, decision[2])
        self.collect_logs()
        self.capture_responses(obs)
        return self.hide(decision)


def run_page_test(sandbox, spec, finding, run_id, path, check):
    """Like run_test, for a page. The outcome also has `schema`, the database that the result applies to. A test with
    a login also has `access` and `logins`, the account that works."""
    outcome, run = _guarded(lambda: PageRun(sandbox, spec, finding, run_id, path, check), spec, finding)
    if run is None or outcome["result"] == "harness_error":
        return outcome
    login = {"access": run.access, "logins": run.logins} if run.access else {}
    return dict(outcome, schema=run.schema_use(), **login)


def _outcome(result, reason, detail, run):
    transcript = None
    if run is not None:
        try:
            transcript = run.transcript()
        except (TypeError, ValueError, KeyError):
            transcript = None
    evidence = dict(run.evidence) if run else {}
    if transcript is not None:
        evidence["transcript.json"] = json.dumps(transcript, indent=2)
    return {"result": result, "reason": reason, "detail": str(detail)[:confirm_protocol.LIMITS["detail"]],
            "observations": run.observations[:confirm_protocol.MAX_OBSERVATIONS] if run else [],
            "evidence": evidence, "transcript": transcript}


def run_test(sandbox, spec, finding, run_id):
    return _guarded(lambda: Run(sandbox, spec, finding, run_id), spec, finding)[0]


def _guarded(make_run, spec, finding):
    """Validate and execute one run. Returns (outcome, run or None) and never raises."""
    run = None
    try:
        problem = confirm_protocol.validate_spec(spec, finding)
        run = make_run()
        if problem:
            return _outcome("not_testable", "spec_rejected", problem, run), run
        result, reason, detail = run.execute()
        return _outcome(result, reason, detail, run), run
    except HarnessFailure as failure:
        return _outcome(failure.result, failure.reason, failure.detail, run), run
    except subprocess.TimeoutExpired:
        return _outcome("harness_error", "timeout", "A sandbox command timed out.", run), run
    except Exception as error:
        return _outcome("harness_error", "sandbox_failed", "%s: %s" % (type(error).__name__, str(error)[:300]), run), run
